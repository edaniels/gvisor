// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nvproxy

import (
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// nvidia-drm render nodes are /dev/dri/renderD<minor>. NVIDIA's OpenGL,
// Vulkan, EGL and NvFBC libraries use one to identify the GPU. nvproxy exposes
// them only with the display driver capability. Only DRM_IOCTL_VERSION and
// DRM_IOCTL_NVIDIA_GET_DEV_INFO reach the host. nvproxy answers
// DRM_IOCTL_GET_CAP itself and refuses every other ioctl and mmap.
const (
	drmIoctlType = 'd'

	// Ioctl numbers from include/uapi/drm/drm.h and
	// kernel-open/nvidia-drm/nv_drm_common_ioctl.h.
	drmIoctlVersion      = 0xc0406400 // DRM_IOCTL_VERSION, struct drm_version
	drmIoctlGetCap       = 0xc010640c // DRM_IOCTL_GET_CAP, struct drm_get_cap
	drmIoctlSetClientCap = 0x4010640d // DRM_IOCTL_SET_CLIENT_CAP, struct drm_set_client_cap
	drmIoctlAuthMagic    = 0x40046411 // DRM_IOCTL_AUTH_MAGIC, struct drm_auth
	drmIoctlSetMaster    = 0x0000641e // DRM_IOCTL_SET_MASTER, no argument
	drmNvGetDevInfoNr    = 0x43       // DRM_COMMAND_BASE + DRM_NVIDIA_GET_DEV_INFO

	// drmVersionStringMaxBytes is the most that nvproxy copies of each string
	// that DRM_IOCTL_VERSION returns.
	drmVersionStringMaxBytes = 4096

	// Capabilities from include/uapi/drm/drm.h.
	drmCapPrime              = 0x5  // DRM_CAP_PRIME
	drmCapTimestampMonotonic = 0x6  // DRM_CAP_TIMESTAMP_MONOTONIC
	drmCapSyncobj            = 0x13 // DRM_CAP_SYNCOBJ
	drmCapSyncobjTimeline    = 0x14 // DRM_CAP_SYNCOBJ_TIMELINE
)

// drmUnsupportedIoctlLimit limits warnings of render node ioctls that nvproxy
// does not implement to one a minute, since libdrm probes with them on every
// call.
var drmUnsupportedIoctlLimit = rate.NewLimiter(rate.Every(time.Minute), 1)

// drmOpenFailureLimit limits warnings of render node opens that fail to one a
// minute, since an application can retry an open that the dev gofer refuses or
// that finds a driver other than nvidia-drm.
var drmOpenFailureLimit = rate.NewLimiter(rate.Every(time.Minute), 1)

// drmHostIoctl is the function that issues cmd on the host render node hostFD
// with buf as its argument, which tests replace with a fake nvidia-drm.
var drmHostIoctl = drmIoctlInvoke

// drmHostDevDir is the host directory whose dri directory holds the render
// nodes that nvproxy opens without a dev gofer, which tests replace.
var drmHostDevDir = "/dev"

// drmNvidiaDriverName is the driver name that nvidia-drm reports in
// DRM_IOCTL_VERSION.
const drmNvidiaDriverName = "nvidia-drm"

// isNvidiaDRMDriver returns true if name, the copied part of a driver name
// whose full length is nameLen, as DRM_IOCTL_VERSION returns them, is
// nvidia-drm.
func isNvidiaDRMDriver(name []byte, nameLen uint64) bool {
	if nameLen != uint64(len(drmNvidiaDriverName)) || uint64(len(name)) < nameLen {
		return false
	}
	return string(name[:nameLen]) == drmNvidiaDriverName
}

// drmABI describes the nvidia-drm render node ABI of a driver version.
type drmABI struct {
	// devInfoSize is the size of struct drm_nvidia_get_dev_info_params.
	devInfoSize uint32

	// devInfoModesetOnly is the offset of the first field of struct
	// drm_nvidia_get_dev_info_params that nvidia-drm sets only with modeset=1.
	devInfoModesetOnly uint32
}

// getDevInfoCmd returns the number of DRM_IOCTL_NVIDIA_GET_DEV_INFO.
func (a *drmABI) getDevInfoCmd() uint32 {
	return drmIOWR(drmNvGetDevInfoNr, a.devInfoSize)
}

// drmIOWR returns the number of a DRM ioctl that reads and writes size bytes,
// like DRM_IOWR(nr, type) in include/uapi/drm/drm.h.
func drmIOWR(nr, size uint32) uint32 {
	return linux.IOWR('d', nr, size)
}

// drmDevInfoSizes lists every size of struct drm_nvidia_get_dev_info_params in
// the supported drivers.
var drmDevInfoSizes = []uint32{20, 28, 32, 36}

// drmHostIoctls returns the render node ioctls that nvproxy sends to the host,
// for the seccomp filters. GET_DEV_INFO takes a fixed-size argument with no
// pointers, and nvproxy replaces the string buffers of VERSION with its own.
func drmHostIoctls() []uintptr {
	ioctls := []uintptr{drmIoctlVersion}
	for _, size := range drmDevInfoSizes {
		ioctls = append(ioctls, uintptr(drmIOWR(drmNvGetDevInfoNr, size)))
	}
	return ioctls
}

// RegisterDRMRenderNode registers a render node device for the character
// device major and minor in vfsObj. It does nothing if nvproxy is not
// registered with the display capability, if major and minor cannot number a
// render node, or if the device is already registered. It returns an error if
// another device has the number.
func RegisterDRMRenderNode(vfsObj *vfs.VirtualFilesystem, major, minor uint32) error {
	if major != linux.DRM_MAJOR || minor < linux.DRM_RENDER_MINOR_MIN || minor > linux.DRM_MINOR_MAX {
		return nil
	}
	nvp := nvproxyFromVFS(vfsObj)
	if nvp == nil || nvp.capsEnabled&nvconf.CapDisplay == 0 {
		return nil
	}
	err := vfsObj.RegisterDevice(vfs.CharDevice, major, minor, &drmRenderDevice{
		nvp:   nvp,
		minor: minor,
	}, &vfs.RegisterDeviceOptions{GroupName: "drm"})
	if _, ok := vfsObj.GetRegisteredDevice(vfs.CharDevice, major, minor).(*drmRenderDevice); ok {
		return nil
	}
	return err
}

// drmRenderDevice implements vfs.Device for /dev/dri/renderD<minor>.
//
// +stateify savable
type drmRenderDevice struct {
	nvp   *nvproxy
	minor uint32
}

// Open implements vfs.Device.Open.
func (dev *drmRenderDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if dev.nvp.capsEnabled&nvconf.CapDisplay == 0 {
		return nil, linuxerr.ENXIO
	}
	if opts.Flags&linux.O_EXCL != 0 {
		return nil, linuxerr.EBUSY
	}
	fd := &drmRenderFD{dev: dev}
	relpath := fmt.Sprintf("dri/renderD%d", dev.minor)
	var err error
	if dev.nvp.useDevGofer {
		fd.hostFD, err = drmOpenRenderNodeFromGofer(ctx, relpath, opts.Flags)
	} else {
		fd.hostFD, err = drmOpenHostRenderNode(relpath, opts.Flags)
	}
	if err != nil {
		if drmOpenFailureLimit.Allow() {
			ctx.Warningf("nvproxy: failed to open render node %d: %v", dev.minor, err)
		}
		return nil, drmRenderNodeOpenError(err)
	}
	// Check the driver name as well as the gofer's host checks, since nvproxy
	// proxies only nvidia-drm ioctls.
	name, nameLen, err := drmHostDriverName(fd.hostFD, len(drmNvidiaDriverName)+1)
	if err != nil || !isNvidiaDRMDriver(name, nameLen) {
		if drmOpenFailureLimit.Allow() {
			ctx.Warningf("nvproxy: render node %d is not an nvidia-drm render node", dev.minor)
		}
		unix.Close(int(fd.hostFD))
		return nil, linuxerr.ENXIO
	}
	if opts.Flags&linux.O_DIRECT != 0 {
		unix.Close(int(fd.hostFD))
		return nil, linuxerr.EINVAL
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	return &fd.vfsfd, nil
}

// drmOpenRenderNodeFromGofer opens the render node at /dev/<relpath> through
// the dev gofer and returns the host FD. It returns ENOENT if the context has
// no dev gofer client.
func drmOpenRenderNodeFromGofer(ctx context.Context, relpath string, openFlags uint32) (int32, error) {
	devClient := devutil.GoferClientFromContext(ctx)
	if devClient == nil {
		return -1, linuxerr.ENOENT
	}
	hostFD, err := devClient.OpenAt(ctx, relpath, openFlags&unix.O_ACCMODE)
	if err != nil {
		return -1, err
	}
	return int32(hostFD), nil
}

// drmOpenHostRenderNode opens the host render node at relpath in drmHostDevDir
// and returns the host FD.
func drmOpenHostRenderNode(relpath string, openFlags uint32) (int32, error) {
	flags := int(openFlags&unix.O_ACCMODE | unix.O_NOFOLLOW | unix.O_CLOEXEC)
	hostFD, err := unix.Openat(-1, filepath.Join(drmHostDevDir, relpath), flags, 0)
	if err != nil {
		return -1, err
	}
	return int32(hostFD), nil
}

// drmRenderNodeOpenError returns ENXIO if the dev gofer has no such render
// node, because the gofer exposes only nvidia-drm render nodes, and err
// otherwise.
func drmRenderNodeOpenError(err error) error {
	if linuxerr.Equals(linuxerr.ENOENT, err) {
		return linuxerr.ENXIO
	}
	return err
}

// drmRenderFD implements vfs.FileDescriptionImpl for a render node. It has no
// DRM events, and it cannot be saved because nvproxy does not reopen render
// nodes on restore.
//
// +stateify savable
type drmRenderFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	dev    *drmRenderDevice
	hostFD int32
}

// beforeSave is invoked by stateify.
func (fd *drmRenderFD) beforeSave() {
	panic("nvproxy: DRM render node FDs cannot be saved")
}

// IsNvidiaDeviceFD implements NvidiaDeviceFD.IsNvidiaDeviceFD.
func (fd *drmRenderFD) IsNvidiaDeviceFD() {}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *drmRenderFD) Release(context.Context) {
	unix.Close(int(fd.hostFD))
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *drmRenderFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return 0
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *drmRenderFD) Epollable() bool {
	return true
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *drmRenderFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return 0, linuxerr.ErrWouldBlock
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *drmRenderFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	return 0, linuxerr.ErrWouldBlock
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *drmRenderFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	return 0, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *drmRenderFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return linuxerr.EINVAL
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. It accepts only the exact
// commands needed to identify the GPU. Every other DRM ioctl fails in the
// sentry, so GEM, PRIME, sync objects and modesetting never reach the host.
func (fd *drmRenderFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	addr := args[2].Pointer()
	if (cmd>>linux.IOC_TYPESHIFT)&((1<<linux.IOC_TYPEBITS)-1) != drmIoctlType {
		return 0, linuxerr.ENOTTY
	}
	// Render nodes cannot become DRM master. SET_MASTER has no argument to copy.
	if linux.IOC_NR(cmd) == linux.IOC_NR(drmIoctlSetMaster) {
		return 0, linuxerr.EACCES
	}
	abi := &fd.dev.nvp.abi.drm
	switch cmd {
	case drmIoctlVersion:
		return drmIoctlCopy(ctx, uio, addr, drmVersionSize, func(arg []byte) (uintptr, error) {
			return drmVersion(ctx, uio, fd.hostFD, arg)
		})
	case drmIoctlGetCap:
		return drmIoctlCopy(ctx, uio, addr, 16, func(arg []byte) (uintptr, error) {
			return 0, drmGetCap(arg)
		})
	case abi.getDevInfoCmd():
		return drmIoctlCopy(ctx, uio, addr, abi.devInfoSize, func(arg []byte) (uintptr, error) {
			return drmGetDevInfo(fd.hostFD, abi, arg)
		})
	case drmIoctlSetClientCap, drmIoctlAuthMagic:
		// Render nodes have no DRM master and cannot change client capabilities.
		return 0, linuxerr.EACCES
	}
	if drmUnsupportedIoctlLimit.Allow() {
		ctx.Warningf("nvproxy: unsupported DRM render node ioctl %#x", cmd)
	}
	return 0, linuxerr.EINVAL
}

// drmIoctlCopy runs handler on a fixed-size argument at addr and copies the
// result back. It returns EFAULT if the argument cannot be read or written.
// The size comes only from nvproxy's ABI, never from an application's ioctl.
func drmIoctlCopy(ctx context.Context, uio usermem.IO, addr hostarch.Addr, size uint32, handler func(arg []byte) (uintptr, error)) (uintptr, error) {
	arg := make([]byte, size)
	if _, err := uio.CopyIn(ctx, addr, arg, usermem.IOOpts{}); err != nil {
		return 0, linuxerr.EFAULT
	}
	n, err := handler(arg)
	if linuxerr.Equals(linuxerr.ENODEV, err) {
		return n, err
	}
	if _, copyErr := uio.CopyOut(ctx, addr, arg, usermem.IOOpts{}); copyErr != nil {
		return n, linuxerr.EFAULT
	}
	return n, err
}

// drmGetCap handles DRM_IOCTL_GET_CAP for a driver without modesetting. It
// reports no PRIME or sync object support and sets a value of 0 when it fails.
func drmGetCap(arg []byte) error {
	value, err := drmCapValue(hostarch.ByteOrder.Uint64(arg[0:]))
	hostarch.ByteOrder.PutUint64(arg[8:], value)
	return err
}

// drmCapValue returns the value of a DRM_IOCTL_GET_CAP capability.
func drmCapValue(capability uint64) (uint64, error) {
	switch capability {
	case drmCapTimestampMonotonic:
		return 1, nil
	case drmCapPrime, drmCapSyncobj, drmCapSyncobjTimeline:
		return 0, nil
	}
	return 0, linuxerr.EOPNOTSUPP
}

// drmVersionSize is the size of struct drm_version.
const drmVersionSize = 64

// drmVersionStrings holds the offsets in struct drm_version of the length and
// pointer of each of its string buffers, name, date and desc.
var drmVersionStrings = [3]struct{ lenOff, ptrOff int }{{16, 24}, {32, 40}, {48, 56}}

// drmVersion proxies DRM_IOCTL_VERSION with sentry buffers in place of the
// application's string buffers. If the host call fails, arg keeps what the
// application gave.
func drmVersion(ctx context.Context, uio usermem.IO, hostFD int32, arg []byte) (uintptr, error) {
	var strs [len(drmVersionStrings)][]byte
	for i, s := range drmVersionStrings {
		appPtr := hostarch.ByteOrder.Uint64(arg[s.ptrOff:])
		length := hostarch.ByteOrder.Uint64(arg[s.lenOff:])
		if appPtr == 0 || length == 0 {
			continue
		}
		strs[i] = make([]byte, min(length, drmVersionStringMaxBytes))
	}
	appArg := slices.Clone(arg)
	n, err := drmVersionInvoke(hostFD, arg, &strs)
	if err != nil {
		return n, err
	}
	return n, drmVersionCopyStrings(ctx, uio, arg, appArg, &strs)
}

// drmVersionCopyStrings copies each string that the host wrote to the
// application's buffer. It stops at the first string that it cannot copy and
// leaves the lengths of later strings as the application set them.
func drmVersionCopyStrings(ctx context.Context, uio usermem.IO, arg, appArg []byte, strs *[len(drmVersionStrings)][]byte) error {
	for i, s := range drmVersionStrings {
		if strs[i] == nil {
			continue
		}
		copyLen := min(hostarch.ByteOrder.Uint64(arg[s.lenOff:]), uint64(len(strs[i])))
		appPtr := hostarch.Addr(hostarch.ByteOrder.Uint64(arg[s.ptrOff:]))
		if _, err := uio.CopyOut(ctx, appPtr, strs[i][:copyLen], usermem.IOOpts{}); err != nil {
			for _, later := range drmVersionStrings[i+1:] {
				copy(arg[later.lenOff:later.lenOff+8], appArg[later.lenOff:])
			}
			return linuxerr.EFAULT
		}
	}
	return nil
}

// drmHostDriverName returns the first maxLen bytes of the name of the DRM
// driver behind hostFD and the full length of the name.
func drmHostDriverName(hostFD int32, maxLen int) ([]byte, uint64, error) {
	buf := make([]byte, drmVersionSize)
	strs := [len(drmVersionStrings)][]byte{make([]byte, maxLen)}
	if _, err := drmVersionInvoke(hostFD, buf, &strs); err != nil {
		return nil, 0, err
	}
	nameLen := hostarch.ByteOrder.Uint64(buf[drmVersionStrings[0].lenOff:])
	return strs[0][:min(nameLen, uint64(maxLen))], nameLen, nil
}

// drmGetDevInfo handles DRM_IOCTL_NVIDIA_GET_DEV_INFO. If the host call
// succeeds, it clears fields that advertise modesetting, allocation, sync file
// export and semaphore surface fences.
func drmGetDevInfo(hostFD int32, abi *drmABI, arg []byte) (uintptr, error) {
	n, err := drmHostIoctl(hostFD, abi.getDevInfoCmd(), arg)
	if err != nil {
		return n, err
	}
	clear(arg[abi.devInfoModesetOnly:])
	return n, nil
}
