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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// modesetProcDevicesName returns the name that /proc/devices gives
// /dev/nvidia-modeset with the given driver version, or "" if it has none.
// Drivers 545.23.06 and later register its device number as "nvidia-modeset"
// when nvidia-modeset.ko loads, through nvidia.ko and from 550.40.07 in
// nvidia-modeset.ko itself, so the host lists it only while nvidia-modeset.ko
// is loaded. nvproxy lists it whenever it registers the device, with display,
// since it emulates the device without NVKMS.
// Before 545.23.06, nvidia-frontend owns the whole major, and nvproxy names
// that /proc/devices entry "nvidia".
func modesetProcDevicesName(version nvconf.DriverVersion) string {
	if !version.IsGreaterThan(nvconf.NewDriverVersion(545, 23, 6)) {
		return ""
	}
	return "nvidia-modeset"
}

// modesetDevice implements vfs.Device for /dev/nvidia-modeset without the
// host device. NVIDIA's X driver and userspace libraries open it and carry on
// when its NVKMS ioctls fail, so nvproxy never opens the host device and no
// NVKMS ioctl reaches the host.
//
// +stateify savable
type modesetDevice struct{}

// Open implements vfs.Device.Open.
func (dev *modesetDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &modesetFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// modesetFD implements vfs.FileDescriptionImpl for modesetDevice. Its ioctls
// fail as nvkms_ioctl() fails them for an NVKMS that refuses every request,
// read and write fail with EINVAL and mmap fails with EPERM, as nvkms_mmap()
// does. Like an NVKMS file with no pending events, it never becomes readable.
// It holds no host state, so it can be saved and restored.
//
// +stateify savable
type modesetFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// IsNvidiaDeviceFD implements NvidiaDeviceFD.IsNvidiaDeviceFD.
func (fd *modesetFD) IsNvidiaDeviceFD() {}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *modesetFD) Release(context.Context) {}

// Readiness implements waiter.Waitable.Readiness.
func (fd *modesetFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return 0
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *modesetFD) Epollable() bool {
	return true
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *modesetFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return linuxerr.EPERM
}

// NVKMS_IOCTL_CMD and the size of struct NvKmsIoctlParams, its argument, from
// src/nvidia-modeset/interface/nvkms-ioctl.h.
const (
	nvkmsIoctlCmd        = 0
	nvkmsIoctlParamsSize = 16
)

// Ioctl implements vfs.FileDescriptionImpl.Ioctl like nvkms_ioctl() in
// kernel-open/nvidia-modeset/nvidia-modeset-linux.c. It returns ENOTTY unless
// cmd has the number and size of NVKMS_IOCTL_CMD, which are all that
// nvkms_ioctl() checks, EFAULT if struct NvKmsIoctlParams cannot be read, and
// EPERM otherwise, as NVKMS returns for every request that fails.
func (fd *modesetFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	if linux.IOC_NR(cmd) != nvkmsIoctlCmd || linux.IOC_SIZE(cmd) != nvkmsIoctlParamsSize {
		return 0, linuxerr.ENOTTY
	}
	var params [nvkmsIoctlParamsSize]byte
	if _, err := uio.CopyIn(ctx, args[2].Pointer(), params[:], usermem.IOOpts{}); err != nil {
		return 0, err
	}
	return 0, linuxerr.EPERM
}
