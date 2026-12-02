// Copyright 2023 The gVisor Authors.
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

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// frontendDevice implements vfs.Device for /dev/nvidia# and /dev/nvidiactl.
//
// +stateify savable
type frontendDevice struct {
	nvp   *nvproxy
	minor uint32
}

func (dev *frontendDevice) isCtlDevice() bool {
	return dev.minor == nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
}

func (dev *frontendDevice) basename() string {
	if dev.isCtlDevice() {
		return "nvidiactl"
	}
	return fmt.Sprintf("nvidia%d", dev.minor)
}

// Open implements vfs.Device.Open.
func (dev *frontendDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &frontendFD{
		dev: dev,
	}
	var err error
	fd.hostFD, fd.containerName, err = openHostDevFile(ctx, dev.basename(), dev.nvp.useDevGofer, opts.Flags)
	if err != nil {
		return nil, err
	}
	fd.internalEntry.Init(fd, waiter.AllEvents)
	fd.internalQueue.EventRegister(&fd.internalEntry)
	if err := fdnotifier.AddFD(fd.hostFD, &fd.internalQueue); err != nil {
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		fdnotifier.RemoveFD(fd.hostFD)
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	fd.memmapFile.SetFD(int(fd.hostFD))
	fd.dev.nvp.fdsMu.Lock()
	defer fd.dev.nvp.fdsMu.Unlock()
	fd.dev.nvp.frontendFDs[fd] = struct{}{}
	return &fd.vfsfd, nil
}

// frontendFD implements vfs.FileDescriptionImpl for /dev/nvidia# and
// /dev/nvidiactl.
//
// +stateify savable
type frontendFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	dev           *frontendDevice
	containerName string
	hostFD        int32
	memmapFile    frontendFDMemmapFile

	// The driver's implementation of poll() for these files,
	// kernel-open/nvidia/nv.c:nvidia_poll(), unsets
	// nv_linux_file_private_t::dataless_event_pending if it's set. This makes
	// notifications from dataless_event_pending edge-triggered; a host poll()
	// or epoll_wait() that returns the notification consumes it, preventing
	// future calls to poll() or epoll_wait() from observing the same
	// notification again.
	//
	// This is problematic in gVisor: fdnotifier, which epoll_wait()s on an
	// epoll instance that includes our hostFD, will forward notifications to
	// registered waiters, but this typically only wakes up blocked task
	// goroutines which will later call vfs.FileDescription.Readiness() to get
	// the FD's most up-to-date state. If our implementation of Readiness()
	// just polls the underlying host FD, it will no longer observe the
	// consumed notification.
	//
	// To work around this, intercept all events from fdnotifier and cache them
	// for the first following call to Readiness(), essentially replicating the
	// driver's behavior.
	internalQueue waiter.Queue
	internalEntry waiter.Entry
	cachedEvents  atomicbitops.Uint64
	appQueue      waiter.Queue

	// clients are handles of clients owned by this frontendFD. clients is
	// protected by dev.nvp.clientsMu.
	clients map[*rootClient]struct{}

	// registerMu is held across NV_ESC_REGISTER_FD and the allocation of a
	// root client through this file, each with its RM ioctl, so that a
	// client's controlFile is the file that RM identified its allocator by.
	registerMu sync.Mutex `state:"nosave"`

	// registeredControlFile is the control file that NV_ESC_REGISTER_FD
	// registered on this file, or nil. RM refuses a second registration, and
	// a restored sandbox's host files have none. It is written with both
	// registerMu and dev.nvp.clientsMu locked, and read with either locked.
	registeredControlFile *frontendFD `state:"nosave"`
}

// controlFileLocked returns the file that RM identifies the callers of fd by,
// as src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl() sets
// API_SECURITY_INFO.clientOSInfo. This is the control file registered on fd,
// or else fd.
//
// fd.dev.nvp.clientsMu must be locked.
func (fd *frontendFD) controlFileLocked() *frontendFD {
	if fd.registeredControlFile != nil {
		return fd.registeredControlFile
	}
	return fd
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *frontendFD) Release(ctx context.Context) {
	fdnotifier.RemoveFD(fd.hostFD)
	fd.appQueue.Notify(waiter.EventHUp)

	fd.dev.nvp.fdsMu.Lock()
	delete(fd.dev.nvp.frontendFDs, fd)
	fd.dev.nvp.fdsMu.Unlock()

	fd.dev.nvp.clientsMu.Lock()
	clients := fd.clients
	fd.clients = nil
	fd.dev.nvp.clientsMu.Unlock()
	fd.memmapFile.MmapFileRefs.Closer = &fd.memmapFile
	fd.memmapFile.nvp = fd.dev.nvp
	fd.memmapFile.clients = clients
	fd.memmapFile.MappableRelease() // eventually closes fd.hostFD, releases clients
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *frontendFD) EventRegister(e *waiter.Entry) error {
	fd.appQueue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *frontendFD) EventUnregister(e *waiter.Entry) {
	fd.appQueue.EventUnregister(e)
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *frontendFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	for {
		cachedEvents := waiter.EventMask(fd.cachedEvents.Load())
		maskedEvents := cachedEvents & mask
		if maskedEvents == 0 {
			// Poll for all events and cache any not consumed by this call.
			events := fdnotifier.NonBlockingPoll(fd.hostFD, waiter.AllEvents)
			if unmaskedEvents := events &^ mask; unmaskedEvents != 0 {
				fd.cacheEvents(unmaskedEvents)
			}
			return events & mask
		}
		if fd.cachedEvents.CompareAndSwap(uint64(cachedEvents), uint64(cachedEvents&^maskedEvents)) {
			return maskedEvents
		}
	}
}

func (fd *frontendFD) cacheEvents(mask waiter.EventMask) {
	for {
		oldEvents := waiter.EventMask(fd.cachedEvents.Load())
		newEvents := oldEvents | mask
		if oldEvents == newEvents {
			break
		}
		if fd.cachedEvents.CompareAndSwap(uint64(oldEvents), uint64(newEvents)) {
			break
		}
	}
}

// NotifyEvent implements waiter.EventListener.NotifyEvent.
func (fd *frontendFD) NotifyEvent(mask waiter.EventMask) {
	// Events must be cached before notifying fd.appQueue, in order to ensure
	// that the first notified waiter to call fd.Readiness() sees the
	// newly-cached events.
	fd.cacheEvents(mask)
	fd.appQueue.Notify(mask)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *frontendFD) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *frontendFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	nr := linux.IOC_NR(cmd)
	argPtr := args[2].Pointer()
	argSize := linux.IOC_SIZE(cmd)

	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}

	if ctx.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: frontend ioctl: nr = %d = %#x, argSize = %d", nr, nr, argSize)
	}

	fi := frontendIoctlState{
		fd:              fd,
		ctx:             ctx,
		t:               t,
		nr:              nr,
		ioctlParamsAddr: argPtr,
		ioctlParamsSize: argSize,
	}

	// nr determines the argument type.
	// Implementers:
	// - To map nr to a symbol, look in
	// src/nvidia/arch/nvalloc/unix/include/nv_escape.h,
	// kernel-open/common/inc/nv-ioctl-numbers.h, and
	// kernel-open/common/inc/nv-ioctl-numa.h.
	// - To determine the parameter type, find the implementation in
	// kernel-open/nvidia/nv.c:nvidia_ioctl() or
	// src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl().
	// - Add symbol and parameter type definitions to //pkg/abi/nvgpu.
	// - Add filter to seccomp_filters.go.
	// - Add handling below.
	result, err := fd.dev.nvp.abi.frontendIoctl[nr].handle(&fi)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			if fi.nr != nr {
				fi.ctx.Warningf("nvproxy: %v for frontend ioctl %d == %#x (argSize=%d) in transfer (cmd=%#x)", handleErr, fi.nr, fi.nr, fi.ioctlParamsSize, cmd)
			} else {
				fi.ctx.Warningf("nvproxy: %v for frontend ioctl %d == %#x (argSize=%d, cmd=%#x)", handleErr, nr, nr, argSize, cmd)
			}
			return 0, linuxerr.EINVAL
		}
	}
	return result, err
}

// IsNvidiaDeviceFD implements NvidiaDeviceFD.IsNvidiaDeviceFD.
func (fd *frontendFD) IsNvidiaDeviceFD() {}

func frontendIoctlCmd(nr, argSize uint32) uintptr {
	return uintptr(linux.IOWR(nvgpu.NV_IOCTL_MAGIC, nr, argSize))
}

// frontendIoctlState holds the state of a call to frontendFD.Ioctl().
type frontendIoctlState struct {
	fd              *frontendFD
	ctx             context.Context
	t               *kernel.Task
	nr              uint32
	ioctlParamsAddr hostarch.Addr
	ioctlParamsSize uint32
}

// frontendIoctlXfer implements NV_ESC_IOCTL_XFER_CMD by dispatching the
// enclosed ioctl to its own handler, as if the application had issued it
// directly.
func frontendIoctlXfer(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlXfer
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	// Handlers forward the enclosed ioctl to the host as a direct ioctl, so it
	// cannot be another transfer, and its number and size must fit in the
	// IOC_NRBITS and IOC_SIZEBITS fields of an ioctl request. The host driver
	// also accepts a size of exactly NV_ABSOLUTE_MAX_IOCTL_SIZE
	// (1 << IOC_SIZEBITS), which this check rejects.
	if ioctlParams.Cmd == nvgpu.NV_ESC_IOCTL_XFER_CMD || ioctlParams.Cmd >= 1<<linux.IOC_NRBITS || ioctlParams.Size >= 1<<linux.IOC_SIZEBITS {
		return 0, linuxerr.EINVAL
	}
	fi.nr = ioctlParams.Cmd
	fi.ioctlParamsAddr = addrFromP64(ioctlParams.Ptr)
	fi.ioctlParamsSize = ioctlParams.Size
	if fi.ctx.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: frontend ioctl in transfer: nr = %d = %#x, argSize = %d", fi.nr, fi.nr, fi.ioctlParamsSize)
	}
	return fi.fd.dev.nvp.abi.frontendIoctl[fi.nr].handle(fi)
}

// frontendIoctlSimple implements a frontend ioctl whose parameters don't
// contain any pointers requiring translation, file descriptors, or special
// cases or effects.
func frontendIoctlSimple[Params any, PtrParams hasStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// frontendIoctlSimpleNoStatus is the same as frontendIoctlSimple, but for
// ioctls whose parameters don't contain a NvStatus field.
func frontendIoctlSimpleNoStatus[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	n, err := frontendIoctlInvokeNoStatus(fi, ioctlParams)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmGetEventData(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS41_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS41Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	var event nvgpu.NvUnixEvent
	// The driver dequeues events before accessing the event buffer, so a failed copy-in
	// must not prevent the host from processing the queue.
	_, _ = event.CopyIn(fi.t, addrFromP64(ioctlParams.PEvent))
	n, err := rmGetEventDataInvoke(fi, &ioctlParams, &event)
	if err != nil {
		return n, err
	}
	if ioctlParams.Status == nvgpu.NV_OK {
		if _, err := event.CopyOut(fi.t, addrFromP64(ioctlParams.PEvent)); err != nil {
			return n, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_ADDRESS)
		}
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// frontendIoctlBytes is like frontendIoctlSimple, but for "simple" ioctls that
// don't have a fixed-size parameter type (like NvU32 array). So these can be
// directly copied into byte buffers and proxied to the host.
func frontendIoctlBytes(fi *frontendIoctlState) (uintptr, error) {
	if fi.ioctlParamsSize == 0 {
		return frontendIoctlInvokeNoStatus[byte](fi, nil)
	}

	ioctlParams := make([]byte, fi.ioctlParamsSize)
	if _, err := fi.t.CopyInBytes(fi.ioctlParamsAddr, ioctlParams); err != nil {
		return 0, err
	}
	n, err := frontendIoctlInvokeNoStatus(fi, &ioctlParams[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(fi.ioctlParamsAddr, ioctlParams); err != nil {
		return n, err
	}
	return n, nil
}

func rmNumaInfo(fi *frontendIoctlState) (uintptr, error) {
	// The CPU topology seen by the host driver differs from the CPU
	// topology presented by the sentry to the application, so reject this
	// ioctl; doing so is non-fatal.
	log.Debugf("nvproxy: ignoring NV_ESC_NUMA_INFO")
	return 0, linuxerr.EINVAL
}

func frontendRegisterFD(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlRegisterFD
	if fi.ioctlParamsSize != nvgpu.SizeofIoctlRegisterFD {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	ctlFileGeneric, _ := fi.t.FDTable().Get(ioctlParams.CtlFD)
	if ctlFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer ctlFileGeneric.DecRef(fi.ctx)
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	ioctlParams.CtlFD = ctlFile.hostFD
	// The returned ctl_fd can't change, so skip copying out.
	return registerControlFile(fi.fd, ctlFile, func() (uintptr, error) {
		return frontendIoctlInvokeNoStatus(fi, &ioctlParams)
	})
}

// registerControlFile makes the NV_ESC_REGISTER_FD of control file ctlFile on
// fd with invoke, which invokes RM, and returns invoke's results. RM fails the
// ioctl unless it registers ctlFile, so registerControlFile records ctlFile as
// fd's registered control file only if invoke succeeds. fd.registerMu is held
// across the ioctl and the record.
func registerControlFile(fd, ctlFile *frontendFD, invoke func() (uintptr, error)) (uintptr, error) {
	fd.registerMu.Lock()
	defer fd.registerMu.Unlock()
	n, err := invoke()
	if err == nil {
		fd.setRegisteredControlFile(ctlFile)
	}
	return n, err
}

// setRegisteredControlFile records that NV_ESC_REGISTER_FD registered control
// file ctl on fd.
//
// fd.registerMu must be locked.
func (fd *frontendFD) setRegisteredControlFile(ctl *frontendFD) {
	fd.dev.nvp.clientsMu.Lock()
	defer fd.dev.nvp.clientsMu.Unlock()
	fd.registeredControlFile = ctl
}

// frontendExportToDMABufFD handles NV_ESC_EXPORT_TO_DMABUF_FD. CUDA uses this
// to export GPU memory as a dma-buf fd for ibv_reg_dmabuf_mr (GPUDirect RDMA).
func frontendExportToDMABufFD[Params any, PtrParams hasFrontendFDAndStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	// The FD field is both input and output (see nv_dma_buf_export() in
	// kernel-open/nvidia/nv-dmabuf.c):
	//   - FD == -1: the driver creates a new dma-buf and returns its fd by
	//     updating the ioctlParams. We wrap that host fd in a new application
	//     FD installed in the task's fd table and return it via ioctlParams to
	//     the app, so the app can hand it to the RDMA verbs library.
	//   - FD >= 0: the app is appending more handles to a dma-buf it exported
	//     in an earlier call, identified by that fd. The value is an app FD,
	//     we translate it back to the host fd of the dma-buf we wrapped
	//     before. The driver leaves the host fd unchanged, so we restore the
	//     app fd on the way out.
	if appFD := ioctlParams.GetFrontendFD(); appFD >= 0 {
		fileGeneric, _ := fi.t.FDTable().Get(appFD)
		if fileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		defer fileGeneric.DecRef(fi.ctx)
		wrapper, ok := fileGeneric.Impl().(*dmaBufFDWrapper)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		ioctlParams.SetFrontendFD(wrapper.hostFD)
		n, err := frontendIoctlInvokeNoStatus(fi, ioctlParams)
		ioctlParams.SetFrontendFD(appFD)
		if err != nil {
			return n, err
		}
		if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
			return n, err
		}
		return n, nil
	}

	// Create path: FD == -1 (any other negative value is rejected by the
	// driver, so FD < -1 will fail below).
	n, err := frontendIoctlInvokeNoStatus(fi, ioctlParams)
	if err != nil {
		return n, err
	}

	// The driver only allocates a dma-buf fd when the export succeeded.
	if ioctlParams.GetStatus() == nvgpu.NV_OK && ioctlParams.GetFrontendFD() >= 0 {
		sandboxFD, err := newDMABufFDWrapper(fi.t, ioctlParams.GetFrontendFD(), dmaBufMmapDontFork(fi.fd.dev.nvp.version))
		if err != nil {
			return n, err
		}
		ioctlParams.SetFrontendFD(sandboxFD)
		if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
			// Roll back the fd we installed so the guest doesn't retain a
			// dma-buf it never learned the number of. Remove drops the table's
			// reference; DecRef releases it (closing the host fd).
			if removed := fi.t.FDTable().Remove(fi.ctx, sandboxFD); removed != nil {
				removed.DecRef(fi.ctx)
			}
			return n, err
		}
		return n, nil
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// dmaBufFDWrapper wraps a host dma-buf fd returned by the NVIDIA driver's
// export operation as an application FD. It implements vfs.DMABufProvider so
// that rdmaproxy can recover the host fd to hand to ibv_reg_dmabuf_mr, and
// memmap.Mappable so that the application can mmap the dma-buf.
//
// +stateify savable
type dmaBufFDWrapper struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	hostFD int32

	// dontFork is true if application mappings of the dma-buf are not
	// inherited across fork. It is immutable.
	dontFork bool

	// memmapFile owns hostFD. It closes hostFD when the wrapper is released
	// and no mappings of the dma-buf remain.
	memmapFile fsutil.MmapNoInternalFile
}

// DMABufHostFD implements vfs.DMABufProvider.DMABufHostFD.
func (fd *dmaBufFDWrapper) DMABufHostFD() int {
	return int(fd.hostFD)
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *dmaBufFDWrapper) Release(ctx context.Context) {
	fd.memmapFile.MmapFileRefs.Closer = &fd.memmapFile
	fd.memmapFile.MappableRelease() // eventually closes fd.hostFD
}

// newDMABufFDWrapper takes ownership of hostFD, wraps it in an application
// FileDescription and installs it in t's FD table. It returns the application
// FD number.
func newDMABufFDWrapper(t *kernel.Task, hostFD int32, dontFork bool) (int32, error) {
	vfsObj := t.Kernel().VFS()
	vd := vfsObj.NewAnonVirtualDentry("[nvidia-dmabuf]")
	defer vd.DecRef(t)
	w := &dmaBufFDWrapper{hostFD: hostFD, dontFork: dontFork}
	w.memmapFile.SetFD(int(hostFD))
	if err := w.vfsfd.Init(w, linux.O_RDWR, t.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		unix.Close(int(hostFD))
		return -1, err
	}
	defer w.vfsfd.DecRef(t)
	return t.NewFDFrom(0, &w.vfsfd, kernel.FDFlags{CloseOnExec: true})
}

func frontendIoctlHasFD[Params any, PtrParams hasFrontendFDAndStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	origFD := ioctlParams.GetFrontendFD()
	eventFileGeneric, _ := fi.t.FDTable().Get(origFD)
	if eventFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer eventFileGeneric.DecRef(fi.ctx)
	eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ioctlParams.SetFrontendFD(eventFile.hostFD)
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	ioctlParams.SetFrontendFD(origFD)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocContextDMA2(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS39_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS39Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: NV_ESC_RM_ALLOC_CONTEXT_DMA2 class %v", ioctlParams.HClass)
	}
	// See src/nvidia/interface/deprecated/rmapi_deprecated_misc.c:RmDeprecatedAllocContextDma().
	// HObjectParent acts as the client ...
	client, unlock := fi.fd.dev.nvp.getClientWithLock(fi.ctx, ioctlParams.HObjectParent)
	if client == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := frontendIoctlInvoke(fi, &ioctlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		// ... and HMemory's parent acts as the parent of the new object.
		if hMemory := client.getObject(fi.ctx, ioctlParams.HMemory); hMemory != nil {
			fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, hMemory.parent)
		}
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMemory(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlNVOS02ParametersWithFD
	if fi.ioctlParamsSize != nvgpu.SizeofIoctlNVOS02ParametersWithFD {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: NV_ESC_RM_ALLOC_MEMORY class %v", ioctlParams.Params.HClass)
	}
	// See src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl() and
	// src/nvidia/interface/deprecated/rmapi_deprecated_allocmemory.c:rmAllocMemoryTable
	// for implementation.
	switch ioctlParams.Params.HClass {
	case nvgpu.NV01_MEMORY_SYSTEM:
		return rmAllocMemorySystem(fi, &ioctlParams)
	case nvgpu.NV01_MEMORY_LOCAL_PRIVILEGED, nvgpu.NV01_MEMORY_LOCAL_USER:
		return rmAllocMemorySimple(fi, &ioctlParams)
	case nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR:
		return rmAllocOSDescriptor(fi, &ioctlParams)
	default:
		fi.ctx.Warningf("nvproxy: %s for NV_ESC_RM_ALLOC_MEMORY class %v", errUndefinedHandler.Error(), ioctlParams.Params.HClass)
		return 0, linuxerr.EINVAL
	}
}

func rmAllocMemorySystem(fi *frontendIoctlState, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD) (uintptr, error) {
	// In src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl(), see case
	// cmd == NV_ESC_RM_ALLOC_MEMORY with pParms->hClass == NV01_MEMORY_SYSTEM.
	mapFileGeneric, _ := fi.t.FDTable().Get(ioctlParams.FD)
	if mapFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer mapFileGeneric.DecRef(fi.ctx)
	mapFile, ok := mapFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	n, status, err := allocMemorySystem(fi.ctx, fi.fd.dev.nvp, mapFile, ioctlParams, func() (uintptr, error) {
		return frontendIoctlInvoke(fi, ioctlParams)
	})
	if status != nvgpu.NV_OK {
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// allocMemorySystem makes the NV_ESC_RM_ALLOC_MEMORY of NV01_MEMORY_SYSTEM of
// ioctlParams through mapFile with invoke, which invokes RM with
// ioctlParams.FD set to mapFile's host file, and returns invoke's results and
// NV_OK. With display, it records the CPU mapping that mapFile holds of memory
// that RM maps at once. Without invoking RM, it returns NV_ERR_INVALID_CLIENT
// for a client that nvproxy does not know, and EINVAL if the allocation would
// give mapFile a second mmap context.
func allocMemorySystem(ctx context.Context, nvp *nvproxy, mapFile *frontendFD, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD, invoke func() (uintptr, error)) (uintptr, uint32, error) {
	// "If the system memory is going to be mapped immediately, create the mmap
	// context for it now."
	createMmapCtx :=
		// !FLD_TEST_DRF(OS02, _FLAGS, _ALLOC, _NONE, flags))
		((ioctlParams.Params.Flags>>nvgpu.NVOS02_FLAGS_ALLOC_SHIFT)&nvgpu.NVOS02_FLAGS_ALLOC_MASK) != nvgpu.NVOS02_FLAGS_ALLOC_NONE &&
			// !FLD_TEST_DRF(OS02, _FLAGS, _MAPPING, _NO_MAP, flags))
			((ioctlParams.Params.Flags>>nvgpu.NVOS02_FLAGS_MAPPING_SHIFT)&nvgpu.NVOS02_FLAGS_MAPPING_MASK) != nvgpu.NVOS02_FLAGS_MAPPING_NO_MAP

	// objsMu is taken before mmapMu, the order in which
	// rootClient.recordCPUMappingLocked takes them.
	client, unlock := nvp.getClientWithLock(ctx, ioctlParams.Params.HRoot)
	if client == nil {
		return 0, nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	defer unlock()
	if createMmapCtx {
		mapFile.memmapFile.mmapMu.Lock()
		if mapFile.memmapFile.mmapLength != 0 {
			mapFile.memmapFile.mmapMu.Unlock()
			ctx.Warningf("nvproxy: attempted to reuse FD %d for NV_ESC_RM_MAP_MEMORY", ioctlParams.FD)
			return 0, nvgpu.NV_OK, linuxerr.EINVAL
		}
	}

	origFD := ioctlParams.FD
	ioctlParams.FD = mapFile.hostFD
	defer func() { ioctlParams.FD = origFD }()
	n, err := invoke()
	allocated := err == nil && ioctlParams.Params.Status == nvgpu.NV_OK
	if createMmapCtx {
		if allocated {
			mapFile.memmapFile.mmapLength = ioctlParams.Params.Limit + 1
			mapFile.memmapFile.memType = getMemoryType(ctx, mapFile.dev, nvgpu.NVOS33_FLAGS_CACHING_TYPE_DEFAULT)
		}
		// The caller's copy out may fault on a mapping of mapFile, whose
		// MapInternal takes mmapMu. objAdd may free a
		// GF100_TIMED_SEMAPHORE_SW whose handle the new object takes, which
		// takes clientsMu, so it runs after the unlock too.
		mapFile.memmapFile.mmapMu.Unlock()
	}
	if allocated {
		nvp.objAdd(ctx, client, ioctlParams.Params.HObjectNew, ioctlParams.Params.HClass, &miscObject{}, ioctlParams.Params.HObjectParent)
		// With display, record the mapping that mapFile now holds, as
		// rmMapMemory records one that NV_ESC_RM_MAP_MEMORY makes. Recording
		// it may take mmapMu.
		// RM leaves PMemory zero if it made no mapping, as for
		// NVOS02_FLAGS_MAPPING_NEVER_MAP. RM maps the memory with
		// NV04_MAP_MEMORY_FLAGS_NONE and fails the allocation if that
		// mapping fails, in
		// src/nvidia/interface/deprecated/rmapi_deprecated_allocmemory.c:_rmAllocMemorySystem(),
		// so the mapping is writable if mapFileWritable allows it.
		if createMmapCtx && ioctlParams.Params.PMemory != 0 && nvp.capsEnabled&nvconf.CapDisplay != 0 {
			client.recordCPUMappingLocked(&mapFile.memmapFile, ioctlParams.Params.HObjectParent, ioctlParams.Params.HObjectNew, 0, ioctlParams.Params.Limit+1, ioctlParams.Params.PMemory, mapFileWritable(mapFile))
		}
	}
	return n, nvgpu.NV_OK, err
}

func rmAllocMemorySimple(fi *frontendIoctlState, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD) (uintptr, error) {
	// These shouldn't use ioctlParams.FD; clobber it to be sure.
	origFD := ioctlParams.FD
	ioctlParams.FD = -1
	client, unlock := fi.fd.dev.nvp.getClientWithLock(fi.ctx, ioctlParams.Params.HRoot)
	if client == nil {
		ioctlParams.FD = origFD
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err == nil && ioctlParams.Params.Status == nvgpu.NV_OK {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.Params.HObjectNew, ioctlParams.Params.HClass, &miscObject{}, ioctlParams.Params.HObjectParent)
	}
	unlock()
	ioctlParams.FD = origFD
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

var madvPopulateDisabled atomicbitops.Bool

// appMirror is application memory that is pinned and mapped contiguously into
// the sentry's address space. The host driver pins pages by walking the
// caller's address space from a single base address, so callers pass it the
// mirror's address in place of the application's.
type appMirror struct {
	pinnedRanges []mm.PinnedRange

	// If m is non-zero, it is the start address of a mapping of length len
	// that is unmapped when the appMirror is released. The host driver only
	// needs the mapping while it pins the pages, but unmapping can be very
	// expensive and pinning tends to be on a critical path, so unmapping is
	// deferred.
	m   uintptr
	len uintptr
}

func (am *appMirror) release(ctx context.Context) {
	if am.m != 0 {
		if _, _, errno := unix.RawSyscall(unix.SYS_MUNMAP, am.m, am.len, 0); errno != 0 {
			ctx.Warningf("nvproxy: failed to unmap %#x-%#x: %v", am.m, am.m+am.len, errno)
		}
	}
	mm.Unpin(am.pinnedRanges)
}

// mirrorAppRange pins the application memory in ar, which must be
// page-aligned, and maps it contiguously into the sentry's address space. It
// returns the sentry address of the mirror.
func mirrorAppRange(ctx context.Context, t *kernel.Task, ar hostarch.AddrRange, at hostarch.AccessType) (appMirror, uintptr, error) {
	prs, err := t.MemoryManager().Pin(ctx, ar, at, false /* ignorePermissions */)
	am := appMirror{pinnedRanges: prs}
	releaseMirror := cleanup.Make(func() {
		am.release(ctx)
	})
	defer releaseMirror.Clean()
	if err != nil {
		return appMirror{}, 0, err
	}
	var m uintptr
	if len(prs) == 1 {
		pr := prs[0]
		ims, err := pr.File.MapInternal(memmap.FileRange{pr.Offset, pr.Offset + uint64(pr.Source.Length())}, at)
		if err != nil {
			return appMirror{}, 0, err
		}
		if ims.NumBlocks() == 1 {
			// We can use this singular internal mapping directly.
			m = ims.Head().Addr()
		}
	}
	if m == 0 {
		// Reserve a range in our address space. If ar spans at least one whole
		// huge page, give the mirror the same offset within a huge page as ar,
		// to preserve alignment for mirrored huge pages.
		resLen := uintptr(ar.Length())
		align := false
		if hugeStart, ok := ar.Start.HugeRoundUp(); ok && hugeStart < ar.End.HugeRoundDown() {
			if paddedLen := resLen + hostarch.HugePageSize - hostarch.PageSize; resLen < paddedLen {
				resLen = paddedLen
				align = true
			}
		}
		res, _, errno := unix.RawSyscall6(unix.SYS_MMAP, 0 /* addr */, resLen, unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uintptr(0) /* fd */, 0 /* offset */)
		if errno != 0 {
			return appMirror{}, 0, errno
		}
		am.m = res
		am.len = resLen
		m = res
		if align {
			m += hostarch.HugePageOffset(uintptr(ar.Start) - res)
		}
		// Mirror application mappings into the reserved range.
		sentryAddr := m
		for _, pr := range prs {
			ims, err := pr.File.MapInternal(memmap.FileRange{pr.Offset, pr.Offset + uint64(pr.Source.Length())}, at)
			if err != nil {
				return appMirror{}, 0, err
			}
			for !ims.IsEmpty() {
				im := ims.Head()
				if _, _, errno := unix.RawSyscall6(unix.SYS_MREMAP, im.Addr(), 0 /* old_size */, uintptr(im.Len()), linux.MREMAP_MAYMOVE|linux.MREMAP_FIXED, sentryAddr, 0); errno != 0 {
					return appMirror{}, 0, errno
				}
				sentryAddr += uintptr(im.Len())
				ims = ims.Tail()
			}
		}
	}
	if !madvPopulateDisabled.Load() {
		// The host driver pins mirrored pages with NV_PIN_USER_PAGES() =>
		// (Linux) mm/gup.c:pin_user_pages(), e.g. in
		// src/nvidia/arch/nvalloc/unix/src/escape.c:RmAllocOsDescriptor() =>
		// RmCreateOsDescriptor() =>
		// kernel-open/nvidia/os-mlock.c:os_lock_user_pages() and
		// kernel-open/nvidia-uvm/uvm_tools.c:map_user_pages().
		// pin_user_pages() calls is_valid_gup_args(locked=NULL), so
		// FOLL_UNLOCKABLE is *not* added to gup_flags. Consequently, if
		// pin_user_pages() needs to fault in pages, it will not unlock
		// mmap_lock while doing so.
		//
		// If another thread attempts to lock mmap_lock for writing (in this
		// context, this typically occurs when another process also tries to
		// mirror application memory and calls mmap or mremap above), that
		// thread will block until mmap_lock is released, and will also prevent
		// other threads from locking mmap_lock for reading.
		//
		// To avoid this, fault in these pages via MADV_POPULATE_READ or
		// MADV_POPULATE_WRITE, matching the access type of the pin;
		// mm/madvise.c:madvise_populate() => mm/gup.c:faultin_page_range()
		// does pass FOLL_UNLOCKABLE to __get_user_pages_locked().
		advice := unix.MADV_POPULATE_READ
		if at.Write {
			advice = unix.MADV_POPULATE_WRITE
		}
		if _, _, errno := unix.Syscall(unix.SYS_MADVISE, m, uintptr(ar.Length()), uintptr(advice)); errno != 0 {
			if !madvPopulateDisabled.Swap(true) {
				log.Infof("PERF: nvproxy: disabling MADV_POPULATE_READ/WRITE before host driver pinning: %s", errno)
			}
		}
	}
	releaseMirror.Release()
	return am, m, nil
}

func rmAllocOSDescriptor(fi *frontendIoctlState, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD) (uintptr, error) {
	// Compare src/nvidia/arch/nvalloc/unix/src/escape.c:RmAllocOsDescriptor()
	// => RmCreateOsDescriptor().
	if ioctlParams.Params.HObjectNew.Val == nvgpu.NV01_NULL_OBJECT {
		// The driver would generate a handle for the descriptor without
		// returning it, so we couldn't track the pinned memory.
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE)
	}
	at := hostarch.Read
	if (ioctlParams.Params.Flags>>nvgpu.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_SHIFT)&nvgpu.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_MASK != nvgpu.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_YES {
		at.Write = true
	}
	obj, m, status, err := pinOSDescriptor(fi, ioctlParams.Params.PMemory, ioctlParams.Params.Limit, at)
	if err != nil {
		return 0, err
	}
	if status != nvgpu.NV_OK {
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	releaseObj := cleanup.Make(obj.Release(fi.ctx))
	defer releaseObj.Clean()

	origPMemory := ioctlParams.Params.PMemory
	ioctlParams.Params.PMemory = nvgpu.P64(uint64(m))
	// NV01_MEMORY_SYSTEM_OS_DESCRIPTOR shouldn't use ioctlParams.FD; clobber
	// it to be sure.
	origFD := ioctlParams.FD
	ioctlParams.FD = -1

	client, unlock := fi.fd.dev.nvp.getClientWithLock(fi.ctx, ioctlParams.Params.HRoot)
	if client == nil {
		ioctlParams.Params.PMemory = origPMemory
		ioctlParams.FD = origFD
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err == nil && ioctlParams.Params.Status == nvgpu.NV_OK {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.Params.HObjectNew, ioctlParams.Params.HClass, obj, ioctlParams.Params.HObjectParent)
		releaseObj.Release()
		if fi.ctx.IsLogging(log.Debug) {
			fi.ctx.Debugf("nvproxy: pinned %d bytes for OS descriptor with handle %v", ioctlParams.Params.Limit+1, ioctlParams.Params.HObjectNew)
		}
	}
	unlock()
	ioctlParams.Params.PMemory = origPMemory
	ioctlParams.FD = origFD
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}

	return n, nil
}

// pinOSDescriptor pins the application memory described by an
// NV01_MEMORY_SYSTEM_OS_DESCRIPTOR allocation's address and limit, and returns
// an osDescMem owning the pin and the address of an equivalent contiguous
// mapping in the sentry. If the address or limit is invalid, it returns the
// status that the host driver would.
func pinOSDescriptor(fi *frontendIoctlState, pMemory nvgpu.P64, limit uint64, at hostarch.AccessType) (*osDescMem, uintptr, uint32, error) {
	// Compare src/nvidia/arch/nvalloc/unix/src/escape.c:RmCreateOsDescriptor().
	appAddr := addrFromP64(pMemory)
	if !appAddr.IsPageAligned() {
		return nil, 0, nvgpu.NV_ERR_NOT_SUPPORTED, nil
	}
	arLen := limit + 1
	if arLen == 0 { // integer overflow
		return nil, 0, nvgpu.NV_ERR_INVALID_LIMIT, nil
	}
	var ok bool
	arLen, ok = hostarch.PageRoundUp(arLen)
	if !ok {
		return nil, 0, nvgpu.NV_ERR_INVALID_ADDRESS, nil
	}
	appAR, ok := appAddr.ToRange(arLen)
	if !ok {
		return nil, 0, nvgpu.NV_ERR_INVALID_ADDRESS, nil
	}
	am, m, err := mirrorAppRange(fi.ctx, fi.t, appAR, at)
	if err != nil {
		return nil, 0, nvgpu.NV_OK, err
	}
	return &osDescMem{
		appMirror:      am,
		pinnedWritable: at.Write,
	}, m, nvgpu.NV_OK, nil
}

func rmDupObject(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS55_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS55Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	nvp := fi.fd.dev.nvp
	clientDst, clientSrc, unlock := nvp.getClientsWithLock(fi.ctx, ioctlParams.HClient, ioctlParams.HClientSrc)
	if clientDst == nil || clientSrc == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := frontendIoctlInvoke(fi, &ioctlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		nvp.objDup(fi.ctx, clientDst, clientSrc, ioctlParams.HObject, ioctlParams.HParent, ioctlParams.HObjectSrc)
	}
	unlock()
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// freeLocked frees the object that ioctlParams names in client, for
// NV_ESC_RM_FREE by fd. It invokes RM through invoke, unless the object exists
// only in nvproxy, which nvproxy frees without RM after RM's file and client
// checks. It returns the results of invoke and the releases to run once
// client.objsMu is unlocked. For an object that exists only in nvproxy, it
// returns EINVAL if fd is not a file of the control device, as RM refuses
// NV_ESC_RM_FREE on other files.
//
// client.objsMu must be locked.
func freeLocked(ctx context.Context, nvp *nvproxy, fd *frontendFD, client *rootClient, ioctlParams *nvgpu.NVOS00_PARAMETERS, invoke func() (uintptr, error)) (uintptr, []func(), error) {
	var (
		n   uintptr
		err error
	)
	switch {
	case !client.usedOnlyByNvproxyLocked(ioctlParams.HObjectOld):
		n, err = invoke()
	case !fd.dev.isCtlDevice():
		err = linuxerr.EINVAL
	case !nvp.fileMayUseClient(fd, client):
		ioctlParams.Status = nvgpu.NV_ERR_INVALID_CLIENT
	default:
		ioctlParams.Status = nvgpu.NV_OK
	}
	var deferReleases []func()
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		deferReleases = nvp.objFree(ctx, client, ioctlParams.HObjectOld)
	}
	return n, deferReleases, err
}

// refuseAllocOfNvproxyObjectLocked sets ioctlParams.Status for
// NV_ESC_RM_ALLOC by fd with the handle of an object in client that exists
// only in nvproxy, which RM would refuse as a duplicate if it knew the object,
// after the checks that RM makes first and that depend on neither the class
// nor the GPU. It returns EINVAL if fd is not a file of the control device,
// unless the class is NV01_EVENT_OS_EVENT, the only event class that nvproxy
// allocates, since src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl()
// refuses NV_ESC_RM_ALLOC of classes other than events on other files.
// Otherwise it sets NV_ERR_INVALID_CLIENT if fd may not use client,
// NV_ERR_OBJECT_NOT_FOUND for a parent that names no object, and
// NV_ERR_INSERT_DUPLICATE_NAME for any other allocation. The checks of
// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocResourceUnderLock()
// that depend on the class or the GPU, such as the classes its parent may
// have, also come before the duplicate in RM, and nvproxy does not make them.
//
// client.objsMu must be locked.
func refuseAllocOfNvproxyObjectLocked(nvp *nvproxy, fd *frontendFD, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS) error {
	if !fd.dev.isCtlDevice() && ioctlParams.HClass != nvgpu.NV01_EVENT_OS_EVENT {
		return linuxerr.EINVAL
	}
	_, parentFound := client.resources[ioctlParams.HObjectParent]
	switch {
	case !nvp.fileMayUseClient(fd, client):
		ioctlParams.Status = nvgpu.NV_ERR_INVALID_CLIENT
	case !parentFound:
		ioctlParams.Status = nvgpu.NV_ERR_OBJECT_NOT_FOUND
	default:
		ioctlParams.Status = nvgpu.NV_ERR_INSERT_DUPLICATE_NAME
	}
	return nil
}

func rmFree(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS00_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS00Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	client, unlock := fi.fd.dev.nvp.getClientWithLock(fi.ctx, ioctlParams.HRoot)
	if client == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, deferReleases, err := freeLocked(fi.ctx, fi.fd.dev.nvp, fi.fd, client, &ioctlParams, func() (uintptr, error) {
		return frontendIoctlInvoke(fi, &ioctlParams)
	})
	unlock()
	for _, release := range deferReleases {
		release()
	}
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmControl(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS54_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS54Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	// Cmd determines the type of Params.
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: control command %#x, object %#x", ioctlParams.Cmd, ioctlParams.HObject.Val)
	}
	if ioctlParams.Cmd&nvgpu.RM_GSS_LEGACY_MASK != 0 {
		// This is a "legacy GSS control" that is implemented by the GPU System
		// Processor (GSP). Consequently, its parameters cannot reasonably
		// contain application pointers, and the control is in any case
		// undocumented.
		// See
		// src/nvidia/src/kernel/rmapi/entry_points.c:_nv04ControlWithSecInfo()
		// =>
		// src/nvidia/interface/deprecated/rmapi_deprecated_control.c:RmDeprecatedGetControlHandler()
		// =>
		// src/nvidia/interface/deprecated/rmapi_gss_legacy_control.c:RmGssLegacyRpcCmd().
		return rmControlSimple(fi, &ioctlParams)
	}
	if (ioctlParams.Cmd>>16)&0xffff == nvgpu.NV2081_BINAPI {
		// NV2081_BINAPI forwards all control commands to the GSP in
		// src/nvidia/src/kernel/rmapi/binary_api.c:binapiControl_IMPL().
		// Consequently, its parameters cannot reasonably contain pointers.
		return rmControlSimple(fi, &ioctlParams)
	}
	// Implementers:
	// - Top two bytes of Cmd specifies class; third byte specifies category;
	// fourth byte specifies "message ID" (command within class/category).
	//   e.g. 0x800288:
	//   - Class 0x0080 => look in
	//   src/common/sdk/nvidia/inc/ctrl/ctrl0080/ctrl0080base.h for categories.
	//   - Category 0x02 => NV0080_CTRL_GPU => look in
	//   src/common/sdk/nvidia/inc/ctrl/ctrl0080/ctrl0080gpu.h for
	//   `#define NV0080_CTRL_CMD_GPU_QUERY_SW_STATE_PERSISTENCE (0x800288)`
	//   and accompanying documentation, parameter type.
	// - If this fails, or to find implementation, grep for `methodId=.*0x<Cmd
	// in lowercase hex without leading 0s>` to find entry in g_*_nvoc.c;
	// implementing function is is "pFunc".
	// - Add symbol definition to //pkg/abi/nvgpu. Parameter type definition is
	// only required for non-simple commands.
	// - Add handling below.
	result, err := fi.fd.dev.nvp.abi.controlCmd[ioctlParams.Cmd].handle(fi, &ioctlParams)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			fi.ctx.Warningf("nvproxy: %v for control command %#x (paramsSize=%d)", handleErr, ioctlParams.Cmd, ioctlParams.ParamsSize)
			// See src/nvidia/src/libraries/resserv/src/rs_resource.c:resControlLookup_IMPL()
			// when pEntry is null.
			ioctlParams.Status = nvgpu.NV_ERR_NOT_SUPPORTED
			_, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
			return 0, err
		}
	}
	return result, err
}

func rmControlSimple(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	if ioctlParams.ParamsSize == 0 {
		if ioctlParams.Params != 0 {
			return 0, linuxerr.EINVAL
		}
		return rmControlInvoke[byte](fi, ioctlParams, nil)
	}
	if ioctlParams.Params == 0 {
		return 0, linuxerr.EINVAL
	}
	if ioctlParams.ParamsSize > nvgpu.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE {
		return 0, linuxerr.EINVAL
	}

	ctrlParams := make([]byte, ioctlParams.ParamsSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Params), ctrlParams); err != nil {
		return 0, err
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Params), ctrlParams); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlHasFrontendFD[Params any, PtrParams hasFrontendFDPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParamsValue Params
	ctrlParams := PtrParams(&ctrlParamsValue)
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origFD := ctrlParams.GetFrontendFD()
	ctlFileGeneric, _ := fi.t.FDTable().Get(origFD)
	if ctlFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer ctlFileGeneric.DecRef(fi.ctx)
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ctrlParams.SetFrontendFD(ctlFile.hostFD)
	n, err := rmControlInvoke(fi, ioctlParams, ctrlParams)
	ctrlParams.SetFrontendFD(origFD)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

// ctrlOsUnixMemacctGetLimits translates cgroupFd. Compare
// src/nvidia/arch/nvalloc/unix/src/os.c:cliresCtrlCmdOsUnixMemacctGetLimits_IMPL().
func ctrlOsUnixMemacctGetLimits(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origCgroupFD := ctrlParams.CgroupFD
	if origCgroupFD != nvgpu.NV0000_CTRL_CMD_OS_UNIX_MEMACCT_CURRENT_PROCESS {
		// The driver only accepts cgroup v2 directory FDs; see (Linux)
		// kernel/cgroup/cgroup.c:cgroup_get_from_fd().
		if _, err := fi.t.GetCgroup2NodeFromFD(uint64(origCgroupFD)); err != nil {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
		}
		// The sentry's cgroup is the nearest host ancestor of every sandbox
		// cgroup, and is what the driver uses for CURRENT_PROCESS.
		ctrlParams.CgroupFD = nvgpu.NV0000_CTRL_CMD_OS_UNIX_MEMACCT_CURRENT_PROCESS
	}

	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	ctrlParams.CgroupFD = origCgroupFD
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlMemoryMulticastFabricAttachGPU(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV00FD_CTRL_ATTACH_GPU_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origDevDescriptor := ctrlParams.DevDescriptor
	devDescriptor, _ := fi.t.FDTable().Get(int32(origDevDescriptor))
	if devDescriptor == nil {
		return 0, linuxerr.EINVAL
	}
	defer devDescriptor.DecRef(fi.ctx)
	devDesc, ok := devDescriptor.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ctrlParams.DevDescriptor = uint64(devDesc.hostFD)
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	ctrlParams.DevDescriptor = origDevDescriptor
	// Note that ctrlParams.CopyOut() is not called here because
	// NV00FD_CTRL_ATTACH_GPU_PARAMS is an input-only parameter.
	return n, err
}

// Check parameter size against the limit of how much can be copied in. It
// returns true if the param size is within limit. If not, caller should return
// NV_ERR_INVALID_ARGUMENT status to the application. Compare
// src/nvidia/src/kernel/rmapi/param_copy.c:rmapiParamsAcquire().
// To find `numElems` and `sizeOfElem` values for a given control command, see
// src/nvidia/src/kernel/rmapi/embedded_param_copy.c:embeddedParamCopyIn() =>
// case <CONTROL CMD> => RMAPI_PARAM_COPY_INIT(..., numElems, sizeOfElem).
func rmapiParamsSizeCheck(numElems uint32, sizeOfElem uint32) bool {
	if numElems == 0 {
		// The individual implementations of rmapi commands return
		// NV_ERR_INVALID_ARGUMENT when numElems is 0. Some examples are:
		// - subdeviceCtrlCmdFbGetInfo_IMPL()
		// - deviceCtrlCmdKGrGetInfo_IMPL() => _kgraphicsCtrlCmdGrGetInfoV2()
		return false
	}
	// Cast to uint64 to handle overflows. In the driver, this is handled by
	// portSafeMulU32().
	return uint64(numElems)*uint64(sizeOfElem) <= nvgpu.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE
}

func ctrlClientSystemGetBuildVersion(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	if ctrlParams.PDriverVersionBuffer == 0 || ctrlParams.PVersionBuffer == 0 || ctrlParams.PTitleBuffer == 0 {
		// No strings are written if any are null. See
		// src/nvidia/interface/deprecated/rmapi_deprecated_control.c:V2_CONVERTER(_NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION).
		return ctrlClientSystemGetBuildVersionInvoke(fi, ioctlParams, &ctrlParams, nil, nil, nil)
	}

	// Need to buffer strings for copy-out.
	if ctrlParams.SizeOfStrings == 0 {
		return 0, linuxerr.EINVAL
	}
	// The driver internally uses NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION_V2 to
	// fetch the version strings, which has a maximum string size limit. Any
	// extra buffer space provided by the user is ignored.
	ctrlParams.SizeOfStrings = min(ctrlParams.SizeOfStrings, nvgpu.NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_V2_MAX_STRING_SIZE)
	driverVersionBuf := make([]byte, ctrlParams.SizeOfStrings)
	versionBuf := make([]byte, ctrlParams.SizeOfStrings)
	titleBuf := make([]byte, ctrlParams.SizeOfStrings)
	n, err := ctrlClientSystemGetBuildVersionInvoke(fi, ioctlParams, &ctrlParams, &driverVersionBuf[0], &versionBuf[0], &titleBuf[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ctrlParams.PDriverVersionBuffer), driverVersionBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ctrlParams.PVersionBuffer), versionBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ctrlParams.PTitleBuffer), titleBuf); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlGetNvU32List(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.RmapiParamNvU32List
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	var list []uint32
	if ctrlParams.List != 0 {
		if !rmapiParamsSizeCheck(ctrlParams.NumElems, 4 /* sizeof(NvU32) */) {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
		}
		list = make([]uint32, ctrlParams.NumElems)
		if _, err := primitive.CopyUint32SliceIn(fi.t, addrFromP64(ctrlParams.List), list); err != nil {
			return 0, err
		}
	}
	return ctrlGetNvU32ListInvoke(fi, ioctlParams, &ctrlParams, list)
}

func ctrlDevGetCaps(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0080_CTRL_GET_CAPS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	if !rmapiParamsSizeCheck(ctrlParams.CapsTblSize, 1) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	capsTbl := make([]byte, ctrlParams.CapsTblSize)
	// No need to copy into capsTbl from ctrlParams.CapsTbl. All callers specify
	// RMAPI_PARAM_COPY_FLAGS_SKIP_COPYIN and RMAPI_PARAM_COPY_FLAGS_ZERO_BUFFER
	// in src/nvidia/src/kernel/rmapi/embedded_param_copy.c:embeddedParamCopyIn().
	return ctrlDevGRGetCapsInvoke(fi, ioctlParams, &ctrlParams, capsTbl)
}

func ctrlRegisterVASpace(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV503C_CTRL_REGISTER_VA_SPACE_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	client, unlock := fi.fd.dev.nvp.getClientWithLock(fi.ctx, ioctlParams.HClient)
	if client == nil {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		// src/nvidia/src/kernel/gpu/bus/third_party_p2p.c:CliAddThirdPartyP2PVASpace()
		// => refAddDependant()
		// CliDelThirdPartyP2PVASpace() retains this dependency on unregister.
		client.objAddDep(ioctlParams.HObject, ctrlParams.HVASpace)
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

// ctrlNvencSwSessionUpdateInfo translates the embedded timestamp buffer. Compare
// src/nvidia/src/kernel/gpu/nvenc/nvencsessionctrl.c:nvencsessionCtrlCmdNvencSwSessionUpdateInfo_IMPL().
func ctrlNvencSwSessionUpdateInfo(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NVA0BC_CTRL_NVENC_SW_SESSION_UPDATE_INFO_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	// rmapi/param_copy.c:rmapiParamsAcquire() requires the embedded pointer
	// and size to be either both zero or both nonzero.
	if ctrlParams.TimestampBufferSize > nvgpu.NVA0BC_CTRL_CMD_NVENC_MAX_BUFFER_ENTRIES ||
		(ctrlParams.TimestampBufferSize == 0) != (ctrlParams.TimestampBuffer == 0) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	var timestampBuffer []byte
	if ctrlParams.TimestampBufferSize != 0 {
		timestampBuffer = make([]byte, int(ctrlParams.TimestampBufferSize)*(*nvgpu.NVA0BC_CTRL_NVENC_TIMESTAMP)(nil).SizeBytes())
	}
	n, err := ctrlNvencSwSessionUpdateInfoInvoke(fi, ioctlParams, &ctrlParams, timestampBuffer)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlSubdevFIFODisableChannels(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV2080_CTRL_FIFO_DISABLE_CHANNELS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	// This pointer must be NULL; see
	// src/nvidia/src/kernel/gpu/fifo/kernel_fifo_ctrl.c:subdeviceCtrlCmdFifoDisableChannels_IMPL().
	// Consequently, we don't need to translate it, but we do want to ensure
	// that it actually is NULL.
	if ctrlParams.PRunlistPreemptEvent != 0 {
		return 0, linuxerr.EINVAL
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlGpuGetIDInfo(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	// szName is not used anywhere in the driver, so we explicitly set it to null.
	// See src/nvidia/src/kernel/gpu_mgr/gpu_mgr.c::gpumgrGetGpuIdInfo().
	ctrlParams.SzName = 0

	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	if err != nil {
		return n, err
	}
	_, err = ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params))
	return n, err
}

func rmAlloc(fi *frontendIoctlState) (uintptr, error) {
	var isNVOS64 bool
	switch fi.ioctlParamsSize {
	case nvgpu.SizeofNVOS21Parameters:
	case nvgpu.SizeofNVOS64Parameters:
		isNVOS64 = true
	default:
		return 0, linuxerr.EINVAL
	}
	// Copy in parameters and convert to NVOS64Parameters, which is a super
	// set of all parameter types we support.
	buf := nvgpu.GetRmAllocParamObj(isNVOS64)
	if _, err := buf.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	ioctlParams := buf.ToOS64()

	// hClass determines the type of pAllocParms.
	if err := fixupHClass(fi, &ioctlParams); err != nil {
		return 0, err
	}
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: allocation class %v", ioctlParams.HClass)
	}
	// Implementers:
	// - To map hClass to a symbol, look in
	// src/nvidia/generated/g_allclasses.h.
	// - See src/nvidia/src/kernel/rmapi/resource_list.h for table mapping class
	// ("External Class") to the type of pAllocParms ("Alloc Param Info") and
	// the class whose constructor interprets it ("Internal Class").
	// - Add symbol and parameter type definitions to //pkg/abi/nvgpu.
	// - Check constructor for calls to refAddDependant(),
	// sessionAddDependant(), or sessionAddDependency(), which need to be
	// mirrored by dependencies in the call to nvproxy.objAddLocked().
	// - Add handling below.
	result, err := fi.fd.dev.nvp.abi.allocationClass[ioctlParams.HClass].handle(fi, &ioctlParams, isNVOS64)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			fi.ctx.Warningf("nvproxy: %v for allocation class %v", handleErr, ioctlParams.HClass)
			// Compare
			// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocResourceUnderLock(),
			// when RsResInfoByExternalClassId() is null.
			ioctlParams.Status = nvgpu.NV_ERR_INVALID_CLASS
			outIoctlParams := nvgpu.GetRmAllocParamObj(isNVOS64)
			outIoctlParams.FromOS64(ioctlParams)
			// Any copy-out error from
			// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocApiCopyOut() is
			// discarded.
			outIoctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
			return 0, nil
		}
	}
	return result, err
}

// See src/nvidia/src/kernel/rmapi/alloc_free.c:_fixupAllocParams().
func fixupHClass(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS) error {
	// "NV01_EVENT isn't a valid class to allocate so overwrite it with the
	// subclass from the event params."
	if ioctlParams.HClass == nvgpu.NV01_EVENT {
		var allocParams nvgpu.NV0005_ALLOC_PARAMETERS
		if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
			return err
		}
		if ioctlParams.HClass != allocParams.HClass {
			if log.IsLogging(log.Debug) {
				fi.ctx.Debugf("nvproxy: overwriting allocation class %#08x with %#08x", ioctlParams.HClass, allocParams.HClass)
			}
			ioctlParams.HClass = allocParams.HClass
		}
	}
	return nil
}

// rmAllocSimple implements NV_ESC_RM_ALLOC for classes whose parameters don't
// contain any pointers or file descriptors requiring translation, and whose
// objects require no special handling and depend only on their parents.
//
// Unlike frontendIoctlSimple and rmControlSimple, rmAllocSimple requires the
// parameter type since the parameter's size is otherwise unknown.
func rmAllocSimple[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams[Params, PtrParams](fi, ioctlParams, isNVOS64, addSimpleObjDepParentLocked)
}

// addSimpleObjDepParentLocked implements rmAllocInvoke.addObjLocked for
// classes that require no special handling and depend only on their parents.
func addSimpleObjDepParentLocked[Params any](fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) {
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent)
}

func rmAllocSimpleParams[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool, objAddLocked func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params)) (uintptr, error) {
	if ioctlParams.PAllocParms == 0 {
		return rmAllocInvoke[Params](fi, ioctlParams, nil, isNVOS64, objAddLocked)
	}

	var allocParamsValue Params
	allocParams := PtrParams(&allocParamsValue)
	// The driver derives the alloc param size from the class and ignores the
	// client-supplied ioctlParams.ParamsSize; see
	// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocApiCopyIn() =>
	// rmapiGetClassAllocParamSize(). nvproxy copies in the fixed-size struct for
	// the class, so ParamsSize needs no validation.
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	n, err := rmAllocInvoke(fi, ioctlParams, allocParams, isNVOS64, objAddLocked)
	if err != nil {
		return n, err
	}
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocNoParams(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocInvoke[byte](fi, ioctlParams, nil, isNVOS64, addSimpleObjDepParentLocked)
}

// rmAllocEventBuffer handles NV_EVENT_BUFFER allocation.
func rmAllocEventBuffer(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV_EVENT_BUFFER_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	if allocParams.HBufferHeader.Val == 0 {
		fi.ctx.Warningf("nvproxy: rejecting NV_EVENT_BUFFER allocation with HBufferHeader == 0 (no translation available)")
		return 0, linuxerr.EINVAL
	}

	// notificationHandle is a frontend FD, which the driver translates for
	// non-kernel clients; 0 leaves the event buffer without a notification
	// handle. See
	// src/nvidia/src/kernel/rmapi/event_buffer.c:eventbufferConstruct_IMPL()
	// => osUserHandleToKernelPtr().
	origNotificationHandle := allocParams.NotificationHandle
	if origNotificationHandle != 0 {
		eventFileGeneric, _ := fi.t.FDTable().Get(int32(origNotificationHandle))
		if eventFileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		defer eventFileGeneric.DecRef(fi.ctx)
		eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		allocParams.NotificationHandle = uint64(eventFile.hostFD)
	}

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_EVENT_BUFFER_ALLOC_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent, allocParams.HBufferHeader, allocParams.HRecordBuffer, allocParams.HVardataBuffer)
	})
	if err != nil {
		return n, err
	}

	allocParams.NotificationHandle = origNotificationHandle
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocRootClient(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	if !ioctlParams.HClass.IsRootClient() {
		panic(fmt.Sprintf("rmAllocRootClient() was invoked with HClass whose IsRootClient()==false: %#x", ioctlParams.HClass))
	}
	fi.fd.registerMu.Lock()
	defer fi.fd.registerMu.Unlock()
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, _ *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.Handle) {
		addRootClient(fi.ctx, fi.fd, newRootClient(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectNew, ioctlParams.HClass)
	})
}

// addRootClient adds client, which RM allocated through fd with handle h and
// class, to nvproxy. RM identifies the client's allocator by fd's control
// file, in src/nvidia/src/kernel/rmapi/client.c:rmclientConstruct_IMPL().
//
// fd.registerMu must be locked.
func addRootClient(ctx context.Context, fd *frontendFD, client *rootClient, h nvgpu.Handle, class nvgpu.ClassID) {
	nvp := fd.dev.nvp
	// Record the root object under client.objsMu before publishing client in
	// nvp.clients, so that a lookup of the client finds its root object.
	client.objsMu.Lock()
	defer client.objsMu.Unlock()
	nvp.objAdd(ctx, client, h, class, client, nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT} /* parentH */)
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	client.controlFile = fd.controlFileLocked()
	if _, ok := nvp.clients[h]; ok {
		ctx.Warningf("nvproxy: client handle %v already in use", h)
	}
	nvp.clients[h] = client
	if fd.clients == nil {
		fd.clients = make(map[*rootClient]struct{})
	}
	fd.clients[client] = struct{}{}
}

func rmAllocEventOSEvent(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV0005_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	eventFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.Data))
	if eventFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer eventFileGeneric.DecRef(fi.ctx)
	eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	origData := allocParams.Data
	allocParams.Data = nvgpu.P64(uint64(eventFile.hostFD))

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV0005_ALLOC_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent)
	})
	if err != nil {
		return n, err
	}

	allocParams.Data = origData
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMemoryVirtual(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addMemoryVirtualLocked)
}

// addMemoryVirtualLocked records a NV01_MEMORY_VIRTUAL that RM allocated, with
// the VA space that it keeps and depends on.
func addMemoryVirtualLocked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_MEMORY_VIRTUAL_ALLOCATION_PARAMS) {
	// See
	// src/nvidia/src/kernel/mem_mgr/virt_mem_range.c:vmrangeConstruct_IMPL()
	// => refAddDependant().
	hvaSpace := allocParams.HVASpace
	if allocParams.HVASpace.Val == nvgpu.NV_MEMORY_VIRTUAL_SYSMEM_DYNAMIC_HVASPACE {
		// hvaSpace is not added as a dependency when it is
		// NV_MEMORY_VIRTUAL_SYSMEM_DYNAMIC_HVASPACE or NV01_NULL_OBJECT. Set it
		// to NV01_NULL_OBJECT, which is ignored in nvp.objAdd().
		hvaSpace.Val = nvgpu.NV01_NULL_OBJECT
	}
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, hvaSpace)
}

// rmAllocMemoryVirtualNV50 handles NV_ESC_RM_ALLOC of NV50_MEMORY_VIRTUAL.
func rmAllocMemoryVirtualNV50(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addMemoryVirtualNV50Locked)
}

// addMemoryVirtualNV50Locked records a NV50_MEMORY_VIRTUAL that RM allocated,
// with the VA space that
// src/nvidia/src/kernel/mem_mgr/virtual_mem.c:virtmemConstruct_IMPL() keeps
// and makes a dependency with refAddDependant().
func addMemoryVirtualNV50Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_MEMORY_ALLOCATION_PARAMS) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
}

// rmAllocMemoryVirtualNV50V545 is the same as rmAllocMemoryVirtualNV50, but
// for 545.23.06.
func rmAllocMemoryVirtualNV50V545(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addMemoryVirtualNV50V545Locked)
}

// addMemoryVirtualNV50V545Locked is the same as addMemoryVirtualNV50Locked,
// but for 545.23.06.
func addMemoryVirtualNV50V545Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
}

func rmAllocSMDebuggerSession(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV83DE_ALLOC_PARAMETERS) {
		// Compare
		// src/nvidia/src/kernel/gpu/gr/kernel_sm_debugger_session.c:ksmdbgssnConstruct_IMPL()
		// => _ShareDebugger() => sessionAddDependency/sessionAddDependant();
		// the driver indirects through a per-KernelGraphicsObject
		// RmDebuggerSession, which we elide for dependency tracking.
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HClass3DObject)
	})
}

func rmAllocContextDMA(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CONTEXT_DMA_ALLOCATION_PARAMS) {
		// See
		// src/nvidia/src/kernel/gpu/mem_mgr/context_dma.c:ctxdmaConstruct_IMPL()
		// => refAddDependant().
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HMemory)
	})
}

func rmAllocChannelGroup(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addChannelGroupLocked)
}

// addChannelGroupLocked records a channel group that RM allocated, with the VA
// space that it keeps and depends on.
func addChannelGroupLocked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS) {
	// See
	// src/nvidia/src/kernel/gpu/fifo/kernel_channel_group_api.c:kchangrpapiConstruct_IMPL()
	// => refAddDependant().
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
	// Note: When the channel group's engine type is GR, which is always
	// true unless MIG is enabled, kchangrpapiConstruct_IMPL() constructs a
	// KERNEL_GRAPHICS_CONTEXT whose lifetime is the same as the channel
	// group's (the graphics context is freed when the channel group is).
	// Channels, context shares, and graphics objects depend on this
	// graphics context rather than the channel group. Consequently, if MIG
	// is enabled, these might not depend on the channel group at all.
	// Since nvproxy currently does not support MIG, we represent these
	// dependencies as unconditionally on the channel group instead.
}

// rmAllocChannelGroupV615 is the same as rmAllocChannelGroup, but for
// 615.71.09.
func rmAllocChannelGroupV615(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addChannelGroupV615Locked)
}

// addChannelGroupV615Locked is the same as addChannelGroupLocked, but for
// 615.71.09.
func addChannelGroupV615Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V615) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
}

// rmAllocChannelGroupV620 is the same as rmAllocChannelGroup, but for
// 620.70.06.
func rmAllocChannelGroupV620(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addChannelGroupV620Locked)
}

// addChannelGroupV620Locked is the same as addChannelGroupLocked, but for
// 620.70.06.
func addChannelGroupV620Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V620) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
}

func rmAllocChannel(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addChannelLocked)
}

// addChannelLocked records a channel that RM allocated, with the VA space that
// it keeps, as channelVASpaceLocked picks it.
func addChannelLocked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_ALLOC_PARAMS) {
	// See
	// src/nvidia/src/kernel/gpu/fifo/kernel_channel.c:kchannelConstruct_IMPL()
	// => refAddDependant(). The channel's parent may be a device or
	// channel group; if it is a channel group then the channel depends on
	// it via the parent relationship, and if it is not a channel group
	// then kchannelConstruct_IMPL() constructs one internally and frees it
	// when the channel is destroyed, so either way no separate dependency
	// is required.
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = client.channelVASpaceLocked(ioctlParams.HObjectParent, allocParams.HContextShare, allocParams.HVASpace)
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace, allocParams.HContextShare)
}

// rmAllocChannelV570 is the same as rmAllocChannel, but for 570.86.15.
func rmAllocChannelV570(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addChannelV570Locked)
}

// addChannelV570Locked is the same as addChannelLocked, but for 570.86.15.
func addChannelV570Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_ALLOC_PARAMS_V570) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = client.channelVASpaceLocked(ioctlParams.HObjectParent, allocParams.HContextShare, allocParams.HVASpace)
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace, allocParams.HContextShare)
}

// rmAllocChannelV610 is the same as rmAllocChannel, but for 610.43.02.
func rmAllocChannelV610(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addChannelV610Locked)
}

// addChannelV610Locked is the same as addChannelLocked, but for 610.43.02.
func addChannelV610Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_ALLOC_PARAMS_V610) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = client.channelVASpaceLocked(ioctlParams.HObjectParent, allocParams.HContextShare, allocParams.HVASpace)
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace, allocParams.HContextShare)
}

func rmAllocContextShare(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addContextShareLocked)
}

// addContextShareLocked records a context share that RM allocated, with the VA
// space that it keeps and depends on.
func addContextShareLocked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CTXSHARE_ALLOCATION_PARAMETERS) {
	// See
	// src/nvidia/src/kernel/gpu/fifo/kernel_ctxshare.c:kctxshareapiConstruct_IMPL()
	// => refAddDependant(). The context share's parent is the channel
	// group, so (given that we are representing graphics context
	// dependencies as channel group dependencies) no separate dependency
	// is required.
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
}

// rmAllocContextShareV620 is the same as rmAllocContextShare, but for
// 620.70.06.
func rmAllocContextShareV620(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, addContextShareV620Locked)
}

// addContextShareV620Locked is the same as addContextShareLocked, but for
// 620.70.06.
func addContextShareV620Locked(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CTXSHARE_ALLOCATION_PARAMETERS_V620) {
	obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	obj.vaSpace = allocParams.HVASpace
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, allocParams.HVASpace)
}

func rmAllocIMEXSession(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV00F1_ALLOCATION_PARAMETERS
	// As in rmAllocSimpleParams(), the driver ignores ioctlParams.ParamsSize and
	// derives the param size from the class, so it is not validated here.
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}

	origCapDescriptor := allocParams.CapDescriptor
	capsFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.CapDescriptor))
	if capsFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer capsFileGeneric.DecRef(fi.ctx)
	capsFile, ok := capsFileGeneric.Impl().(*openOnlyFD)
	if !ok {
		fi.ctx.Warningf("nvproxy: rmAllocIMEXSession got capDescriptor file of incompatible type %T", capsFileGeneric.Impl())
		return 0, linuxerr.EINVAL
	}
	allocParams.CapDescriptor = uint64(capsFile.hostFD)

	origEventFD := allocParams.POsEvent
	eventFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.POsEvent))
	if eventFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer eventFileGeneric.DecRef(fi.ctx)
	eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	allocParams.POsEvent = nvgpu.P64(uint64(eventFile.hostFD))

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV00F1_ALLOCATION_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent)
	})
	if err != nil {
		return n, err
	}

	allocParams.CapDescriptor = origCapDescriptor
	allocParams.POsEvent = origEventFD
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMNCCSession(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV77CC_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}

	origCapDescriptor := allocParams.CapDescriptor
	capsFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.CapDescriptor))
	if capsFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer capsFileGeneric.DecRef(fi.ctx)
	capsFile, ok := capsFileGeneric.Impl().(*openOnlyFD)
	if !ok {
		fi.ctx.Warningf("nvproxy: rmAllocMNCCSession got capDescriptor file of incompatible type %T", capsFileGeneric.Impl())
		return 0, linuxerr.EINVAL
	}
	allocParams.CapDescriptor = uint64(capsFile.hostFD)

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV77CC_ALLOC_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent)
	})
	if err != nil {
		return n, err
	}

	allocParams.CapDescriptor = origCapDescriptor
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMulticastFabric[Params any, PtrParams hasPOsEventPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParamsValue Params
	allocParams := PtrParams(&allocParamsValue)
	// As in rmAllocSimpleParams(), the driver ignores ioctlParams.ParamsSize and
	// derives the param size from the class, so it is not validated here.
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}

	// pOsEvent is optional; only translate it if the sandbox supplied one.
	// See src/nvidia/src/kernel/mem_mgr/mem_multicast_fabric.c:_memMulticastFabricDescriptorEnqueueWait().
	origEventFD := allocParams.GetPOsEvent()
	if origEventFD != 0 {
		eventFileGeneric, _ := fi.t.FDTable().Get(int32(origEventFD))
		if eventFileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		defer eventFileGeneric.DecRef(fi.ctx)
		eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		allocParams.SetPOsEvent(nvgpu.P64(uint64(eventFile.hostFD)))
	}

	n, err := rmAllocInvoke(fi, ioctlParams, allocParams, isNVOS64, addSimpleObjDepParentLocked)
	if err != nil {
		return n, err
	}

	allocParams.SetPOsEvent(origEventFD)
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

// See src/nvidia/interface/deprecated/rmapi_deprecated_misc.c:RmDeprecatedIdleChannels().
func rmIdleChannels(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS30_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS30Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	if ioctlParams.NumChannels == 0 {
		return rmIdleChannelsInvoke(fi, &ioctlParams, nil, nil, nil)
	}
	if !rmapiParamsSizeCheck(ioctlParams.NumChannels, 4 /* sizeof(NvU32) */) {
		log.Warningf("nvproxy: NV_ESC_RM_IDLE_CHANNELS: NumChannels %d is too large", ioctlParams.NumChannels)
		return 0, linuxerr.EINVAL
	}
	bufferSize := ioctlParams.NumChannels * 4
	clientsBuf := make([]byte, bufferSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Clients), clientsBuf); err != nil {
		return 0, err
	}
	devicesBuf := make([]byte, bufferSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Devices), devicesBuf); err != nil {
		return 0, err
	}
	channelsBuf := make([]byte, bufferSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Channels), channelsBuf); err != nil {
		return 0, err
	}
	n, err := rmIdleChannelsInvoke(fi, &ioctlParams, &clientsBuf[0], &devicesBuf[0], &channelsBuf[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Clients), clientsBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Devices), devicesBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Channels), channelsBuf); err != nil {
		return n, err
	}
	return n, nil
}

func rmVidHeapControl(fi *frontendIoctlState) (uintptr, error) {
	return rmVidHeapControlCommon(fi, false /* allowAllocOSDescriptor */)
}

// rmVidHeapControlWithOSDescriptor is rmVidHeapControl for drivers on which
// NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR can be passed through.
func rmVidHeapControlWithOSDescriptor(fi *frontendIoctlState) (uintptr, error) {
	return rmVidHeapControlCommon(fi, true /* allowAllocOSDescriptor */)
}

func rmVidHeapControlCommon(fi *frontendIoctlState, allowAllocOSDescriptor bool) (uintptr, error) {
	var ioctlParams nvgpu.NVOS32_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS32Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	// Function determines the type of Data.
	if fi.ctx.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: VID_HEAP_CONTROL function %d", ioctlParams.Function)
	}
	// See
	// src/nvidia/interface/deprecated/rmapi_deprecated_vidheapctrl.c:rmVidHeapControlTable
	// for implementation.
	switch ioctlParams.Function {
	case nvgpu.NVOS32_FUNCTION_ALLOC_SIZE:
		return rmVidHeapControlAllocSize(fi, &ioctlParams)
	case nvgpu.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR:
		if allowAllocOSDescriptor {
			return rmVidHeapControlAllocOSDescriptor(fi, &ioctlParams)
		}
	}
	fi.ctx.Warningf("nvproxy: %s for VID_HEAP_CONTROL function %d", errUndefinedHandler.Error(), ioctlParams.Function)
	return 0, linuxerr.EINVAL
}

func rmMapMemory(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlNVOS33ParametersWithFD
	if fi.ioctlParamsSize != nvgpu.SizeofIoctlNVOS33ParametersWithFD {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	mapFileGeneric, _ := fi.t.FDTable().Get(ioctlParams.FD)
	if mapFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer mapFileGeneric.DecRef(fi.ctx)
	mapFile, ok := mapFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	n, err := mapMemoryAndRecord(fi.ctx, fi.fd.dev.nvp, fi.fd, mapFile, &ioctlParams, func() (uintptr, error) {
		return rmMapMemoryInvoke(fi, mapFile, &ioctlParams)
	})
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}

	return n, nil
}

// mapMemoryAndRecord makes the NV_ESC_RM_MAP_MEMORY of ioctlParams through
// mapFile on behalf of callingFile with invoke, which invokes RM, and returns
// invoke's results. With display, it records a successful mapping, through
// which nvproxy makes writes that RM makes through its kernel mapping of the
// memory. An RM-reported failure at a mapped address, by a caller that passes
// strict file-client validation, makes the memory ineligible for lookup until it
// is freed, since rollback may have removed an older mapping. The
// calling file's registerMu is held across the ioctl and record update, so
// registration cannot change the caller identity. The client's objsMu is held
// across the ioctl, so the memory cannot be freed and its handle reused before
// the record.
func mapMemoryAndRecord(ctx context.Context, nvp *nvproxy, callingFile, mapFile *frontendFD, ioctlParams *nvgpu.IoctlNVOS33ParametersWithFD, invoke func() (uintptr, error)) (uintptr, error) {
	if nvp.capsEnabled&nvconf.CapDisplay != 0 {
		callingFile.registerMu.Lock()
		defer callingFile.registerMu.Unlock()
	}
	var client *rootClient
	unlock := func() {}
	if nvp.capsEnabled&nvconf.CapDisplay != 0 {
		if c, u := nvp.getClientWithLock(ctx, ioctlParams.Params.HClient); c != nil {
			client, unlock = c, u
		}
	}
	defer unlock()
	n, err := invoke()
	if err == nil && client != nil {
		if ioctlParams.Params.Status == nvgpu.NV_OK {
			writable := ioctlParams.Params.Flags&nvgpu.NVOS33_FLAGS_ACCESS_MASK != nvgpu.NVOS33_FLAGS_ACCESS_READ_ONLY && mapFileWritable(mapFile)
			client.recordCPUMappingLocked(&mapFile.memmapFile, ioctlParams.Params.HDevice, ioctlParams.Params.HMemory, ioctlParams.Params.Offset, ioctlParams.Params.Length, ioctlParams.Params.PLinearAddress, writable)
		} else if nvp.fileMayUseClient(callingFile, client) {
			client.makeCPUMappingsAmbiguousLocked(ioctlParams.Params.HMemory, ioctlParams.Params.PLinearAddress)
		}
	}
	return n, err
}

// rmUnmapMemory implements NV_ESC_RM_UNMAP_MEMORY.
func rmUnmapMemory(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS34_PARAMETERS
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	n, err := unmapMemoryAndForget(fi.ctx, fi.fd.dev.nvp, &ioctlParams, func() (uintptr, error) {
		return frontendIoctlInvoke(fi, &ioctlParams)
	})
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// unmapMemoryAndForget makes the NV_ESC_RM_UNMAP_MEMORY of ioctlParams with
// invoke, which invokes RM, and returns invoke's results. With display, it
// forgets the CPU mapping that rmMapMemory or rmAllocMemorySystem recorded at
// the address that RM unmaps. The client's objsMu is held across the ioctl, so
// the records match RM's order of maps and unmaps.
func unmapMemoryAndForget(ctx context.Context, nvp *nvproxy, ioctlParams *nvgpu.NVOS34_PARAMETERS, invoke func() (uintptr, error)) (uintptr, error) {
	var client *rootClient
	unlock := func() {}
	if nvp.capsEnabled&nvconf.CapDisplay != 0 {
		if c, u := nvp.getClientWithLock(ctx, ioctlParams.HClient); c != nil {
			client, unlock = c, u
		}
	}
	defer unlock()
	n, err := invoke()
	if err == nil && client != nil && ioctlParams.Status == nvgpu.NV_OK {
		client.forgetCPUMappingLocked(ioctlParams.HMemory, ioctlParams.PLinearAddress)
	}
	return n, err
}

// rmUpdateDeviceMappingInfo implements NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO.
func rmUpdateDeviceMappingInfo(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS56_PARAMETERS
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	n, err := updateDeviceMappingInfoAndRecord(fi.ctx, fi.fd.dev.nvp, &ioctlParams, func() (uintptr, error) {
		return frontendIoctlInvoke(fi, &ioctlParams)
	})
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// updateDeviceMappingInfoAndRecord makes the
// NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO of ioctlParams with invoke, which
// invokes RM, and returns invoke's results. With display, it carries the
// address that RM names the updated CPU mapping by into the record that
// rmMapMemory or rmAllocMemorySystem made of it. The client's objsMu is held
// across the ioctl, so the records match RM's order of maps, updates and
// unmaps.
func updateDeviceMappingInfoAndRecord(ctx context.Context, nvp *nvproxy, ioctlParams *nvgpu.NVOS56_PARAMETERS, invoke func() (uintptr, error)) (uintptr, error) {
	var client *rootClient
	unlock := func() {}
	if nvp.capsEnabled&nvconf.CapDisplay != 0 {
		if c, u := nvp.getClientWithLock(ctx, ioctlParams.HClient); c != nil {
			client, unlock = c, u
		}
	}
	defer unlock()
	n, err := invoke()
	if err == nil && client != nil && ioctlParams.Status == nvgpu.NV_OK {
		client.updateCPUMappingLocked(ioctlParams.HMemory, ioctlParams.POldCPUAddress, ioctlParams.PNewCPUAddress)
	}
	return n, err
}

// mapFileWritable returns true if mapFile is open for reading and writing,
// which a shared writable mmap of its host file needs. RM gives a file of any
// open mode an mmap context, in
// src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl(), so a CPU mapping
// through a file without both is not writable whatever its access flags say.
func mapFileWritable(mapFile *frontendFD) bool {
	return mapFile.vfsfd.IsReadable() && mapFile.vfsfd.IsWritable()
}

// rmMapMemoryInvoke invokes NV_ESC_RM_MAP_MEMORY for mapFile, the file that
// the application maps the memory through, and records the mapping's length
// and memory type in it.
func rmMapMemoryInvoke(fi *frontendIoctlState, mapFile *frontendFD, ioctlParams *nvgpu.IoctlNVOS33ParametersWithFD) (uintptr, error) {
	mapFile.memmapFile.mmapMu.Lock()
	defer mapFile.memmapFile.mmapMu.Unlock()
	if mapFile.memmapFile.mmapLength != 0 {
		fi.ctx.Warningf("nvproxy: attempted to reuse FD %d for NV_ESC_RM_MAP_MEMORY", ioctlParams.FD)
		return 0, linuxerr.EINVAL
	}

	origFD := ioctlParams.FD
	ioctlParams.FD = mapFile.hostFD
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	ioctlParams.FD = origFD
	if err != nil {
		return n, err
	}
	if ioctlParams.Params.Status == nvgpu.NV_OK {
		mapFile.memmapFile.mmapLength = ioctlParams.Params.Length
		// src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl() forces
		// NVOS33_FLAGS_CACHING_TYPE_DEFAULT, but resMap implementations may
		// override the "caching type", so in general the memory type depends
		// on the mapped object. Conveniently, when this occurs, the caching
		// type in pParms->flags must be updated for the call to
		// rm_create_mmap_context(), and pParms is subsequently copied back out
		// by kernel-open/nvidia/nv.c:nvidia_ioctl(), so we can get the final
		// caching type from the updated ioctl params.
		mapFile.memmapFile.memType = getMemoryType(fi.ctx, mapFile.dev, (ioctlParams.Params.Flags>>nvgpu.NVOS33_FLAGS_CACHING_TYPE_SHIFT)&nvgpu.NVOS33_FLAGS_CACHING_TYPE_MASK)
	}
	return n, nil
}

// dmaMappingArgs are the fields of NV_ESC_RM_MAP_MEMORY_DMA and
// NV_ESC_RM_UNMAP_MEMORY_DMA parameters that nvproxy records, in every
// driver's layout. size is the size of the GPU addresses that an unmap
// unmaps, or 0 to unmap the one mapping at dmaOffset, and is 0 in drivers
// whose unmap has no size.
type dmaMappingArgs struct {
	client    nvgpu.Handle
	device    nvgpu.Handle
	dma       nvgpu.Handle
	memory    nvgpu.Handle
	offset    uint64
	length    uint64
	flags     uint32
	dmaOffset uint64
	size      uint64
}

func nvos46Args(p *nvgpu.NVOS46_PARAMETERS) dmaMappingArgs {
	return dmaMappingArgs{client: p.Client, device: p.Device, dma: p.Dma, memory: p.Memory, offset: p.Offset, length: p.Length, flags: p.Flags, dmaOffset: p.DmaOffset}
}

func nvos46ArgsV580(p *nvgpu.NVOS46_PARAMETERS_V580) dmaMappingArgs {
	return dmaMappingArgs{client: p.Client, device: p.Device, dma: p.Dma, memory: p.Memory, offset: p.Offset, length: p.Length, flags: p.Flags, dmaOffset: p.DmaOffset}
}

func nvos47Args(p *nvgpu.NVOS47_PARAMETERS) dmaMappingArgs {
	return dmaMappingArgs{client: p.Client, device: p.Device, dma: p.Dma, memory: p.Memory, flags: p.Flags, dmaOffset: p.DmaOffset}
}

func nvos47ArgsV550(p *nvgpu.NVOS47_PARAMETERS_V550) dmaMappingArgs {
	return dmaMappingArgs{client: p.Client, device: p.Device, dma: p.Dma, memory: p.Memory, flags: p.Flags, dmaOffset: p.DmaOffset, size: p.Size}
}

// rmMapMemoryDMA implements NV_ESC_RM_MAP_MEMORY_DMA.
func rmMapMemoryDMA[Params any, PtrParams hasStatusPtr[Params]](args func(PtrParams) dmaMappingArgs) func(fi *frontendIoctlState) (uintptr, error) {
	return func(fi *frontendIoctlState) (uintptr, error) {
		return rmDMAMappingIoctl(fi, args, mapMemoryDMAAndRecord)
	}
}

// rmUnmapMemoryDMA implements NV_ESC_RM_UNMAP_MEMORY_DMA.
func rmUnmapMemoryDMA[Params any, PtrParams hasStatusPtr[Params]](args func(PtrParams) dmaMappingArgs) func(fi *frontendIoctlState) (uintptr, error) {
	return func(fi *frontendIoctlState) (uintptr, error) {
		return rmDMAMappingIoctl(fi, args, unmapMemoryDMAAndForget)
	}
}

// dmaMappingInvoke invokes RM with the parameters of a NV_ESC_RM_MAP_MEMORY_DMA
// or NV_ESC_RM_UNMAP_MEMORY_DMA. It returns the ioctl's results, and the
// fields of the parameters and the status that RM returned.
type dmaMappingInvoke func() (uintptr, dmaMappingArgs, uint32, error)

// rmDMAMappingIoctl copies in the parameters of a NV_ESC_RM_MAP_MEMORY_DMA or
// NV_ESC_RM_UNMAP_MEMORY_DMA, makes the ioctl with makeIoctl, and copies the
// parameters out.
func rmDMAMappingIoctl[Params any, PtrParams hasStatusPtr[Params]](fi *frontendIoctlState, args func(PtrParams) dmaMappingArgs, makeIoctl func(context.Context, *nvproxy, dmaMappingArgs, dmaMappingInvoke) (uintptr, error)) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	n, err := makeIoctl(fi.ctx, fi.fd.dev.nvp, args(ioctlParams), func() (uintptr, dmaMappingArgs, uint32, error) {
		n, err := frontendIoctlInvoke(fi, ioctlParams)
		return n, args(ioctlParams), ioctlParams.GetStatus(), err
	})
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// mapMemoryDMAAndRecord makes the NV_ESC_RM_MAP_MEMORY_DMA whose parameters
// have fields a with invoke, and returns the ioctl's results. With display, it
// records each mapping that RM makes, including whether it has
// NVOS46_FLAGS_KERNEL_MAPPING_ENABLE. The client's objsMu is held across the
// ioctl, so the records match RM's order of maps and unmaps.
func mapMemoryDMAAndRecord(ctx context.Context, nvp *nvproxy, a dmaMappingArgs, invoke dmaMappingInvoke) (uintptr, error) {
	var client *rootClient
	unlock := func() {}
	if nvp.capsEnabled&nvconf.CapDisplay != 0 {
		if c, u := nvp.getClientWithLock(ctx, a.client); c != nil {
			client, unlock = c, u
		}
	}
	defer unlock()
	n, out, status, err := invoke()
	if err == nil && client != nil && status == nvgpu.NV_OK {
		client.recordKernelDMAMappingLocked(out.device, out.dma, out.memory, out.offset, out.length, out.dmaOffset, out.flags)
	}
	return n, err
}

// unmapMemoryDMAAndForget makes the NV_ESC_RM_UNMAP_MEMORY_DMA whose
// parameters have fields a with invoke, and returns the ioctl's results. With
// display, it forgets the records of mappings that RM unmaps. It keeps every
// record when the ioctl or RM's client validation rejects the unmap before
// mapping lookup. After any other failed sized unmap, it forgets the fully
// covered mappings that RM could have removed and keeps partially covered
// kernel mappings, which RM refuses to split. The client's objsMu is held
// across the ioctl, so the records match RM's order of maps and unmaps.
func unmapMemoryDMAAndForget(ctx context.Context, nvp *nvproxy, a dmaMappingArgs, invoke dmaMappingInvoke) (uintptr, error) {
	var client *rootClient
	unlock := func() {}
	if nvp.capsEnabled&nvconf.CapDisplay != 0 {
		if c, u := nvp.getClientWithLock(ctx, a.client); c != nil {
			client, unlock = c, u
		}
	}
	defer unlock()
	n, _, status, err := invoke()
	if client == nil || err != nil || status == nvgpu.NV_ERR_INVALID_CLIENT {
		return n, err
	}
	if a.size == 0 {
		client.forgetKernelDMAMappingAtLocked(a.dma, a.device, a.dmaOffset)
	} else if status == nvgpu.NV_OK {
		client.forgetKernelDMAMappingsInRangeLocked(a.dma, a.device, a.dmaOffset, a.size)
	} else {
		client.forgetKernelDMAMappingsFullyCoveredLocked(a.dma, a.device, a.dmaOffset, a.size)
	}
	return n, err
}

func rmAllocFailWithStatus(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool, status uint32) error {
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: NV_ESC_RM_ALLOC internally failed: status=%#x", status)
	}
	ioctlParams.SetStatus(status)
	outIoctlParams := nvgpu.GetRmAllocParamObj(isNVOS64)
	outIoctlParams.FromOS64(*ioctlParams)
	_, err := outIoctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
	return err
}

func frontendFailWithStatus[Params any, PtrParams hasStatusPtr[Params]](fi *frontendIoctlState, ioctlParams PtrParams, status uint32) error {
	return failWithStatus(fi.ctx, fi.t, fi.ioctlParamsAddr, ioctlParams, status)
}

func failWithStatus[Params any, PtrParams hasStatusPtr[Params]](ctx context.Context, t *kernel.Task, ioctlParamsAddr hostarch.Addr, ioctlParams PtrParams, status uint32) error {
	if log.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: ioctl internally failed: status=%#x", status)
	}
	ioctlParams.SetStatus(status)
	_, err := ioctlParams.CopyOut(t, ioctlParamsAddr)
	return err
}
