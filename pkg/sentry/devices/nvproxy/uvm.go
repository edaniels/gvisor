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
	"math"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// uvmDevice implements vfs.Device for /dev/nvidia-uvm.
//
// +stateify savable
type uvmDevice struct {
	nvp *nvproxy
}

// Open implements vfs.Device.Open.
func (dev *uvmDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &uvmFD{
		dev: dev,
	}
	var err error
	fd.hostFD, fd.containerName, err = openHostDevFile(ctx, "nvidia-uvm", dev.nvp.useDevGofer, opts.Flags)
	if err != nil {
		return nil, err
	}
	if err := fdnotifier.AddFD(fd.hostFD, &fd.queue); err != nil {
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
	fd.memmapFile.RequireAddrEqualsFileOffset()
	return &fd.vfsfd, nil
}

// uvmFD implements vfs.FileDescriptionImpl for /dev/nvidia-uvm.
//
// +stateify savable
type uvmFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	dev           *uvmDevice
	containerName string
	hostFD        int32
	memmapFile    uvmFDMemmapFile

	queue waiter.Queue

	// multiProcessSharingAdded is true if the host VA space of this FD is in
	// multi-process sharing mode only because uvmInitialize added
	// UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE to the flags that the
	// application passed to UVM_INITIALIZE.
	multiProcessSharingAdded atomicbitops.Bool `state:"nosave"`
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *uvmFD) Release(context.Context) {
	fdnotifier.RemoveFD(fd.hostFD)
	fd.queue.Notify(waiter.EventHUp)
	fd.memmapFile.hostFDRefs.Closer = &fd.memmapFile
	fd.memmapFile.MappableRelease()
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *uvmFD) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	if err := fdnotifier.UpdateFD(fd.hostFD); err != nil {
		fd.queue.EventUnregister(e)
		return err
	}
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *uvmFD) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
	if err := fdnotifier.UpdateFD(fd.hostFD); err != nil {
		panic(fmt.Sprint("UpdateFD:", err))
	}
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *uvmFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return fdnotifier.NonBlockingPoll(fd.hostFD, mask)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *uvmFD) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *uvmFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	return uvmIoctl(ctx, fd.dev.nvp, fd.hostFD, fd, nil /* toolsFD */, args)
}

func uvmIoctl(ctx context.Context, nvp *nvproxy, hostFD int32, fd *uvmFD, toolsFD *uvmToolsFD, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	argPtr := args[2].Pointer()

	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}

	if ctx.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: uvm ioctl %d = %#x", cmd, cmd)
	}

	ui := uvmIoctlState{
		nvp:             nvp,
		hostFD:          hostFD,
		fd:              fd,
		toolsFD:         toolsFD,
		ctx:             ctx,
		t:               t,
		cmd:             cmd,
		ioctlParamsAddr: argPtr,
	}
	result, err := nvp.abi.uvmIoctl[cmd].handle(&ui)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			ctx.Warningf("nvproxy: %v for uvm ioctl %d = %#x", handleErr, cmd, cmd)
			return 0, linuxerr.EINVAL
		}
	}
	return result, err
}

// IsNvidiaDeviceFD implements NvidiaDeviceFD.IsNvidiaDeviceFD.
func (fd *uvmFD) IsNvidiaDeviceFD() {}

// uvmIoctlState holds the state of a call to uvmIoctl().
type uvmIoctlState struct {
	nvp    *nvproxy
	hostFD int32
	cmd    uint32
	// fd is the /dev/nvidia-uvm FD the ioctl was issued on, or nil if it was
	// issued on /dev/nvidia-uvm-tools.
	fd *uvmFD
	// toolsFD is the /dev/nvidia-uvm-tools FD the ioctl was issued on, or
	// nil if it was issued on /dev/nvidia-uvm.
	toolsFD         *uvmToolsFD
	ctx             context.Context
	t               *kernel.Task
	ioctlParamsAddr hostarch.Addr
}

func uvmIoctlNoParams(ui *uvmIoctlState) (uintptr, error) {
	n, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(ui.hostFD), uintptr(ui.cmd), 0 /* params */)
	if errno != 0 {
		return n, errno
	}
	return n, nil
}

func uvmIoctlSimple[Params any, PtrParams hasStatusPtr[Params]](ui *uvmIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	n, err := uvmIoctlInvoke(ui, ioctlParams)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func uvmInitialize(ui *uvmIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.UVM_INITIALIZE_PARAMS
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	origFlags := ioctlParams.Flags
	// This is necessary to share the host UVM FD between sentry and
	// application processes.
	ioctlParams.Flags = ioctlParams.Flags | nvgpu.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE
	n, err := uvmIoctlInvoke(ui, &ioctlParams)
	// Only expose the MULTI_PROCESS_SHARING_MODE flag if it was already present.
	ioctlParams.Flags &^= ^origFlags & nvgpu.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE
	if err != nil {
		return n, err
	}
	if ioctlParams.RMStatus == nvgpu.NV_OK && ui.fd != nil {
		ui.fd.multiProcessSharingAdded.Store(origFlags&nvgpu.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE == 0)
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func uvmMMInitialize(ui *uvmIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.UVM_MM_INITIALIZE_PARAMS
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}

	uvmFileGeneric, _ := ui.t.FDTable().Get(ioctlParams.UvmFD)
	if uvmFileGeneric == nil {
		return 0, uvmFailWithStatus(ui, &ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	defer uvmFileGeneric.DecRef(ui.ctx)
	uvmFile, ok := uvmFileGeneric.Impl().(*uvmFD)
	if !ok {
		return 0, uvmFailWithStatus(ui, &ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}

	origFD := ioctlParams.UvmFD
	ioctlParams.UvmFD = uvmFile.hostFD
	n, err := uvmIoctlInvoke(ui, &ioctlParams)
	ioctlParams.UvmFD = origFD
	if err != nil {
		return n, err
	}
	// If the host VA space is in multi-process sharing mode only because
	// uvmInitialize added the flag, the host driver returns
	// NV_WARN_NOTHING_TO_DO. Return NV_OK instead, as the driver does by
	// default for the first UVM_MM_INITIALIZE on a VA space without this mode.
	if ioctlParams.RMStatus == nvgpu.NV_WARN_NOTHING_TO_DO && uvmFile.multiProcessSharingAdded.Load() {
		ioctlParams.RMStatus = nvgpu.NV_OK
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func uvmIoctlHasFrontendFD[Params any, PtrParams hasFrontendFDAndStatusPtr[Params]](ui *uvmIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}

	origFD := ioctlParams.GetFrontendFD()
	if origFD < 0 {
		n, err := uvmIoctlInvoke(ui, ioctlParams)
		if err != nil {
			return n, err
		}
		if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
			return n, err
		}
		return n, nil
	}

	ctlFileGeneric, _ := ui.t.FDTable().Get(origFD)
	if ctlFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer ctlFileGeneric.DecRef(ui.ctx)
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ioctlParams.SetFrontendFD(ctlFile.hostFD)
	n, err := uvmIoctlInvoke(ui, ioctlParams)
	ioctlParams.SetFrontendFD(origFD)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// uvmMapExternalAllocation implements UVM_MAP_EXTERNAL_ALLOCATION, which
// unmaps the external mappings in its range on each of its GPUs and maps
// client hClient's memory hMemory there. A mapping of an OS descriptor's
// memory holds the descriptor's pin (uvmFDMemmapFile.osDescMaps).
func uvmMapExternalAllocation[Params any, PtrParams hasFrontendFDAndStatusPtr[Params]](ui *uvmIoctlState) (uintptr, error) {
	if ui.fd == nil {
		return uvmIoctlHasFrontendFD[Params, PtrParams](ui)
	}
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	var base, length uint64
	var hClient, hMemory nvgpu.Handle
	var gpus []nvgpu.UvmGpuMappingAttributes
	switch p := any(ioctlParams).(type) {
	case *nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS:
		base, length, hClient, hMemory = p.Base, p.Length, nvgpu.Handle{Val: p.HClient}, nvgpu.Handle{Val: p.HMemory}
		gpus = p.PerGPUAttributes[:min(p.GPUAttributesCount, uint64(len(p.PerGPUAttributes)))]
	case *nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550:
		base, length, hClient, hMemory = p.Base, p.Length, nvgpu.Handle{Val: p.HClient}, nvgpu.Handle{Val: p.HMemory}
		gpus = p.PerGPUAttributes[:min(p.GPUAttributesCount, uint64(len(p.PerGPUAttributes)))]
	}

	origFD := ioctlParams.GetFrontendFD()
	if origFD >= 0 {
		ctlFileGeneric, _ := ui.t.FDTable().Get(origFD)
		if ctlFileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		// Deferred before the client is locked so that it runs after the
		// client is unlocked, since releasing a control file locks clients.
		defer ctlFileGeneric.DecRef(ui.ctx)
		ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		ioctlParams.SetFrontendFD(ctlFile.hostFD)
	}

	// Hold the client's lock across the ioctl, so that hMemory names the same
	// object for nvproxy and the driver. The driver looks the client up among
	// all of its clients, so a client that is not nvproxy's could name memory
	// whose pin nvproxy does not track.
	client, unlock := ui.nvp.getClientWithLock(ui.ctx, hClient)
	if client == nil {
		ioctlParams.SetFrontendFD(origFD)
		return 0, uvmFailWithStatus(ui, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	desc := osDescOf(client.resources[hMemory])
	mf := &ui.fd.memmapFile
	mf.osDescMu.Lock()
	n, err := uvmIoctlInvoke(ui, ioctlParams)
	ioctlParams.SetFrontendFD(origFD)
	var unheld []*osDescMem
	if err == nil && ioctlParams.GetStatus() == nvgpu.NV_OK {
		for i := range gpus {
			unheld = append(unheld, mf.unmapOSDescsLocked(gpus[i].GPUUUID, base, base+length)...)
			if desc != nil {
				mf.mapOSDescLocked(gpus[i].GPUUUID, base, base+length, desc)
			}
		}
	}
	mf.osDescMu.Unlock()
	unlock()
	for _, desc := range unheld {
		desc.decPinRef(ui.ctx)
	}
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// uvmCreateExternalRange implements UVM_CREATE_EXTERNAL_RANGE.
func uvmCreateExternalRange(ui *uvmIoctlState) (uintptr, error) {
	if ui.fd == nil {
		return uvmIoctlSimple[nvgpu.UVM_CREATE_EXTERNAL_RANGE_PARAMS](ui)
	}
	var ioctlParams nvgpu.UVM_CREATE_EXTERNAL_RANGE_PARAMS
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	mf := &ui.fd.memmapFile
	mf.osDescMu.Lock()
	n, err := uvmIoctlInvoke(ui, &ioctlParams)
	if err == nil && ioctlParams.RMStatus == nvgpu.NV_OK {
		if mf.externalRanges == nil {
			mf.externalRanges = make(map[uint64]uint64)
		}
		mf.externalRanges[ioctlParams.Base] = ioctlParams.Base + ioctlParams.Length
	}
	mf.osDescMu.Unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// uvmUnmapExternal implements UVM_FREE, UVM_UNMAP_EXTERNAL,
// UVM_MAP_EXTERNAL_SPARSE, UVM_UNREGISTER_GPU and UVM_UNREGISTER_GPU_VASPACE,
// which unmap external mappings when they succeed. Freeing an external range
// unmaps its mappings on every GPU, unmapping and sparsely mapping a range
// unmap the range's mappings on one GPU, and unregistering a GPU or its VA
// space unmaps every mapping on the GPU.
func uvmUnmapExternal[Params any, PtrParams hasStatusPtr[Params]](ui *uvmIoctlState) (uintptr, error) {
	if ui.fd == nil {
		return uvmIoctlSimple[Params, PtrParams](ui)
	}
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	mf := &ui.fd.memmapFile
	mf.osDescMu.Lock()
	n, err := uvmIoctlInvoke(ui, ioctlParams)
	var unheld []*osDescMem
	if err == nil && ioctlParams.GetStatus() == nvgpu.NV_OK {
		switch p := any(ioctlParams).(type) {
		case *nvgpu.UVM_FREE_PARAMS:
			unheld = mf.freeExternalRangeLocked(p.Base)
		case *nvgpu.UVM_FREE_PARAMS_V590:
			unheld = mf.freeExternalRangeLocked(p.Base)
		case *nvgpu.UVM_UNMAP_EXTERNAL_PARAMS:
			unheld = mf.unmapOSDescsLocked(p.GPUUUID, p.Base, p.Base+p.Length)
		case *nvgpu.UVM_MAP_EXTERNAL_SPARSE_PARAMS:
			unheld = mf.unmapOSDescsLocked(p.GPUUUID, p.Base, p.Base+p.Length)
		case *nvgpu.UVM_UNREGISTER_GPU_PARAMS:
			unheld = mf.unmapOSDescsLocked(p.GPUUUID, 0, math.MaxUint64)
		case *nvgpu.UVM_UNREGISTER_GPU_VASPACE_PARAMS:
			unheld = mf.unmapOSDescsLocked(p.GPUUUID, 0, math.MaxUint64)
		}
	}
	mf.osDescMu.Unlock()
	for _, desc := range unheld {
		desc.decPinRef(ui.ctx)
	}
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func uvmFailWithStatus[Params any, PtrParams hasStatusPtr[Params]](ui *uvmIoctlState, ioctlParams PtrParams, status uint32) error {
	return failWithStatus(ui.ctx, ui.t, ui.ioctlParamsAddr, ioctlParams, status)
}
