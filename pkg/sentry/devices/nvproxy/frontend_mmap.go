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
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *frontendFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	// Nvidia kernel driver: kernel-open/nvidia/nv-mmap.c:nvidia_mmap_helper()
	// requires vm_pgoff == 0, so trying to lazily fault any subset of the
	// mapping that doesn't include the beginning will fail.
	return vfs.GenericProxyDeviceConfigureMMap(&fd.vfsfd, fd, opts)
}

// Translate implements memmap.Mappable.Translate.
func (fd *frontendFD) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	return []memmap.Translation{
		{
			Source: optional,
			File:   &fd.memmapFile,
			Offset: optional.Start,
			Perms:  hostarch.AnyAccess,
		},
	}, nil
}

// frontendFDMemmapFile is the subset of frontendFD that is used as a
// memmap.File.
//
// +stateify savable
type frontendFDMemmapFile struct {
	memmap.NoBufferedIOFallback
	fsutil.MmapFileRefs

	// Set before MappableRelease, used by Close
	nvp     *nvproxy
	clients map[*rootClient]struct{}

	hostFD int32 // immutable after SetFD

	// mmapMu protects the following fields.
	mmapMu frontendMmapMutex `state:"nosave"`
	// These fields are marked nosave since we do not automatically reinvoke
	// NV_ESC_RM_MAP_MEMORY after restore, so restored FDs have no
	// mmap_context.
	mmapLength   uint64              `state:"nosave"`
	mmapInternal uintptr             `state:"nosave"`
	memType      hostarch.MemoryType `state:"nosave"`

	// exportMu protects exportSlots. ctrlExportFile holds it across the
	// driver's control, so that exportSlots matches the driver's slots.
	exportMu sync.Mutex `state:"nosave"`
	// exportSlots are the OS descriptors whose memory the driver keeps a copy
	// of in this file's export slots, by slot. Each holds its descriptor's
	// pin until the slot is exported to again or hostFD is closed.
	exportSlots map[uint32]*osDescMem `state:"nosave"`

	// registerMu protects registeredCtlFile and ctlFileRefs.
	// NV_ESC_REGISTER_FD and the allocation of root clients through this file
	// hold it across the ioctl.
	registerMu sync.Mutex `state:"nosave"`
	// registeredCtlFile is the control file that NV_ESC_REGISTER_FD
	// registered on hostFD, or nil. A restored host file has no registration.
	registeredCtlFile *vfs.FileDescription `state:"nosave"`
	// ctlFileRefs are the control files registered on this file, each holding
	// a reference until hostFD is closed. The driver keeps the registered
	// file's host file open until then. A file registered before restore
	// keeps its reference, which is saved, though the restored host file has
	// no registration.
	ctlFileRefs []*vfs.FileDescription
}

// exportLocked records that the driver exported client's objects hs to mf's
// slots from first on, and returns the OS descriptors whose pin the replaced
// slots held, for the caller to unpin (osDescMem.decPinRef) once it holds no
// nvproxy locks.
//
// Preconditions:
//   - client.objsMu is locked.
//   - mf.exportMu is locked.
func (mf *frontendFDMemmapFile) exportLocked(client *rootClient, first uint32, hs []nvgpu.Handle) []*osDescMem {
	var unheld []*osDescMem
	for i, h := range hs {
		slot := first + uint32(i)
		if desc, ok := mf.exportSlots[slot]; ok {
			unheld = append(unheld, desc)
			delete(mf.exportSlots, slot)
		}
		desc := osDescOf(client.resources[h])
		if desc == nil {
			continue
		}
		desc.incPinRef()
		if mf.exportSlots == nil {
			mf.exportSlots = make(map[uint32]*osDescMem)
		}
		mf.exportSlots[slot] = desc
	}
	return unheld
}

// importLocked records that the driver imported mf's slots from first on as
// client's objects hs under hParent.
//
// Preconditions:
//   - client.objsMu is locked.
//   - mf.exportMu is locked.
func (mf *frontendFDMemmapFile) importLocked(ctx context.Context, client *rootClient, hParent nvgpu.Handle, first uint32, hs []nvgpu.Handle) {
	for i, h := range hs {
		desc, ok := mf.exportSlots[first+uint32(i)]
		if !ok || h.Val == nvgpu.NV01_NULL_OBJECT {
			continue
		}
		desc.incPinRef()
		client.nvp.objAdd(ctx, client, h, desc.class, &osDescCopy{desc: desc}, hParent)
	}
}

// SetFD implements fsutil.MmapFile.SetFD.
func (mf *frontendFDMemmapFile) SetFD(fd int) {
	mf.hostFD = int32(fd)
}

// Close implements io.Closer.Close for mf.MmapFileRefs.Closer.
func (mf *frontendFDMemmapFile) Close() error {
	var munmapErr, closeErr error
	if mf.mmapInternal != 0 {
		if _, _, errno := unix.RawSyscall(unix.SYS_MUNMAP, mf.mmapInternal, uintptr(mf.mmapLength), 0); errno != 0 {
			munmapErr = fmt.Errorf("munmap failed: %w", errno)
		}
		mf.mmapInternal = 0
	}
	if mf.hostFD >= 0 {
		if err := unix.Close(int(mf.hostFD)); err != nil {
			closeErr = fmt.Errorf("close failed: %w", err)
		}
		mf.hostFD = -1
	}
	ctx := context.Background()
	// src/nvidia/arch/nvalloc/unix/src/osapi.c:rm_cleanup_file_private()
	// frees the driver's copies of objects exported to the file.
	mf.exportMu.Lock()
	exportSlots := mf.exportSlots
	mf.exportSlots = nil
	mf.exportMu.Unlock()
	mf.registerMu.Lock()
	ctlFileRefs := mf.ctlFileRefs
	mf.ctlFileRefs = nil
	mf.registeredCtlFile = nil
	mf.registerMu.Unlock()
	for _, desc := range exportSlots {
		desc.decPinRef(ctx)
	}
	for _, ctlFile := range ctlFileRefs {
		ctlFile.DecRef(ctx)
	}
	// src/nvidia/arch/nvalloc/unix/src/osapi.c:rm_cleanup_file_private() =>
	// RmFreeUnusedClients()
	for client := range mf.clients {
		client.objsMu.Lock()
		deferReleases := mf.nvp.objFree(ctx, client, client.handle)
		client.objsMu.Unlock()
		for _, release := range deferReleases {
			release()
		}
	}
	mf.clients = nil
	return errors.Join(munmapErr, closeErr)
}

// MemoryType implements memmap.File.MemoryType.
func (mf *frontendFDMemmapFile) MemoryType() hostarch.MemoryType {
	mf.mmapMu.Lock()
	defer mf.mmapMu.Unlock()
	return mf.memType
}

// DataFD implements memmap.File.DataFD.
func (mf *frontendFDMemmapFile) DataFD(fr memmap.FileRange) (int, error) {
	return mf.FD(), nil
}

// FD implements memmap.File.FD.
func (mf *frontendFDMemmapFile) FD() int {
	return int(mf.hostFD)
}

func getMemoryType(ctx context.Context, mapDev *frontendDevice, cachingType uint32) hostarch.MemoryType {
	// Compare kernel-open/nvidia/nv-mmap.c:nvidia_mmap_helper() =>
	// nv_encode_caching(). Each NVOS33_FLAGS_CACHING_TYPE_* corresponds
	// directly to a NV_MEMORY_*; this is checked by asserts in
	// src/nvidia/src/kernel/rmapi/mapping_cpu.c.
	if !mapDev.isCtlDevice() {
		// NOTE(gvisor.dev/issue/11436): In the !NV_IS_CTL_DEVICE() branch of
		// nvidia_mmap_helper(), mmap_context->caching is only honored if
		// IS_FB_OFFSET() and !IS_UD_OFFSET(). We can get the information we
		// need for IS_FB_OFFSET() from NV_ESC_CARD_INFO, but there doesn't
		// seem to be any way for us to replicate IS_UD_OFFSET(). So we must
		// conservatively specify uncacheable, which applies in all other
		// cases. This is unfortunate since it prevents us from using
		// write-combining on framebuffer memory. Empirically, mappings of
		// framebuffer memory seem to be fairly common, but none of our tests
		// result in any IS_UD_OFFSET (USERD?) mappings.
		if log.IsLogging(log.Debug) {
			ctx.Debugf("nvproxy: inferred memory type %v for mapping of %s", hostarch.MemoryTypeUncached, mapDev.basename())
		}
		return hostarch.MemoryTypeUncached
	}
	var memType hostarch.MemoryType
	switch cachingType {
	case nvgpu.NVOS33_FLAGS_CACHING_TYPE_CACHED, nvgpu.NVOS33_FLAGS_CACHING_TYPE_WRITEBACK:
		// Note that nv_encode_caching() doesn't actually handle
		// NV_MEMORY_WRITEBACK, so this case should fail during host mmap.
		memType = hostarch.MemoryTypeWriteBack
	case nvgpu.NVOS33_FLAGS_CACHING_TYPE_WRITECOMBINED, nvgpu.NVOS33_FLAGS_CACHING_TYPE_DEFAULT:
		// NOTE(gvisor.dev/issue/11436): In the NV_IS_CTL_DEVICE() branch of
		// nvidia_mmap_helper(), memory_type is never
		// NV_MEMORY_TYPE_FRAMEBUFFER, so this corresponds to
		// kernel-open/common/inc/nv-pgprot.h:NV_PGPROT_WRITE_COMBINED(). On
		// ARM64, NV_PGPROT_WRITE_COMBINED() => NV_PGPROT_UNCACHED() implicitly
		// uses MT_NORMAL (equivalent to our MemoryTypeWriteBack) rather than
		// MT_NORMAL_NC when nvos_is_chipset_io_coherent() =>
		// PDB_PROP_CL_IS_CHIPSET_IO_COHERENT is true, which seems to be the
		// case on most systems. We should clarify whether this is an
		// optimization or required for correctness (cf. Armv8-M Architecture
		// Reference Manual Sec. B7.16 "Mismatched memory attributes"), and
		// subsequently whether to replicate it.
		memType = hostarch.MemoryTypeWriteCombine
	case nvgpu.NVOS33_FLAGS_CACHING_TYPE_UNCACHED, nvgpu.NVOS33_FLAGS_CACHING_TYPE_UNCACHED_WEAK:
		// NOTE(gvisor.dev/issue/11436): On ARM64, nv_encode_caching()
		// distinguishes between NV_PGPROT_UNCACHED() => MT_NORMAL/MT_NORMAL_NC
		// and NV_PGPROT_UNCACHED_DEVICE() => MT_DEVICE_nGnRnE; in context, the
		// former is used in the !peer_io (NV_MEMORY_TYPE_SYSTEM) case and the
		// latter is used in the peer_io (NV_MEMORY_TYPE_DEVICE_MMIO) case. As
		// above, we should clarify whether we need to replicate this behavior.
		memType = hostarch.MemoryTypeUncached
	default:
		ctx.Warningf("nvproxy: unknown caching type %d", cachingType)
		memType = hostarch.MemoryTypeUncached
	}
	if log.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: inferred memory type %v for caching type %d", memType, cachingType)
	}
	return memType
}
