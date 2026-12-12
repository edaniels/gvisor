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
	"math"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *uvmFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	// UVM_VALIDATE_VA_RANGE, and probably other ioctls, expect that
	// application mmaps of /dev/nvidia-uvm are immediately visible to the
	// driver.
	return vfs.GenericProxyDeviceConfigureMMap(&fd.vfsfd, fd, opts)
}

// Translate implements memmap.Mappable.Translate.
func (fd *uvmFD) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	return []memmap.Translation{
		{
			Source: optional,
			File:   &fd.memmapFile,
			Offset: optional.Start,
			Perms:  hostarch.AnyAccess,
		},
	}, nil
}

// uvmFDMemmapFile implements fsutil.MmapFile by extending
// fsutil.MmapPreciseFile with fallback buffered I/O. It also tracks the
// driver's external mappings of OS descriptors' memory in the VA space of its
// host file.
//
// +stateify savable
type uvmFDMemmapFile struct {
	fsutil.MmapPreciseFile

	// hostFDRefs counts the same references as MmapPreciseFile, which closes
	// the host file once MappableRelease has been called and they are all
	// released. Its Closer is then called, and releases osDescMaps.
	hostFDRefs fsutil.MmapFileRefs

	// osDescMu serializes the ioctls that create, free, map and unmap external
	// ranges, and protects externalRanges and osDescMaps.
	osDescMu sync.Mutex `state:"nosave"`
	// externalRanges maps the base of each external range in the VA space to
	// its end.
	externalRanges map[uint64]uint64 `state:"nosave"`
	// osDescMaps are the external mappings of OS descriptors' memory, by GPU.
	// The driver keeps a duplicate of the memory for each mapping on each
	// GPU until no part of the mapping remains, so each duplicate holds its
	// descriptor's pin until then or until the host file is closed, which
	// destroys the VA space.
	osDescMaps map[nvgpu.NvUUID]*uvmOSDescSet `state:"nosave"`
}

// uvmOSDescDup is the driver's duplicate of an OS descriptor's memory for an
// external mapping on one GPU. Each segment of a uvmOSDescSet whose value is
// the duplicate is a part of the mapping that remains mapped.
type uvmOSDescDup struct {
	desc *osDescMem
	// parts is the number of segments whose value is the duplicate.
	parts int
}

// uvmOSDescSetFunctions implements segment.Functions for uvmOSDescSet.
type uvmOSDescSetFunctions struct{}

// MinKey implements segment.Functions.MinKey.
func (uvmOSDescSetFunctions) MinKey() uint64 {
	return 0
}

// MaxKey implements segment.Functions.MaxKey.
func (uvmOSDescSetFunctions) MaxKey() uint64 {
	return math.MaxUint64
}

// ClearValue implements segment.Functions.ClearValue.
func (uvmOSDescSetFunctions) ClearValue(dup **uvmOSDescDup) {
	*dup = nil
}

// Merge implements segment.Functions.Merge. It never merges, so that each
// segment counts once in its duplicate's parts.
func (uvmOSDescSetFunctions) Merge(_ uvmVARange, dup1 *uvmOSDescDup, _ uvmVARange, _ *uvmOSDescDup) (*uvmOSDescDup, bool) {
	return dup1, false
}

// Split implements segment.Functions.Split. Both segments keep the duplicate,
// which then has one more part.
func (uvmOSDescSetFunctions) Split(_ uvmVARange, dup *uvmOSDescDup, _ uint64) (*uvmOSDescDup, *uvmOSDescDup) {
	dup.parts++
	return dup, dup
}

// mapOSDescLocked records that the driver mapped desc's memory at [start,
// end) on gpu, which must have no mappings in [start, end). The driver
// refuses to map an empty range, so it records nothing for one.
//
// Precondition: mf.osDescMu is locked.
func (mf *uvmFDMemmapFile) mapOSDescLocked(gpu nvgpu.NvUUID, start, end uint64, desc *osDescMem) {
	if end <= start {
		return
	}
	desc.incPinRef()
	if mf.osDescMaps == nil {
		mf.osDescMaps = make(map[nvgpu.NvUUID]*uvmOSDescSet)
	}
	maps := mf.osDescMaps[gpu]
	if maps == nil {
		maps = &uvmOSDescSet{}
		mf.osDescMaps[gpu] = maps
	}
	maps.InsertWithoutMergingRange(uvmVARange{start, end}, &uvmOSDescDup{desc: desc, parts: 1})
}

// unmapOSDescsLocked records that the driver unmapped [start, end) on gpu,
// splitting mappings that extend past it. A mapping with no part left mapped
// no longer holds its descriptor's pin, so it returns those descriptors for
// the caller to unpin (osDescMem.decPinRef) once it holds no nvproxy locks.
//
// Precondition: mf.osDescMu is locked.
func (mf *uvmFDMemmapFile) unmapOSDescsLocked(gpu nvgpu.NvUUID, start, end uint64) []*osDescMem {
	maps := mf.osDescMaps[gpu]
	if maps == nil || end <= start {
		return nil
	}
	var unheld []*osDescMem
	maps.RemoveRangeWith(uvmVARange{start, end}, func(seg uvmOSDescIterator) {
		dup := seg.Value()
		dup.parts--
		if dup.parts == 0 {
			unheld = append(unheld, dup.desc)
		}
	})
	if maps.IsEmpty() {
		delete(mf.osDescMaps, gpu)
	}
	return unheld
}

// freeExternalRangeLocked records that the driver freed the VA range at base,
// and if it was an external range, its mappings on every GPU. It returns the
// OS descriptors whose pin those mappings held, as unmapOSDescsLocked does.
//
// Precondition: mf.osDescMu is locked.
func (mf *uvmFDMemmapFile) freeExternalRangeLocked(base uint64) []*osDescMem {
	end, ok := mf.externalRanges[base]
	if !ok {
		return nil
	}
	delete(mf.externalRanges, base)
	var unheld []*osDescMem
	for gpu := range mf.osDescMaps {
		unheld = append(unheld, mf.unmapOSDescsLocked(gpu, base, end)...)
	}
	return unheld
}

// IncRef implements memmap.File.IncRef.
func (mf *uvmFDMemmapFile) IncRef(fr memmap.FileRange, memCgID uint32) {
	mf.MmapPreciseFile.IncRef(fr, memCgID)
	mf.hostFDRefs.IncRef(fr, memCgID)
}

// DecRef implements memmap.File.DecRef.
func (mf *uvmFDMemmapFile) DecRef(fr memmap.FileRange) {
	mf.MmapPreciseFile.DecRef(fr)
	mf.hostFDRefs.DecRef(fr)
}

// MappableRelease implements fsutil.MmapFile.MappableRelease.
func (mf *uvmFDMemmapFile) MappableRelease() {
	mf.MmapPreciseFile.MappableRelease()
	mf.hostFDRefs.MappableRelease()
}

// Close implements io.Closer.Close for mf.hostFDRefs.Closer. The driver
// destroys the VA space and its external mappings when the host file is
// closed.
func (mf *uvmFDMemmapFile) Close() error {
	mf.osDescMu.Lock()
	var unheld []*osDescMem
	for gpu := range mf.osDescMaps {
		unheld = append(unheld, mf.unmapOSDescsLocked(gpu, 0, math.MaxUint64)...)
	}
	mf.externalRanges = nil
	mf.osDescMu.Unlock()
	ctx := context.Background()
	for _, desc := range unheld {
		desc.decPinRef(ctx)
	}
	return nil
}

// MapInternal implements memmap.File.MapInternal.
func (mf *uvmFDMemmapFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	bs, err := mf.MmapPreciseFile.MapInternal(fr, at)
	if err != nil {
		log.Warningf("PERF: uvmFDMemmapFile.MapInternal(%v) failed: %v; falling back to buffered I/O", fr, err)
		return safemem.BlockSeq{}, memmap.BufferedIOFallbackErr{}
	}
	return bs, nil
}
