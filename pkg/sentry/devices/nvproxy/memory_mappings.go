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
	"slices"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// mappingObjectIdentity identifies an object used by a mapping record without
// retaining the object after it is freed. vaSpace is copied from the object.
//
// The owning rootClient's objsMu protects obj and cpuMappingsAmbiguous.
type mappingObjectIdentity struct {
	obj     *object
	vaSpace nvgpu.Handle
	// cpuMappingsAmbiguous is true once RM may hold other CPU mappings of the
	// object than the records say.
	cpuMappingsAmbiguous bool
}

// mappingFileIdentity identifies the file used by CPU mapping records. The
// atomic allows records in clients protected by different objsMu instances to
// share a file identity.
type mappingFileIdentity struct {
	file atomic.Pointer[frontendFDMemmapFile]
}

// mappingIdentity returns the identity shared by records of mf. If mf is
// closed, the identity has no file.
func (mf *frontendFDMemmapFile) mappingIdentity() *mappingFileIdentity {
	mf.mmapMu.Lock()
	defer mf.mmapMu.Unlock()
	if mf.mappingFile == nil {
		mf.mappingFile = &mappingFileIdentity{}
		if !mf.closed {
			mf.mappingFile.file.Store(mf)
		}
	}
	return mf.mappingFile
}

// kernelDMAMapping records a NV_ESC_RM_MAP_MEMORY_DMA. kernelMapping is true
// if it has NVOS46_FLAGS_KERNEL_MAPPING_ENABLE. device is the device of the
// virtual memory. ctx is the device or subdevice that the mapping was made
// through, which RM keeps the mapping under for NV_ESC_RM_UNMAP_MEMORY_DMA and
// whose free unmaps it in RM.
type kernelDMAMapping struct {
	device        nvgpu.Handle
	ctx           nvgpu.Handle
	ctxObj        *mappingObjectIdentity
	virt          nvgpu.Handle
	virtObj       *mappingObjectIdentity
	mem           nvgpu.Handle
	memObj        *mappingObjectIdentity
	offset        uint64
	length        uint64
	gpuVA         uint64
	kernelMapping bool
	// readOnly is true if the mapping has NVOS46_FLAGS_ACCESS_READ_ONLY.
	readOnly bool
}

// cpuMapping records a NV_ESC_RM_MAP_MEMORY, or a NV_ESC_RM_ALLOC_MEMORY of
// NV01_MEMORY_SYSTEM with an mmap context, whose file holds the application's
// CPU mapping of the memory. Offset 0 of the file's mapping is the memory at
// offset, which is page-aligned since RM maps from the page that holds the
// offset the application asked for (nv_align_mmap_offset_length()), and is 0
// for an allocation. length is the number of bytes from there that both RM's
// mapping and the file's own mapping cover. linearAddress is the address that
// NV_ESC_RM_UNMAP_MEMORY and NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO name the
// mapping by, which RM returned for it or which the last update set. ctx is
// the object the mapping was made in the context of, whose free unmaps it in
// RM, as unmapContextCPUMappingsLocked describes.
type cpuMapping struct {
	// mf identifies the file and provides no file for lookup once the file
	// closes. The record stays while RM holds the mapping, so that unmaps and
	// updates pick the mapping that RM picks.
	mf            *mappingFileIdentity
	ctx           nvgpu.Handle
	ctxObj        *mappingObjectIdentity
	mem           nvgpu.Handle
	memObj        *mappingObjectIdentity
	offset        uint64
	length        uint64
	linearAddress nvgpu.P64
	// writable is false for a mapping with NVOS33_FLAGS_ACCESS_READ_ONLY,
	// whose mmap context makes the file's mapping read-only, in
	// kernel-open/nvidia/nv-mmap.c:nvidia_mmap_helper(), and for a mapping
	// through a file that mapFileWritable refuses. Unmaps and updates still
	// match a mapping that is not writable.
	writable bool
}

// rangeContains returns true if [base, base+length) contains [addr,
// addr+size).
func rangeContains(base, length, addr, size uint64) bool {
	return addr >= base && addr-base <= length && length-(addr-base) >= size
}

// rangesOverlap returns true if [base, base+length) and [addr, addr+size)
// share an address.
func rangesOverlap(base, length, addr, size uint64) bool {
	if addr >= base {
		return addr-base < length && size > 0
	}
	return base-addr < size && length > 0
}

// channelVASpaceLocked returns the handle of the VA space of a channel
// allocated under parent with context share ctxShare and VA space vaSpace, as
// src/nvidia/src/kernel/gpu/fifo/kernel_channel.c:kchannelConstruct_IMPL()
// sets KernelChannel.hVASpace. A channel takes the VA space of its context
// share, or else of its channel group, which RM allocates with vaSpace for a
// channel under a device. A context share that nvproxy does not know is one
// that RM allocated for the channel group, with the group's VA space.
//
// c.objsMu must be locked.
func (c *rootClient) channelVASpaceLocked(parent, ctxShare, vaSpace nvgpu.Handle) nvgpu.Handle {
	if o, ok := c.resources[ctxShare]; ok && ctxShare.Val != nvgpu.NV01_NULL_OBJECT {
		return o.vaSpace
	}
	if o, ok := c.resources[parent]; ok && o.class == nvgpu.KEPLER_CHANNEL_GROUP_A {
		return o.vaSpace
	}
	return vaSpace
}

// mappingObjectIdentityLocked returns the identity of o shared by the client's
// mapping records.
//
// c.objsMu must be locked.
func (c *rootClient) mappingObjectIdentityLocked(o *object) *mappingObjectIdentity {
	if identity, ok := c.mappingObjects[o]; ok {
		return identity
	}
	identity := &mappingObjectIdentity{obj: o, vaSpace: o.vaSpace}
	if c.mappingObjects == nil {
		c.mappingObjects = make(map[*object]*mappingObjectIdentity)
	}
	c.mappingObjects[o] = identity
	return identity
}

// releaseMappingObjectLocked invalidates the mapping identity of o and drops
// its strong references to o.
//
// c.objsMu must be locked.
func (c *rootClient) releaseMappingObjectLocked(o *object) {
	if identity, ok := c.mappingObjects[o]; ok {
		identity.obj = nil
		delete(c.mappingObjects, o)
	}
}

// mappingObjectValidLocked returns true if handle still names the live object
// identified by identity.
//
// c.objsMu must be locked.
func (c *rootClient) mappingObjectValidLocked(handle nvgpu.Handle, identity *mappingObjectIdentity) bool {
	return identity != nil && identity.obj != nil && c.resources[handle] == identity.obj
}

// kernelMappedTarget is the memory that RM writes through a kernel mapping at
// a GPU address, as nvproxy finds it.
type kernelMappedTarget struct {
	// dmaMapped is true if a DMA mapping covers the starting address.
	dmaMapped bool
	// complete is true if the DMA mapping covers the complete structure.
	complete bool
	// kernelMapped is true if a kernel mapping covers the address.
	kernelMapped bool
	// readOnly is true if the DMA mapping is read-only.
	readOnly bool
	// mf is the file that holds the application's writable CPU mapping of
	// the memory at the address, or nil if no writable CPU mapping covers
	// it. A read-only CPU mapping does not count, since nvproxy writes what
	// RM writes through its kernel mapping through the CPU mapping instead.
	mf *frontendFDMemmapFile
	// off is the offset of the address in mf's mapping.
	off uint64
}

// kernelMappedLocked returns the memory that device maps at GPU addresses
// [gpuVA, gpuVA+size) in a virtual memory object of VA space vaSpace,
// distinguishing whether a DMA mapping and its kernel mapping cover them. RM
// looks the GPU address up the same way, in
// src/nvidia/src/kernel/rmapi/mapping_list.c:CliGetDmaMappingInfo() with
// virtmemMatchesVASpace().
//
// c.objsMu must be locked.
func (c *rootClient) kernelMappedLocked(device, vaSpace nvgpu.Handle, gpuVA, size uint64) kernelMappedTarget {
	for i := len(c.kernelDMAMappings) - 1; i >= 0; i-- {
		m := &c.kernelDMAMappings[i]
		if m.device != device || m.virtObj.vaSpace != vaSpace || !rangeContains(m.gpuVA, m.length, gpuVA, 1) || !c.kernelDMAMappingValidLocked(m) {
			continue
		}
		t := kernelMappedTarget{dmaMapped: true, complete: rangeContains(m.gpuVA, m.length, gpuVA, size), kernelMapped: m.kernelMapping, readOnly: m.readOnly}
		if !m.kernelMapping {
			return t
		}
		memOff := m.offset + (gpuVA - m.gpuVA)
		for j := len(c.cpuMappings) - 1; j >= 0; j-- {
			cm := &c.cpuMappings[j]
			if cm.memObj == m.memObj && cm.writable && rangeContains(cm.offset, cm.length, memOff, size) && c.cpuMappingValidLocked(cm) {
				t.mf, t.off = cm.mappingFile(), memOff-cm.offset
				break
			}
		}
		return t
	}
	return kernelMappedTarget{}
}

// kernelDMAMappingValidLocked returns true if the virtual memory, memory and
// context objects of m are still the ones it was recorded with, so that RM
// still holds the mapping unless NV_ESC_RM_UNMAP_MEMORY_DMA dropped it. RM
// unmaps a mapping as it frees its context, in
// src/nvidia/src/libraries/resserv/src/rs_client.c:_clientUnmapInterBackRefMappings().
//
// c.objsMu must be locked.
func (c *rootClient) kernelDMAMappingValidLocked(m *kernelDMAMapping) bool {
	return c.mappingObjectValidLocked(m.virt, m.virtObj) && c.mappingObjectValidLocked(m.mem, m.memObj) && c.mappingObjectValidLocked(m.ctx, m.ctxObj)
}

// cpuMappingInRMLocked returns true if the memory and context objects of m
// are still the ones it was recorded with, so that RM still holds the
// mapping unless NV_ESC_RM_UNMAP_MEMORY dropped it.
//
// c.objsMu must be locked.
func (c *rootClient) cpuMappingInRMLocked(m *cpuMapping) bool {
	return c.mappingObjectValidLocked(m.mem, m.memObj) && c.mappingObjectValidLocked(m.ctx, m.ctxObj)
}

// mappingFile returns the file that can be used for CPU writes through m, or
// nil if the file is closed or the memory's CPU mappings are ambiguous.
func (m *cpuMapping) mappingFile() *frontendFDMemmapFile {
	if m.mf == nil || m.memObj.cpuMappingsAmbiguous {
		return nil
	}
	mf := m.mf.file.Load()
	if mf == nil || mf.isClosed() {
		return nil
	}
	return mf
}

// cpuMappingValidLocked returns true if RM still holds mapping m and its file
// still maps the memory.
//
// c.objsMu must be locked.
func (c *rootClient) cpuMappingValidLocked(m *cpuMapping) bool {
	return c.cpuMappingInRMLocked(m) && m.mappingFile() != nil
}

// makeCPUMappingsAmbiguousLocked makes mem ineligible for CPU-file lookup until
// it is freed if a mapping of mem is at linearAddress. The records stay in RM's
// oldest-match order.
//
// c.objsMu must be locked.
func (c *rootClient) makeCPUMappingsAmbiguousLocked(mem nvgpu.Handle, linearAddress nvgpu.P64) {
	if i := c.cpuMappingIndexLocked(mem, linearAddress); i >= 0 {
		c.cpuMappings[i].memObj.cpuMappingsAmbiguous = true
	}
}

// recordKernelDMAMappingLocked records a successful NV_ESC_RM_MAP_MEMORY_DMA
// and flags of length bytes of memory
// mem from offset, at GPU address gpuVA in virtual memory virt, made through
// device or subdevice ctx. RM looks up the kernel mappings of a device among
// its virtual memory objects only, so the mapping is recorded under the
// device of the virtual memory object, not under ctx, which may be a
// subdevice.
//
// c.objsMu must be locked.
func (c *rootClient) recordKernelDMAMappingLocked(ctx, virt, mem nvgpu.Handle, offset, length, gpuVA uint64, flags uint32) {
	ctxObj, virtObj, memObj := c.resources[ctx], c.resources[virt], c.resources[mem]
	if ctxObj == nil || virtObj == nil || memObj == nil {
		return
	}
	if virtObj.class != nvgpu.NV50_MEMORY_VIRTUAL && virtObj.class != nvgpu.NV01_MEMORY_VIRTUAL {
		return
	}
	device, ok := c.resources[virtObj.parent]
	if ok && device.class == nvgpu.NV20_SUBDEVICE_0 {
		device, ok = c.resources[device.parent]
	}
	if !ok || device.class != nvgpu.NV01_DEVICE_0 {
		return
	}
	if len(c.kernelDMAMappings) >= c.kernelDMAMappingsPruneAt {
		// DeleteFunc zeroes the dropped tail, so that the backing array does
		// not keep freed objects alive.
		c.kernelDMAMappings = slices.DeleteFunc(c.kernelDMAMappings, func(m kernelDMAMapping) bool {
			return !c.kernelDMAMappingValidLocked(&m)
		})
		c.kernelDMAMappingsPruneAt = max(64, 2*len(c.kernelDMAMappings))
	}
	c.kernelDMAMappings = append(c.kernelDMAMappings, kernelDMAMapping{
		device:        device.handle,
		ctx:           ctx,
		ctxObj:        c.mappingObjectIdentityLocked(ctxObj),
		virt:          virt,
		virtObj:       c.mappingObjectIdentityLocked(virtObj),
		mem:           mem,
		memObj:        c.mappingObjectIdentityLocked(memObj),
		offset:        offset,
		length:        length,
		gpuVA:         gpuVA,
		kernelMapping: flags&nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE != 0,
		readOnly:      flags&nvgpu.NVOS46_FLAGS_ACCESS_MASK == nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY,
	})
}

// forgetKernelDMAMappingAtLocked removes the records of the mappings of virt
// made through ctx at GPU address gpuVA, which a NV_ESC_RM_UNMAP_MEMORY_DMA
// with no size unmaps. RM unmaps the mapping in ctx's context that starts at
// gpuVA, in
// src/nvidia/src/libraries/resserv/src/rs_server.c:serverInterUnmapInternal().
//
// c.objsMu must be locked.
func (c *rootClient) forgetKernelDMAMappingAtLocked(virt, ctx nvgpu.Handle, gpuVA uint64) {
	// DeleteFunc zeroes the dropped tail, so that the backing array does not
	// keep freed objects alive.
	c.kernelDMAMappings = slices.DeleteFunc(c.kernelDMAMappings, func(m kernelDMAMapping) bool {
		return m.virt == virt && m.ctx == ctx && m.gpuVA == gpuVA
	})
}

// forgetKernelDMAMappingsInRangeLocked removes the records of the mappings of
// virt made through ctx that share an address with GPU addresses [gpuVA,
// gpuVA+size), which a successful NV_ESC_RM_UNMAP_MEMORY_DMA with size unmaps.
// RM unmaps every mapping in ctx's context in that range, in
// src/nvidia/src/libraries/resserv/src/rs_server.c:serverInterUnmapInternal(),
// and unmaps nothing if the range ends past the last address.
//
// c.objsMu must be locked.
func (c *rootClient) forgetKernelDMAMappingsInRangeLocked(virt, ctx nvgpu.Handle, gpuVA, size uint64) {
	if gpuVA+size < gpuVA {
		return
	}
	// DeleteFunc zeroes the dropped tail, so that the backing array does not
	// keep freed objects alive.
	c.kernelDMAMappings = slices.DeleteFunc(c.kernelDMAMappings, func(m kernelDMAMapping) bool {
		return m.virt == virt && m.ctx == ctx && rangesOverlap(m.gpuVA, m.length, gpuVA, size)
	})
}

// forgetKernelDMAMappingsFullyCoveredLocked removes the records of mappings
// of virt made through ctx that [gpuVA, gpuVA+size) fully covers. RM may have
// removed any of those mappings before a sized unmap failed. It keeps partially
// covered kernel mappings because RM refuses to split them.
//
// c.objsMu must be locked.
func (c *rootClient) forgetKernelDMAMappingsFullyCoveredLocked(virt, ctx nvgpu.Handle, gpuVA, size uint64) {
	if gpuVA+size < gpuVA {
		return
	}
	// DeleteFunc zeroes the dropped tail, so that the backing array does not
	// keep freed objects alive.
	c.kernelDMAMappings = slices.DeleteFunc(c.kernelDMAMappings, func(m kernelDMAMapping) bool {
		return m.virt == virt && m.ctx == ctx && rangeContains(gpuVA, size, m.gpuVA, m.length)
	})
}

// recordCPUMappingLocked records a successful NV_ESC_RM_MAP_MEMORY, or
// NV_ESC_RM_ALLOC_MEMORY with an mmap context, whose file is mf, of length
// bytes of memory mem from offset, in the context of object ctx, for which RM
// returned linearAddress. RM maps from the start of the page that holds
// offset, for the offset into that page plus length bytes, as
// src/nvidia/arch/nvalloc/unix/src/os.c:osMapPciMemoryAreaUser() does. mf's
// own mapping, which it maps with length bytes, covers length rounded up to
// a page from the same start. The CPU may write the mapping if writable is
// true.
//
// c.objsMu must be locked.
func (c *rootClient) recordCPUMappingLocked(mf *frontendFDMemmapFile, ctx, mem nvgpu.Handle, offset, length uint64, linearAddress nvgpu.P64, writable bool) {
	ctxObj, memObj := c.resources[ctx], c.resources[mem]
	if ctxObj == nil || memObj == nil || length == 0 {
		return
	}
	start := hostarch.PageRoundDown(offset)
	covered := offset - start + length
	if covered < length {
		return
	}
	if rounded, ok := hostarch.PageRoundUp(length); ok && rounded < covered {
		covered = rounded
	}
	if len(c.cpuMappings) >= c.cpuMappingsPruneAt {
		// DeleteFunc zeroes the dropped tail, so that the backing array does
		// not keep freed objects alive.
		c.cpuMappings = slices.DeleteFunc(c.cpuMappings, func(m cpuMapping) bool {
			return !c.cpuMappingInRMLocked(&m)
		})
		c.cpuMappingsPruneAt = max(64, 2*len(c.cpuMappings))
	}
	c.cpuMappings = append(c.cpuMappings, cpuMapping{
		mf:            mf.mappingIdentity(),
		ctx:           ctx,
		ctxObj:        c.mappingObjectIdentityLocked(ctxObj),
		mem:           mem,
		memObj:        c.mappingObjectIdentityLocked(memObj),
		offset:        start,
		length:        covered,
		linearAddress: linearAddress,
		writable:      writable,
	})
}

// cpuMappingIndexLocked returns the index of the record of the CPU mapping of
// memory mem at linearAddress that RM picks for NV_ESC_RM_UNMAP_MEMORY and
// NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO, or -1 if there is none. RM picks the
// oldest mapping of the memory at the address in
// src/nvidia/src/libraries/resserv/src/rs_resource.c:refFindCpuMappingWithFilter(),
// whose filter passes every mapping that the sentry made.
//
// c.objsMu must be locked.
func (c *rootClient) cpuMappingIndexLocked(mem nvgpu.Handle, linearAddress nvgpu.P64) int {
	for i := range c.cpuMappings {
		if m := &c.cpuMappings[i]; m.mem == mem && m.linearAddress == linearAddress && c.cpuMappingInRMLocked(m) {
			return i
		}
	}
	return -1
}

// forgetCPUMappingLocked removes the record of the CPU mapping of memory mem
// at linearAddress that a successful NV_ESC_RM_UNMAP_MEMORY unmaps, since RM
// no longer holds that mapping.
//
// c.objsMu must be locked.
func (c *rootClient) forgetCPUMappingLocked(mem nvgpu.Handle, linearAddress nvgpu.P64) {
	if i := c.cpuMappingIndexLocked(mem, linearAddress); i >= 0 {
		// Delete zeroes the dropped tail, so that the backing array does not
		// keep freed objects and closed files alive.
		c.cpuMappings = slices.Delete(c.cpuMappings, i, i+1)
	}
}

// cpuMappingKey is the memory and address that RM looks a CPU mapping up by.
type cpuMappingKey struct {
	mem           nvgpu.Handle
	linearAddress nvgpu.P64
}

// unmapContextCPUMappingsLocked removes the records of the CPU mappings that
// RM unmaps as it frees ctx, a device or subdevice that CPU mappings were made
// in the context of. For each mapping in ctx's context, oldest first, RM
// unmaps the oldest mapping of the same memory at the same address, whatever
// its context, until the mapping in ctx's context is gone, in
// src/nvidia/src/libraries/resserv/src/rs_client.c:_clientUnmapBackRefMappings(),
// whose serverUnmap() picks with no filter on teardown. So at each memory and
// address, RM unmaps every mapping up to the newest in ctx's context.
//
// c.objsMu must be locked.
func (c *rootClient) unmapContextCPUMappingsLocked(ctx *object) {
	if !slices.ContainsFunc(c.cpuMappings, func(m cpuMapping) bool { return m.ctxObj != nil && m.ctxObj.obj == ctx }) {
		return
	}
	unmapped := make([]bool, len(c.cpuMappings))
	unmapOlder := make(map[cpuMappingKey]bool)
	for i := len(c.cpuMappings) - 1; i >= 0; i-- {
		m := &c.cpuMappings[i]
		key := cpuMappingKey{m.mem, m.linearAddress}
		if m.ctxObj != nil && m.ctxObj.obj == ctx {
			unmapOlder[key] = true
		}
		unmapped[i] = unmapOlder[key]
	}
	kept := c.cpuMappings[:0]
	for i, m := range c.cpuMappings {
		if !unmapped[i] {
			kept = append(kept, m)
		}
	}
	// Zero the dropped tail, so that the backing array does not keep freed
	// objects and closed files alive.
	clear(c.cpuMappings[len(kept):])
	c.cpuMappings = kept
}

// updateCPUMappingLocked sets the address of the record of the CPU mapping of
// memory mem at oldAddress to newAddress, after a successful
// NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO, which updates the address that RM
// names that mapping by in
// src/nvidia/arch/nvalloc/unix/src/osapi.c:rm_update_device_mapping_info().
//
// c.objsMu must be locked.
func (c *rootClient) updateCPUMappingLocked(mem nvgpu.Handle, oldAddress, newAddress nvgpu.P64) {
	if i := c.cpuMappingIndexLocked(mem, oldAddress); i >= 0 {
		c.cpuMappings[i].linearAddress = newAddress
	}
}
