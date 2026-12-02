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
	"maps"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// mappingTestClient returns a client with device 1 and its subdevice 2, and
// the nvproxy that owns it.
func mappingTestClient(t *testing.T) (*nvproxy, *rootClient) {
	ctx := context.Background()
	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
	clientH := nvgpu.Handle{Val: 0xc1d00001}
	nvp.objAdd(ctx, client, clientH, nvgpu.NV01_ROOT_CLIENT, client, nvgpu.Handle{})
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 1}, nvgpu.NV01_DEVICE_0, &miscObject{}, clientH)
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 2}, nvgpu.NV20_SUBDEVICE_0, &miscObject{}, nvgpu.Handle{Val: 1})
	return nvp, client
}

// A channel takes the VA space of its context share, or else of its channel
// group, or else the one it is allocated with.
func TestChannelVASpace(t *testing.T) {
	nvp, client := mappingTestClient(t)
	ctx := context.Background()
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 50}, nvgpu.KEPLER_CHANNEL_GROUP_A, &miscObject{object: object{vaSpace: nvgpu.Handle{Val: 40}}}, nvgpu.Handle{Val: 1})
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 51}, nvgpu.FERMI_CONTEXT_SHARE_A, &miscObject{object: object{vaSpace: nvgpu.Handle{Val: 41}}}, nvgpu.Handle{Val: 50})
	for _, tc := range []struct {
		name     string
		parent   uint32
		ctxShare uint32
		vaSpace  uint32
		want     uint32
	}{
		{"under device", 1, 0, 42, 42},
		{"under channel group", 50, 0, 0, 40},
		{"with context share", 50, 51, 0, 41},
		{"with context share RM allocated", 50, 0xcaf00001, 0, 40},
	} {
		if got := client.channelVASpaceLocked(nvgpu.Handle{Val: tc.parent}, nvgpu.Handle{Val: tc.ctxShare}, nvgpu.Handle{Val: tc.vaSpace}); got.Val != tc.want {
			t.Errorf("%s: VA space %v, want %d", tc.name, got, tc.want)
		}
	}
}

// A kernel mapping is recorded under the device of its virtual memory, and
// only into virtual memory of a device or subdevice, since RM looks up kernel
// mappings among a device's virtual memory objects only.
func TestKernelDMAMappingRecordedUnderDevice(t *testing.T) {
	for _, tc := range []struct {
		name       string
		virtClass  nvgpu.ClassID
		virtParent uint32
		wantDevice uint32
		wantRecord bool
	}{
		{"NV50_MEMORY_VIRTUAL under device", nvgpu.NV50_MEMORY_VIRTUAL, 1, 1, true},
		{"NV50_MEMORY_VIRTUAL under subdevice", nvgpu.NV50_MEMORY_VIRTUAL, 2, 1, true},
		{"NV01_MEMORY_VIRTUAL under device", nvgpu.NV01_MEMORY_VIRTUAL, 1, 1, true},
		{"context DMA", nvgpu.NV01_CONTEXT_DMA, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := mappingTestClient(t)
			ctx := context.Background()
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 20}, tc.virtClass, &miscObject{}, nvgpu.Handle{Val: tc.virtParent})
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
			client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x100000, 0)
			if got := len(client.kernelDMAMappings) == 1; got != tc.wantRecord {
				t.Fatalf("recorded %v, want %v", got, tc.wantRecord)
			}
			if tc.wantRecord && client.kernelDMAMappings[0].device.Val != tc.wantDevice {
				t.Errorf("recorded under device %v, want %d", client.kernelDMAMappings[0].device, tc.wantDevice)
			}
		})
	}
}

// recordedKernelDMAAddresses returns the GPU addresses of the client's kernel
// mapping records, valid or not, from the oldest to the newest.
func recordedKernelDMAAddresses(client *rootClient) []uint64 {
	var gpuVAs []uint64
	for _, m := range client.kernelDMAMappings {
		gpuVAs = append(gpuVAs, m.gpuVA)
	}
	return gpuVAs
}

// NV_ESC_RM_UNMAP_MEMORY_DMA forgets the mappings that RM unmaps. It keeps
// every record when the ioctl or RM's client validation rejects the unmap.
// With no size, it names the mapping of the virtual memory that starts at the
// GPU address among those made through the device or subdevice it names. A
// successful sized unmap names every such mapping in the range. Any other
// failed sized unmap forgets every fully covered mapping that RM could have
// removed and keeps partially covered kernel mappings.
func TestKernelDMAMappingForgottenOnUnmap(t *testing.T) {
	both := []uint64{0x100000, 0x200000}
	for _, tc := range []struct {
		name   string
		virt   uint32
		device uint32
		gpuVA  uint64
		size   uint64
		status uint32
		err    error
		want   []uint64
	}{
		{"at a mapping's start", 20, 1, 0x100000, 0, nvgpu.NV_OK, nil, []uint64{0x200000}},
		{"at a mapping's start that RM fails", 20, 1, 0x100000, 0, nvgpu.NV_ERR_INVALID_ARGUMENT, nil, []uint64{0x200000}},
		{"at a mapping's start that client validation rejects", 20, 1, 0x100000, 0, nvgpu.NV_ERR_INVALID_CLIENT, nil, both},
		{"at a mapping's start whose ioctl fails", 20, 1, 0x100000, 0, nvgpu.NV_OK, unix.EFAULT, both},
		{"inside a mapping", 20, 1, 0x100800, 0, nvgpu.NV_ERR_OBJECT_NOT_FOUND, nil, both},
		{"past a mapping", 20, 1, 0x101000, 0, nvgpu.NV_ERR_OBJECT_NOT_FOUND, nil, both},
		{"through another context", 20, 2, 0x100000, 0, nvgpu.NV_ERR_OBJECT_NOT_FOUND, nil, both},
		{"in other virtual memory", 22, 1, 0x100000, 0, nvgpu.NV_ERR_OBJECT_NOT_FOUND, nil, both},
		{"range over the first mapping", 20, 1, 0x100000, 0x1000, nvgpu.NV_OK, nil, []uint64{0x200000}},
		{"range from the first mapping over both", 20, 1, 0x100000, 0x101000, nvgpu.NV_OK, nil, nil},
		{"range from a gap over both", 20, 1, 0xff000, 0x200000, nvgpu.NV_OK, nil, nil},
		{"range into the second mapping's first byte", 20, 1, 0x101000, 0xff001, nvgpu.NV_ERR_INVALID_ARGUMENT, nil, both},
		{"range that fails partway", 20, 1, 0x100000, 0x100800, nvgpu.NV_ERR_INVALID_ARGUMENT, nil, []uint64{0x200000}},
		{"range whose split record allocation fails", 20, 1, 0x100000, 0x100800, nvgpu.NV_ERR_NO_MEMORY, nil, []uint64{0x200000}},
		{"range whose later split allocation is exhausted", 20, 1, 0x100000, 0x100800, nvgpu.NV_ERR_INSUFFICIENT_RESOURCES, nil, []uint64{0x200000}},
		{"fully covered range whose unmap fails", 20, 1, 0x100000, 0x101000, nvgpu.NV_ERR_INVALID_STATE, nil, nil},
		{"fully covered range that client validation rejects", 20, 1, 0x100000, 0x101000, nvgpu.NV_ERR_INVALID_CLIENT, nil, both},
		{"fully covered range whose ioctl fails", 20, 1, 0x100000, 0x101000, nvgpu.NV_OK, unix.EFAULT, both},
		{"range ending at a mapping's start", 20, 1, 0xff000, 0x1000, nvgpu.NV_OK, nil, both},
		{"range starting at a mapping's end", 20, 1, 0x101000, 0xff000, nvgpu.NV_OK, nil, both},
		{"range through another context", 20, 2, 0x100000, 0x200000, nvgpu.NV_OK, nil, both},
		{"range in other virtual memory", 22, 1, 0x100000, 0x200000, nvgpu.NV_OK, nil, both},
		{"range past the last address", 20, 1, 0x100000, ^uint64(0), nvgpu.NV_ERR_INVALID_ARGUMENT, nil, both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			nvp.version = nvconf.NewDriverVersion(620, 70, 6)
			ctx := context.Background()
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 20}, nvgpu.NV01_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 22}, nvgpu.NV01_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 23}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
			client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x100000, 0)
			client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 23}, 0, 0x1000, 0x200000, 0)
			a := dmaMappingArgs{client: client.handle, device: nvgpu.Handle{Val: tc.device}, dma: nvgpu.Handle{Val: tc.virt}, dmaOffset: tc.gpuVA, size: tc.size}
			if _, err := unmapMemoryDMAAndForget(ctx, nvp, a, func() (uintptr, dmaMappingArgs, uint32, error) {
				return 0, a, tc.status, tc.err
			}); err != tc.err {
				t.Fatalf("unmap returned error %v, want %v", err, tc.err)
			}
			if got := recordedKernelDMAAddresses(client); !slices.Equal(got, tc.want) {
				t.Errorf("kernel mapping records at GPU addresses %#x, want %#x", got, tc.want)
			}
		})
	}
}

// A failed sized unmap forgets every fully covered mapping and keeps every
// partially covered kernel mapping, whichever order RM traverses them in.
func TestKernelDMAMappingForgottenOnFailedRangeInDriverOrder(t *testing.T) {
	for _, tc := range []struct {
		name      string
		version   nvconf.DriverVersion
		addresses []uint64
		gpuVA     uint64
		size      uint64
		status    uint32
		want      []uint64
	}{
		{
			name:      "580 partial kernel mapping after a higher mapping",
			version:   nvconf.NewDriverVersion(580, 196, 7),
			addresses: []uint64{0x200000, 0x100000, 0x180000},
			gpuVA:     0x100800,
			size:      0x100800,
			status:    nvgpu.NV_ERR_INVALID_ARGUMENT,
			want:      []uint64{0x100000},
		},
		{
			name:      "580 failure at the first inserted mapping",
			version:   nvconf.NewDriverVersion(580, 196, 7),
			addresses: []uint64{0x100000, 0x200000, 0x180000},
			gpuVA:     0x100800,
			size:      0x100800,
			status:    nvgpu.NV_ERR_INVALID_ARGUMENT,
			want:      []uint64{0x100000},
		},
		{
			name:      "620 split record allocation after lower full coverage",
			version:   nvconf.NewDriverVersion(620, 70, 6),
			addresses: []uint64{0x180000, 0x100000, 0x140000},
			gpuVA:     0x100000,
			size:      0x80800,
			status:    nvgpu.NV_ERR_NO_MEMORY,
			want:      []uint64{0x180000},
		},
		{
			name:      "620 split record allocation at the first GPU address",
			version:   nvconf.NewDriverVersion(620, 70, 6),
			addresses: []uint64{0x200000, 0x100000, 0x180000},
			gpuVA:     0x100800,
			size:      0x100800,
			status:    nvgpu.NV_ERR_NO_MEMORY,
			want:      []uint64{0x100000},
		},
		{
			name:      "620 invalid state at the first GPU address",
			version:   nvconf.NewDriverVersion(620, 70, 6),
			addresses: []uint64{0x200000, 0x100000, 0x180000},
			gpuVA:     0x100800,
			size:      0x100800,
			status:    nvgpu.NV_ERR_INVALID_STATE,
			want:      []uint64{0x100000},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			nvp.version = tc.version
			ctx := context.Background()
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 20}, nvgpu.NV01_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
			for _, gpuVA := range tc.addresses {
				client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, gpuVA, 0)
			}
			a := dmaMappingArgs{client: client.handle, device: nvgpu.Handle{Val: 1}, dma: nvgpu.Handle{Val: 20}, dmaOffset: tc.gpuVA, size: tc.size}
			if _, err := unmapMemoryDMAAndForget(ctx, nvp, a, func() (uintptr, dmaMappingArgs, uint32, error) {
				return 0, a, tc.status, nil
			}); err != nil {
				t.Fatalf("unmap returned error %v", err)
			}
			if got := recordedKernelDMAAddresses(client); !slices.Equal(got, tc.want) {
				t.Errorf("kernel mapping records at GPU addresses %#x, want %#x", got, tc.want)
			}
		})
	}
}

// The fields that nvproxy records come from the parameters of
// NV_ESC_RM_MAP_MEMORY_DMA and NV_ESC_RM_UNMAP_MEMORY_DMA in every driver's
// layout, with no size for an unmap whose layout has none.
func TestDMAMappingArgsFromEveryLayout(t *testing.T) {
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	mapped := dmaMappingArgs{client: h(1), device: h(2), dma: h(3), memory: h(4), offset: 5, length: 6, flags: 7, dmaOffset: 8}
	unmapped := dmaMappingArgs{client: h(1), device: h(2), dma: h(3), memory: h(4), flags: 7, dmaOffset: 8}
	unmappedRange := unmapped
	unmappedRange.size = 9
	for _, tc := range []struct {
		name string
		got  dmaMappingArgs
		want dmaMappingArgs
	}{
		{"NVOS46_PARAMETERS", nvos46Args(&nvgpu.NVOS46_PARAMETERS{Client: h(1), Device: h(2), Dma: h(3), Memory: h(4), Offset: 5, Length: 6, Flags: 7, DmaOffset: 8}), mapped},
		{"NVOS46_PARAMETERS_V580", nvos46ArgsV580(&nvgpu.NVOS46_PARAMETERS_V580{Client: h(1), Device: h(2), Dma: h(3), Memory: h(4), Offset: 5, Length: 6, Flags: 7, Flags2: 10, KindOverride: 11, DmaOffset: 8}), mapped},
		{"NVOS47_PARAMETERS", nvos47Args(&nvgpu.NVOS47_PARAMETERS{Client: h(1), Device: h(2), Dma: h(3), Memory: h(4), Flags: 7, DmaOffset: 8}), unmapped},
		{"NVOS47_PARAMETERS_V550", nvos47ArgsV550(&nvgpu.NVOS47_PARAMETERS_V550{Client: h(1), Device: h(2), Dma: h(3), Memory: h(4), Flags: 7, DmaOffset: 8, Size: 9}), unmappedRange},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, tc.got, tc.want)
		}
	}
}

// A kernel mapping is valid only while RM holds it, so not once the device
// or subdevice it was made through is freed, which RM unmaps it with, or once
// its virtual memory or memory is freed.
func TestKernelDMAMappingValidWhileItsObjectsLive(t *testing.T) {
	for _, tc := range []struct {
		name      string
		virtUnder uint32
		ctx       uint32
		free      uint32
		wantValid bool
	}{
		{"made through the device", 1, 1, 0, true},
		{"made through a subdevice", 1, 2, 0, true},
		{"made through a subdevice that is freed", 1, 2, 2, false},
		{"under a subdevice that is freed", 2, 2, 2, false},
		{"made through the device, with a subdevice freed", 1, 1, 2, true},
		{"whose virtual memory is freed", 1, 1, 20, false},
		{"whose memory is freed", 1, 1, 21, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			ctx := context.Background()
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 20}, nvgpu.NV01_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: tc.virtUnder})
			client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: tc.ctx}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x100000, 0)
			if tc.free != 0 {
				nvp.objFree(ctx, client, nvgpu.Handle{Val: tc.free})
			}
			if len(client.kernelDMAMappings) != 1 {
				t.Fatalf("kernel mapping records %+v, want one", client.kernelDMAMappings)
			}
			if got := client.kernelDMAMappingValidLocked(&client.kernelDMAMappings[0]); got != tc.wantValid {
				t.Errorf("valid %v, want %v", got, tc.wantValid)
			}
		})
	}
}

// RM maps a CPU mapping from the start of the page that holds the offset
// asked for, so the file's offset 0 is that page, and extends it by the
// offset into that page. The record covers what both RM's mapping and the
// file's own mapping, of the length rounded up to a page, cover.
func TestCPUMappingRecordedFromPageStart(t *testing.T) {
	ps := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name           string
		offset, length uint64
		wantOffset     uint64
		wantLength     uint64
	}{
		{"aligned", ps, ps / 2, ps, ps / 2},
		{"unaligned within a page", ps + 0x100, ps / 2, ps, ps/2 + 0x100},
		{"unaligned across a page", 2*ps - 0x100, 0x200, ps, ps},
		{"unaligned over whole pages", ps + 0x100, 2 * ps, ps, 2 * ps},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := mappingTestClient(t)
			nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
			client.recordCPUMappingLocked(&frontendFDMemmapFile{}, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 21}, tc.offset, tc.length, 0, true)
			if len(client.cpuMappings) != 1 || client.cpuMappings[0].offset != tc.wantOffset || client.cpuMappings[0].length != tc.wantLength {
				t.Errorf("CPU mapping records %+v, want one from offset %#x for %#x bytes", client.cpuMappings, tc.wantOffset, tc.wantLength)
			}
		})
	}
}

// Once a record slice reaches its prune length, records whose objects were
// freed are pruned and live ones are kept. Closed files provide no file for
// lookup before and after pruning.
func TestStaleMappingRecordsArePruned(t *testing.T) {
	nvp, client := mappingTestClient(t)
	ctx := context.Background()
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 20}, nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 22}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
	freed := &frontendFDMemmapFile{}
	closed := &frontendFDMemmapFile{}
	for i := 0; i < 100; i++ {
		client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, uint64(i)*0x1000, 0)
		client.recordCPUMappingLocked(freed, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0, true)
		client.recordCPUMappingLocked(closed, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 22}, 0, 0x1000, 0, true)
	}
	nvp.objFree(ctx, client, nvgpu.Handle{Val: 21})
	closed.closed = true
	live := &frontendFDMemmapFile{}
	for i := 0; i < 100; i++ {
		client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 22}, 0, 0x1000, uint64(i)*0x1000, 0)
		client.recordCPUMappingLocked(live, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 22}, 0, 0x1000, 0, true)
	}
	for _, m := range client.kernelDMAMappings {
		if m.mem.Val != 22 {
			t.Fatalf("kernel mapping of freed memory %v kept after pruning", m.mem)
		}
	}
	files := make(map[*frontendFDMemmapFile]int)
	for _, m := range client.cpuMappings {
		files[m.mappingFile()]++
	}
	want := map[*frontendFDMemmapFile]int{nil: 100, live: 100}
	if len(client.kernelDMAMappings) != 100 || !maps.Equal(files, want) {
		t.Errorf("kept %d kernel mappings and CPU mappings through files %v, want 100 kernel mappings and %v (freed %p, closed %p)", len(client.kernelDMAMappings), files, want, freed, closed)
	}
}

// Closing a mapping file and a check of a record of the file, made by a thread
// that holds the client's objsMu, both finish, since objsMu is ordered before
// mmapMu.
func TestMappingFileCloseConcurrentWithRecordCheck(t *testing.T) {
	for i := 0; i < 20; i++ {
		nvp, client := mappingTestClient(t)
		client.params.fd = &frontendFD{}
		nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
		mf := &frontendFDMemmapFile{nvp: nvp, clients: map[*rootClient]struct{}{client: {}}, hostFD: -1}
		client.recordCPUMappingLocked(mf, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x10000, true)
		locked := make(chan struct{})
		check := make(chan struct{})
		checked := make(chan struct{})
		go func() {
			client.objsMu.Lock()
			close(locked)
			<-check
			// Close sets closed before it takes objsMu. The record check can
			// finish only if Close released mmapMu first.
			for !mf.isClosed() {
				runtime.Gosched()
			}
			client.cpuMappingValidLocked(&client.cpuMappings[0])
			client.objsMu.Unlock()
			close(checked)
		}()
		<-locked
		closed := make(chan struct{})
		go func() {
			mf.Close()
			close(closed)
		}()
		close(check)
		timeout := time.After(5 * time.Second)
		for _, done := range []chan struct{}{checked, closed} {
			select {
			case <-done:
			case <-timeout:
				t.Fatalf("iteration %d: Close and the check did not finish in 5s", i)
			}
		}
	}
}

// A kernel mapping records whether its GPU mapping is read-only.
func TestKernelDMAMappingRecordsReadOnlyAccess(t *testing.T) {
	for _, tc := range []struct {
		name         string
		flags        uint32
		wantReadOnly bool
	}{
		{"read-write", nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, false},
		{"read-only", nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE | nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY, true},
		{"write-only", nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE | nvgpu.NVOS46_FLAGS_ACCESS_WRITE_ONLY, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := mappingTestClient(t)
			ctx := context.Background()
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 20}, nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
			client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x100000, tc.flags)
			if len(client.kernelDMAMappings) != 1 || client.kernelDMAMappings[0].readOnly != tc.wantReadOnly {
				t.Errorf("records %+v, want one with read-only %v", client.kernelDMAMappings, tc.wantReadOnly)
			}
		})
	}
}

// cpuMappingTestOps applies changes to the CPU mapping records of a client
// with memory 21 and 22 of device 1, naming the file of each mapping.
type cpuMappingTestOps struct {
	nvp    *nvproxy
	client *rootClient
	mfs    map[string]*frontendFDMemmapFile
}

// mapMemory records a mapping of memory 21 through a new file called name, in
// the context of object ctx, at address addr.
func (o *cpuMappingTestOps) mapMemory(name string, ctx uint32, addr nvgpu.P64) {
	o.mfs[name] = &frontendFDMemmapFile{}
	o.client.recordCPUMappingLocked(o.mfs[name], nvgpu.Handle{Val: ctx}, nvgpu.Handle{Val: 21}, 0, 0x1000, addr, true)
}

// mapOtherMemory records a mapping of memory 22 through a new file called
// name, in the context of object ctx, at address addr.
func (o *cpuMappingTestOps) mapOtherMemory(name string, ctx uint32, addr nvgpu.P64) {
	o.mfs[name] = &frontendFDMemmapFile{}
	o.client.recordCPUMappingLocked(o.mfs[name], nvgpu.Handle{Val: ctx}, nvgpu.Handle{Val: 22}, 0, 0x1000, addr, true)
}

// mapMemoryNotWritable records a mapping of memory 21 that the CPU may not
// write through a new file called name, in the context of object ctx, at
// address addr.
func (o *cpuMappingTestOps) mapMemoryNotWritable(name string, ctx uint32, addr nvgpu.P64) {
	o.mfs[name] = &frontendFDMemmapFile{}
	o.client.recordCPUMappingLocked(o.mfs[name], nvgpu.Handle{Val: ctx}, nvgpu.Handle{Val: 21}, 0, 0x1000, addr, false)
}

// validNames returns the names of the files of the valid records, in order.
func (o *cpuMappingTestOps) validNames() []string {
	names := make(map[*frontendFDMemmapFile]string)
	for name, mf := range o.mfs {
		names[mf] = name
	}
	var valid []string
	for i := range o.client.cpuMappings {
		if m := &o.client.cpuMappings[i]; o.client.cpuMappingValidLocked(m) {
			valid = append(valid, names[m.mappingFile()])
		}
	}
	return valid
}

// NV_ESC_RM_UNMAP_MEMORY forgets, and NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO
// readdresses, the record of the mapping that RM picks, which is the oldest
// mapping that RM still holds of the memory at the address.
func TestCPUMappingRecordsFollowRM(t *testing.T) {
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	for _, tc := range []struct {
		name      string
		ops       func(o *cpuMappingTestOps)
		wantValid []string
	}{
		{"unmap picks the oldest at the address", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.mapMemory("b", 1, 0x8000)
			o.mapMemory("c", 1, 0x7000)
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, []string{"b", "c"}},
		{"unmap at another address", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.client.forgetCPUMappingLocked(h(21), 0x9000)
		}, []string{"a"}},
		{"unmap of other memory", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.client.forgetCPUMappingLocked(h(22), 0x7000)
		}, []string{"a"}},
		{"unmap skips a mapping that its context's free unmapped", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 2, 0x7000)
			o.mapMemory("b", 1, 0x7000)
			o.mapMemory("c", 1, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, []string{"c"}},
		{"freeing a context unmaps the older mappings at its address", func(o *cpuMappingTestOps) {
			o.mapMemory("b", 1, 0x7000)
			o.mapMemory("a", 2, 0x7000)
			o.mapMemory("c", 1, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
		}, []string{"c"}},
		{"unmap after a context's free picks the oldest mapping left", func(o *cpuMappingTestOps) {
			o.mapMemory("b", 1, 0x7000)
			o.mapMemory("a", 2, 0x7000)
			o.mapMemory("c", 1, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, nil},
		{"freeing a context unmaps up to its newest mapping at the address", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 2, 0x7000)
			o.mapMemory("b", 1, 0x7000)
			o.mapMemory("c", 2, 0x7000)
			o.mapMemory("d", 1, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
		}, []string{"d"}},
		{"freeing a device context unmaps the older mappings at its address", func(o *cpuMappingTestOps) {
			o.nvp.objAdd(context.Background(), o.client, h(3), nvgpu.NV01_DEVICE_0, &miscObject{}, o.client.handle)
			o.mapMemory("a", 1, 0x7000)
			o.mapMemory("b", 3, 0x7000)
			o.mapMemory("c", 1, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(3))
		}, []string{"c"}},
		{"freeing a context keeps mappings at other addresses", func(o *cpuMappingTestOps) {
			o.mapMemory("b", 1, 0x8000)
			o.mapMemory("a", 2, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
		}, []string{"b"}},
		{"freeing a context keeps mappings of other memory", func(o *cpuMappingTestOps) {
			o.mapOtherMemory("b", 1, 0x7000)
			o.mapMemory("a", 2, 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
		}, []string{"b"}},
		{"freeing a context skips mappings that RM unmapped", func(o *cpuMappingTestOps) {
			o.mapMemory("b", 1, 0x7000)
			o.mapMemory("a", 2, 0x7000)
			o.mapMemory("c", 1, 0x7000)
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
			o.nvp.objFree(context.Background(), o.client, h(2))
		}, []string{"c"}},
		{"unmap counts a mapping whose file closed", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.mapMemory("b", 1, 0x7000)
			o.mfs["a"].closed = true
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, []string{"b"}},
		{"unmap counts a mapping that is not writable", func(o *cpuMappingTestOps) {
			o.mapMemoryNotWritable("a", 1, 0x7000)
			o.mapMemory("b", 1, 0x7000)
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, []string{"b"}},
		{"update counts a mapping that is not writable", func(o *cpuMappingTestOps) {
			o.mapMemoryNotWritable("a", 1, 0x7000)
			o.mapMemory("b", 1, 0x7000)
			o.client.updateCPUMappingLocked(h(21), 0x7000, 0x9000)
			o.client.forgetCPUMappingLocked(h(21), 0x9000)
		}, []string{"b"}},
		{"unmap at the updated address", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.client.updateCPUMappingLocked(h(21), 0x7000, 0x9000)
			o.client.forgetCPUMappingLocked(h(21), 0x9000)
		}, nil},
		{"unmap at the address before the update", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.client.updateCPUMappingLocked(h(21), 0x7000, 0x9000)
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, []string{"a"}},
		{"update picks the oldest at the address", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.mapMemory("b", 1, 0x7000)
			o.client.updateCPUMappingLocked(h(21), 0x7000, 0x9000)
			o.client.forgetCPUMappingLocked(h(21), 0x9000)
		}, []string{"b"}},
		{"update of other memory", func(o *cpuMappingTestOps) {
			o.mapMemory("a", 1, 0x7000)
			o.client.updateCPUMappingLocked(h(22), 0x7000, 0x9000)
			o.client.forgetCPUMappingLocked(h(21), 0x7000)
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := mappingTestClient(t)
			ctx := context.Background()
			nvp.objAdd(ctx, client, h(21), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, h(1))
			nvp.objAdd(ctx, client, h(22), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, h(1))
			o := &cpuMappingTestOps{nvp: nvp, client: client, mfs: make(map[string]*frontendFDMemmapFile)}
			tc.ops(o)
			if got := o.validNames(); !slices.Equal(got, tc.wantValid) {
				t.Errorf("valid records through %v, want %v", got, tc.wantValid)
			}
		})
	}
}

// A CPU mapping record is stale once its memory or the object it was mapped
// in the context of is freed, which unmaps it in RM, or once its file closes.
func TestCPUMappingValidity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		teardown  func(*nvproxy, *rootClient, *frontendFDMemmapFile)
		wantValid bool
	}{
		{"live", func(*nvproxy, *rootClient, *frontendFDMemmapFile) {}, true},
		{"memory freed", func(nvp *nvproxy, c *rootClient, _ *frontendFDMemmapFile) {
			nvp.objFree(context.Background(), c, nvgpu.Handle{Val: 21})
		}, false},
		{"context freed", func(nvp *nvproxy, c *rootClient, _ *frontendFDMemmapFile) {
			nvp.objFree(context.Background(), c, nvgpu.Handle{Val: 2})
		}, false},
		{"file closed", func(_ *nvproxy, _ *rootClient, mf *frontendFDMemmapFile) {
			mf.closed = true
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := mappingTestClient(t)
			nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
			mf := &frontendFDMemmapFile{}
			client.recordCPUMappingLocked(mf, nvgpu.Handle{Val: 2}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x7000, true)
			// Freeing the context removes the record, so check a copy of it.
			m := client.cpuMappings[0]
			tc.teardown(nvp, client, mf)
			if got := client.cpuMappingValidLocked(&m); got != tc.wantValid {
				t.Errorf("valid %v, want %v", got, tc.wantValid)
			}
		})
	}
}

// testMapFile returns a control device file of nvp opened with flags, with no
// host file.
func testMapFile(t *testing.T, nvp *nvproxy, flags uint32) *frontendFD {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("nvidiactl")
	defer vd.DecRef(ctx)
	fd := &frontendFD{dev: &frontendDevice{nvp: nvp, minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE}}
	fd.hostFD = -1
	fd.memmapFile.hostFD = -1
	if err := fd.vfsfd.Init(fd, flags, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{SpecialFile: true}); err != nil {
		t.Fatalf("file init: %v", err)
	}
	return fd
}

// displayMappingTestClient returns a client as mappingTestClient does, with
// memory 21 of device 1, known to an nvproxy with the display capability.
func displayMappingTestClient(t *testing.T) (*nvproxy, *rootClient) {
	nvp, client := mappingTestClient(t)
	client.controlFile = testControlFile(nvp)
	nvp.capsEnabled = nvconf.CapDisplay
	nvp.clients[client.handle] = client
	nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
	return nvp, client
}

// recordedWritable returns whether each of the client's CPU mapping records
// is writable, from the oldest to the newest.
func recordedWritable(client *rootClient) []bool {
	var writable []bool
	for _, m := range client.cpuMappings {
		writable = append(writable, m.writable)
	}
	return writable
}

// NV_ESC_RM_MAP_MEMORY records a CPU mapping as writable only if it lacks
// NVOS33_FLAGS_ACCESS_READ_ONLY and its file is open for reading and writing,
// which a shared writable mmap of the host file needs, even when it is newer
// than a mapping of the same memory through a file open for both.
func TestMapMemoryRecordsWritableOnlyThroughReadWriteFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		// openFlags are the open flags of the files that map memory 21, from
		// the oldest mapping to the newest.
		openFlags    []uint32
		accessFlags  uint32
		wantWritable []bool
	}{
		{"O_RDWR", []uint32{linux.O_RDWR}, 0, []bool{true}},
		{"O_RDONLY", []uint32{linux.O_RDONLY}, 0, []bool{false}},
		{"O_WRONLY", []uint32{linux.O_WRONLY}, 0, []bool{false}},
		{"O_RDONLY newer than O_RDWR", []uint32{linux.O_RDWR, linux.O_RDONLY}, 0, []bool{true, false}},
		{"O_RDWR with read-only access", []uint32{linux.O_RDWR}, nvgpu.NVOS33_FLAGS_ACCESS_READ_ONLY, []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			for i, flags := range tc.openFlags {
				mapFile := testMapFile(t, nvp, flags)
				var p nvgpu.IoctlNVOS33ParametersWithFD
				p.Params.HClient = client.handle
				p.Params.HDevice = nvgpu.Handle{Val: 1}
				p.Params.HMemory = nvgpu.Handle{Val: 21}
				p.Params.Length = 0x1000
				p.Params.Flags = tc.accessFlags
				addr := nvgpu.P64(0x7000 + 0x1000*uint64(i))
				if _, err := mapMemoryAndRecord(context.Background(), nvp, client.controlFile, mapFile, &p, func() (uintptr, error) {
					p.Params.Status = nvgpu.NV_OK
					p.Params.PLinearAddress = addr
					return 0, nil
				}); err != nil {
					t.Fatalf("map: %v", err)
				}
			}
			if got := recordedWritable(client); !slices.Equal(got, tc.wantWritable) {
				t.Errorf("writable %v, want %v", got, tc.wantWritable)
			}
		})
	}
}

// NV_ESC_RM_ALLOC_MEMORY of NV01_MEMORY_SYSTEM that RM maps at once records
// the CPU mapping as writable only if its file is open for reading and
// writing, which a shared writable mmap of the host file needs, even when it
// is newer than a mapping through a file open for both.
func TestAllocMemorySystemRecordsWritableOnlyThroughReadWriteFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		// openFlags are the open flags of the files that each allocation is
		// mapped through, from the oldest to the newest.
		openFlags    []uint32
		wantWritable []bool
	}{
		{"O_RDWR", []uint32{linux.O_RDWR}, []bool{true}},
		{"O_RDONLY", []uint32{linux.O_RDONLY}, []bool{false}},
		{"O_WRONLY", []uint32{linux.O_WRONLY}, []bool{false}},
		{"O_RDONLY newer than O_RDWR", []uint32{linux.O_RDWR, linux.O_RDONLY}, []bool{true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			for i, flags := range tc.openFlags {
				mapFile := testMapFile(t, nvp, flags)
				var p nvgpu.IoctlNVOS02ParametersWithFD
				p.Params.HRoot = client.handle
				p.Params.HObjectParent = nvgpu.Handle{Val: 1}
				p.Params.HObjectNew = nvgpu.Handle{Val: 30 + uint32(i)}
				p.Params.HClass = nvgpu.NV01_MEMORY_SYSTEM
				p.Params.Limit = 0xfff
				addr := nvgpu.P64(0x7000 + 0x1000*uint64(i))
				if _, status, err := allocMemorySystem(context.Background(), nvp, mapFile, &p, func() (uintptr, error) {
					p.Params.Status = nvgpu.NV_OK
					p.Params.PMemory = addr
					return 0, nil
				}); status != nvgpu.NV_OK || err != nil {
					t.Fatalf("alloc status %#x and error %v, want NV_OK and none", status, err)
				}
			}
			if got := recordedWritable(client); !slices.Equal(got, tc.wantWritable) {
				t.Errorf("writable %v, want %v", got, tc.wantWritable)
			}
		})
	}
}

// Closing a mapping file makes the records of its mappings stale and releases
// the file immediately, also in a client that the file holds no reference on.
func TestMappingFileCloseMakesRecordsStale(t *testing.T) {
	nvp, client := mappingTestClient(t)
	nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 21}, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
	mf := &frontendFDMemmapFile{nvp: nvp, hostFD: -1}
	client.recordCPUMappingLocked(mf, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x7000, true)
	if err := mf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if client.cpuMappingValidLocked(&client.cpuMappings[0]) {
		t.Errorf("record of a closed file is valid")
	}
	if client.cpuMappings[0].mappingFile() != nil {
		t.Errorf("record retained the closed file")
	}
}

// recordedCPUMapping is what a CPU mapping record says about the mapping.
type recordedCPUMapping struct {
	ctx, mem       uint32
	offset, length uint64
	linearAddress  nvgpu.P64
	writable       bool
}

// recordedCPUMappings returns what each of the client's CPU mapping records
// says, from the oldest to the newest.
func recordedCPUMappings(client *rootClient) []recordedCPUMapping {
	var records []recordedCPUMapping
	for _, m := range client.cpuMappings {
		records = append(records, recordedCPUMapping{m.ctx.Val, m.mem.Val, m.offset, m.length, m.linearAddress, m.writable})
	}
	return records
}

// testMapMemory returns a function that makes a NV_ESC_RM_MAP_MEMORY of a page
// of memory 21 from its third page, in the context of subdevice 2, at address
// 0x7000, for which RM returns status and the ioctl returns err.
func testMapMemory(status uint32, err error) func(*testing.T, *nvproxy, *rootClient) {
	return func(t *testing.T, nvp *nvproxy, client *rootClient) {
		var p nvgpu.IoctlNVOS33ParametersWithFD
		p.Params.HClient = client.handle
		p.Params.HDevice = nvgpu.Handle{Val: 2}
		p.Params.HMemory = nvgpu.Handle{Val: 21}
		p.Params.Offset = 2 * uint64(hostarch.PageSize)
		p.Params.Length = uint64(hostarch.PageSize)
		mapFile := testMapFile(t, nvp, linux.O_RDWR)
		if _, gotErr := mapMemoryAndRecord(context.Background(), nvp, client.controlFile, mapFile, &p, func() (uintptr, error) {
			p.Params.Status = status
			p.Params.PLinearAddress = 0x7000
			return 0, err
		}); gotErr != err {
			t.Fatalf("map returned error %v, want %v", gotErr, err)
		}
	}
}

// testAllocMemorySystem returns a function that makes a NV_ESC_RM_ALLOC_MEMORY
// of three pages of NV01_MEMORY_SYSTEM 30 under device 1 with flags, for which
// RM returns status and address pMemory and the ioctl returns err. It fails
// the test unless RM is invoked with the mapping file's host file and the
// application's file descriptor is restored after.
func testAllocMemorySystem(flags, status uint32, pMemory nvgpu.P64, err error) func(*testing.T, *nvproxy, *rootClient) {
	return func(t *testing.T, nvp *nvproxy, client *rootClient) {
		const appFD, hostFD = 7, 1000
		mapFile := testMapFile(t, nvp, linux.O_RDWR)
		mapFile.hostFD = hostFD
		var p nvgpu.IoctlNVOS02ParametersWithFD
		p.Params.HRoot = client.handle
		p.Params.HObjectParent = nvgpu.Handle{Val: 1}
		p.Params.HObjectNew = nvgpu.Handle{Val: 30}
		p.Params.HClass = nvgpu.NV01_MEMORY_SYSTEM
		p.Params.Flags = flags
		p.Params.Limit = 3*uint64(hostarch.PageSize) - 1
		p.FD = appFD
		if _, gotStatus, gotErr := allocMemorySystem(context.Background(), nvp, mapFile, &p, func() (uintptr, error) {
			if p.FD != hostFD {
				t.Errorf("RM invoked with file descriptor %d, want the host file's %d", p.FD, hostFD)
			}
			p.Params.Status = status
			p.Params.PMemory = pMemory
			return 0, err
		}); gotStatus != nvgpu.NV_OK || gotErr != err {
			t.Fatalf("alloc returned status %#x and error %v, want NV_OK and %v", gotStatus, gotErr, err)
		}
		if p.FD != appFD {
			t.Errorf("file descriptor %d after the alloc, want the application's %d", p.FD, appFD)
		}
	}
}

// NV_ESC_RM_MAP_MEMORY, and NV_ESC_RM_ALLOC_MEMORY of NV01_MEMORY_SYSTEM that
// RM maps at once, record the CPU mapping that RM made, with the memory, the
// context, the offset and length it maps and the address RM returned, only
// with display, and only once RM has made it.
func TestCPUMappingRecordedOnlyWhenRMMapsWithDisplay(t *testing.T) {
	ps := uint64(hostarch.PageSize)
	noMap := uint32(nvgpu.NVOS02_FLAGS_MAPPING_NO_MAP << nvgpu.NVOS02_FLAGS_MAPPING_SHIFT)
	mapped := []recordedCPUMapping{{ctx: 2, mem: 21, offset: 2 * ps, length: ps, linearAddress: 0x7000, writable: true}}
	allocated := []recordedCPUMapping{{ctx: 1, mem: 30, offset: 0, length: 3 * ps, linearAddress: 0x7000, writable: true}}
	for _, tc := range []struct {
		name string
		caps nvconf.DriverCaps
		call func(*testing.T, *nvproxy, *rootClient)
		want []recordedCPUMapping
	}{
		{"map", nvconf.CapDisplay, testMapMemory(nvgpu.NV_OK, nil), mapped},
		{"map without display", nvconf.CapGraphics, testMapMemory(nvgpu.NV_OK, nil), nil},
		{"map that RM fails", nvconf.CapDisplay, testMapMemory(nvgpu.NV_ERR_INVALID_ARGUMENT, nil), nil},
		{"map whose ioctl fails", nvconf.CapDisplay, testMapMemory(nvgpu.NV_OK, unix.EFAULT), nil},
		{"alloc", nvconf.CapDisplay, testAllocMemorySystem(0, nvgpu.NV_OK, 0x7000, nil), allocated},
		{"alloc without display", nvconf.CapGraphics, testAllocMemorySystem(0, nvgpu.NV_OK, 0x7000, nil), nil},
		{"alloc that RM fails", nvconf.CapDisplay, testAllocMemorySystem(0, nvgpu.NV_ERR_INVALID_ARGUMENT, 0x7000, nil), nil},
		{"alloc whose ioctl fails", nvconf.CapDisplay, testAllocMemorySystem(0, nvgpu.NV_OK, 0x7000, unix.EFAULT), nil},
		{"alloc that RM does not map", nvconf.CapDisplay, testAllocMemorySystem(0, nvgpu.NV_OK, 0, nil), nil},
		{"alloc without an mmap context", nvconf.CapDisplay, testAllocMemorySystem(noMap, nvgpu.NV_OK, 0x7000, nil), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			nvp.capsEnabled = tc.caps
			tc.call(t, nvp, client)
			if got := recordedCPUMappings(client); !slices.Equal(got, tc.want) {
				t.Errorf("CPU mapping records %+v, want %+v", got, tc.want)
			}
		})
	}
}

// recordedKernelDMAMapping is what a kernel mapping record says about the
// mapping.
type recordedKernelDMAMapping struct {
	device, ctx, virt, mem uint32
	offset, length         uint64
	gpuVA                  uint64
	kernelMapping          bool
	readOnly               bool
}

// NV_ESC_RM_MAP_MEMORY_DMA records the GPU mapping that RM made, with the
// device of the virtual memory, the subdevice it was made through, the
// virtual memory, the memory and the offset and length it maps and the GPU
// address RM returned, with display, with whether it has a kernel mapping,
// only once RM has made it, and only through a device or subdevice that
// nvproxy knows.
func TestKernelDMAMappingRecordedOnlyWhenRMMapsWithDisplay(t *testing.T) {
	mapped := []recordedKernelDMAMapping{{device: 1, ctx: 2, virt: 20, mem: 21, offset: 0x3000, length: 0x5000, gpuVA: 0x100000, kernelMapping: true}}
	mappedNoKernel := []recordedKernelDMAMapping{{device: 1, ctx: 2, virt: 20, mem: 21, offset: 0x3000, length: 0x5000, gpuVA: 0x100000}}
	for _, tc := range []struct {
		name   string
		caps   nvconf.DriverCaps
		flags  uint32
		device uint32
		status uint32
		err    error
		want   []recordedKernelDMAMapping
	}{
		{"kernel mapping", nvconf.CapDisplay, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, 2, nvgpu.NV_OK, nil, mapped},
		{"without display", nvconf.CapGraphics, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, 2, nvgpu.NV_OK, nil, nil},
		{"without a kernel mapping", nvconf.CapDisplay, 0, 2, nvgpu.NV_OK, nil, mappedNoKernel},
		{"that RM fails", nvconf.CapDisplay, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, 2, nvgpu.NV_ERR_INVALID_ARGUMENT, nil, nil},
		{"whose ioctl fails", nvconf.CapDisplay, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, 2, nvgpu.NV_OK, unix.EFAULT, nil},
		{"through an object nvproxy does not know", nvconf.CapDisplay, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, 9, nvgpu.NV_OK, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			nvp.capsEnabled = tc.caps
			nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 20}, nvgpu.NV01_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
			a := dmaMappingArgs{client: client.handle, device: nvgpu.Handle{Val: tc.device}, dma: nvgpu.Handle{Val: 20}, memory: nvgpu.Handle{Val: 21}, offset: 0x3000, length: 0x5000, flags: tc.flags}
			if _, err := mapMemoryDMAAndRecord(context.Background(), nvp, a, func() (uintptr, dmaMappingArgs, uint32, error) {
				out := a
				out.dmaOffset = 0x100000
				return 0, out, tc.status, tc.err
			}); err != tc.err {
				t.Fatalf("map returned error %v, want %v", err, tc.err)
			}
			var got []recordedKernelDMAMapping
			for _, m := range client.kernelDMAMappings {
				got = append(got, recordedKernelDMAMapping{m.device.Val, m.ctx.Val, m.virt.Val, m.mem.Val, m.offset, m.length, m.gpuVA, m.kernelMapping, m.readOnly})
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("kernel mapping records %+v, want %+v", got, tc.want)
			}
		})
	}
}

// NV_ESC_RM_UNMAP_MEMORY and NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO change the
// CPU mapping records only once RM has made the change, and leave the kernel
// mapping records alone.
func TestMappingRecordsChangeOnlyWhenRMChangesMappings(t *testing.T) {
	unmap := func(nvp *nvproxy, client *rootClient, status uint32, err error) (uintptr, error) {
		p := nvgpu.NVOS34_PARAMETERS{HClient: client.handle, HDevice: nvgpu.Handle{Val: 1}, HMemory: nvgpu.Handle{Val: 21}, PLinearAddress: 0x7000}
		return unmapMemoryAndForget(context.Background(), nvp, &p, func() (uintptr, error) {
			p.Status = status
			return 0, err
		})
	}
	update := func(nvp *nvproxy, client *rootClient, status uint32, err error) (uintptr, error) {
		p := nvgpu.NVOS56_PARAMETERS{HClient: client.handle, HDevice: nvgpu.Handle{Val: 1}, HMemory: nvgpu.Handle{Val: 21}, POldCPUAddress: 0x7000, PNewCPUAddress: 0x9000}
		return updateDeviceMappingInfoAndRecord(context.Background(), nvp, &p, func() (uintptr, error) {
			p.Status = status
			return 0, err
		})
	}
	for _, tc := range []struct {
		name               string
		change             func(*nvproxy, *rootClient, uint32, error) (uintptr, error)
		status             uint32
		err                error
		wantCPUAddresses   []nvgpu.P64
		wantKernelMappings int
	}{
		{"unmap", unmap, nvgpu.NV_OK, nil, nil, 1},
		{"unmap that RM fails", unmap, nvgpu.NV_ERR_INVALID_ARGUMENT, nil, []nvgpu.P64{0x7000}, 1},
		{"unmap whose ioctl fails", unmap, nvgpu.NV_OK, unix.EFAULT, []nvgpu.P64{0x7000}, 1},
		{"update", update, nvgpu.NV_OK, nil, []nvgpu.P64{0x9000}, 1},
		{"update that RM fails", update, nvgpu.NV_ERR_INVALID_ARGUMENT, nil, []nvgpu.P64{0x7000}, 1},
		{"update whose ioctl fails", update, nvgpu.NV_OK, unix.EFAULT, []nvgpu.P64{0x7000}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 20}, nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, nvgpu.Handle{Val: 1})
			client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x100000, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
			client.recordCPUMappingLocked(&frontendFDMemmapFile{}, nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 21}, 0, 0x1000, 0x7000, true)
			if _, err := tc.change(nvp, client, tc.status, tc.err); err != tc.err {
				t.Fatalf("returned error %v, want %v", err, tc.err)
			}
			var addresses []nvgpu.P64
			for _, m := range client.cpuMappings {
				addresses = append(addresses, m.linearAddress)
			}
			if !slices.Equal(addresses, tc.wantCPUAddresses) || len(client.kernelDMAMappings) != tc.wantKernelMappings {
				t.Errorf("CPU mappings at %v and %d kernel mappings, want CPU mappings at %v and %d kernel mappings", addresses, len(client.kernelDMAMappings), tc.wantCPUAddresses, tc.wantKernelMappings)
			}
		})
	}
}

// Virtual memory, channel groups, context shares and channels are recorded
// with the VA space that RM keeps in hVASpace, and depend on it as in RM.
func TestObjectsRecordVASpace(t *testing.T) {
	vaSpace := nvgpu.Handle{Val: 40}
	for _, tc := range []struct {
		name  string
		class nvgpu.ClassID
		add   func(*frontendIoctlState, *rootClient, *nvgpu.NVOS64_PARAMETERS)
	}{
		{"NV01_MEMORY_VIRTUAL", nvgpu.NV01_MEMORY_VIRTUAL, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_MEMORY_VIRTUAL_ALLOCATION_PARAMS)
			params.HVASpace = vaSpace
			addMemoryVirtualLocked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"NV50_MEMORY_VIRTUAL", nvgpu.NV50_MEMORY_VIRTUAL, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_MEMORY_ALLOCATION_PARAMS)
			params.HVASpace = vaSpace
			addMemoryVirtualNV50Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"NV50_MEMORY_VIRTUAL on 545.23.06", nvgpu.NV50_MEMORY_VIRTUAL, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545)
			params.HVASpace = vaSpace
			addMemoryVirtualNV50V545Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"channel group", nvgpu.KEPLER_CHANNEL_GROUP_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS)
			params.HVASpace = vaSpace
			addChannelGroupLocked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"channel group on 615.71.09", nvgpu.KEPLER_CHANNEL_GROUP_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V615)
			params.HVASpace = vaSpace
			addChannelGroupV615Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"channel group on 620.70.06", nvgpu.KEPLER_CHANNEL_GROUP_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V620)
			params.HVASpace = vaSpace
			addChannelGroupV620Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"context share", nvgpu.FERMI_CONTEXT_SHARE_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CTXSHARE_ALLOCATION_PARAMETERS)
			params.HVASpace = vaSpace
			addContextShareLocked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"context share on 620.70.06", nvgpu.FERMI_CONTEXT_SHARE_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CTXSHARE_ALLOCATION_PARAMETERS_V620)
			params.HVASpace = vaSpace
			addContextShareV620Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"channel", nvgpu.TURING_CHANNEL_GPFIFO_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CHANNEL_ALLOC_PARAMS)
			params.HVASpace = vaSpace
			addChannelLocked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"channel on 570.86.15", nvgpu.TURING_CHANNEL_GPFIFO_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CHANNEL_ALLOC_PARAMS_V570)
			params.HVASpace = vaSpace
			addChannelV570Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
		{"channel on 610.43.02", nvgpu.TURING_CHANNEL_GPFIFO_A, func(fi *frontendIoctlState, c *rootClient, p *nvgpu.NVOS64_PARAMETERS) {
			params := new(nvgpu.NV_CHANNEL_ALLOC_PARAMS_V610)
			params.HVASpace = vaSpace
			addChannelV610Locked(fi, c, p, nvgpu.RS_ACCESS_MASK{}, params)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := mappingTestClient(t)
			ctx := context.Background()
			nvp.objAdd(ctx, client, vaSpace, nvgpu.FERMI_VASPACE_A, &miscObject{}, nvgpu.Handle{Val: 1})
			fi := &frontendIoctlState{fd: &frontendFD{dev: &frontendDevice{nvp: nvp}}, ctx: ctx}
			p := &nvgpu.NVOS64_PARAMETERS{HRoot: client.handle, HObjectParent: nvgpu.Handle{Val: 1}, HObjectNew: nvgpu.Handle{Val: 60}, HClass: tc.class}
			tc.add(fi, client, p)
			obj, ok := client.resources[nvgpu.Handle{Val: 60}]
			if !ok {
				t.Fatalf("no object recorded")
			}
			if obj.vaSpace != vaSpace {
				t.Errorf("VA space %v, want %v", obj.vaSpace, vaSpace)
			}
			if _, ok := obj.deps[client.resources[vaSpace]]; !ok {
				t.Errorf("object does not depend on VA space %v", vaSpace)
			}
		})
	}
}

// lookupTestClient returns a client with mapping records for
// kernelMappedLocked, and the files that hold its CPU mappings by name.
//
// With ps the page size:
//
//   - Virtual memory 20 of device 1 in the default VA space maps memory 21
//     from offset ps for 2*ps bytes at GPU address 0x100000, memory 28 for ps
//     bytes at 0x400000, and memory 29 read-only for ps bytes at 0x600000.
//     The application maps memory 21 offsets ps to 2*ps through "cpu1" and
//     2*ps to 3*ps through "cpu2", does not map memory 28, and maps memory 29
//     through "ro".
//   - Virtual memory 20 also maps memory 30 for ps bytes at 0x700000, which
//     the application maps read-only through "cpuro" only, and memory 31 for
//     ps bytes at 0x800000, which it maps through "rw31" and later read-only
//     through "ro31".
//   - Virtual memory 20 also maps memory 32 for ps bytes at 0x900000, which
//     the application maps through "rdwr32", a file open for reading and
//     writing, and later through "rdonly32", a file open for reading only.
//   - Virtual memory 22 of device 1 in VA space 40 maps memory 23 for ps
//     bytes at 0x100000, which the application maps through "cpu40".
//   - Virtual memory 24 of subdevice 2 maps memory 25 for 2*ps bytes at
//     0x300000, and the application maps memory 25 offsets ps+0x100 to
//     ps+0x900 through "sub".
//   - Context DMA 26 of device 1 maps memory 27 at 0x500000, which the
//     application maps through "dma".
func lookupTestClient(t *testing.T) (*nvproxy, *rootClient, map[string]*frontendFDMemmapFile) {
	nvp, client := mappingTestClient(t)
	ctx := context.Background()
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	ps := uint64(hostarch.PageSize)
	for _, vaSpace := range []uint32{40, 41} {
		nvp.objAdd(ctx, client, h(vaSpace), nvgpu.FERMI_VASPACE_A, &miscObject{}, h(1))
	}
	nvp.objAdd(ctx, client, h(20), nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, h(1))
	nvp.objAdd(ctx, client, h(22), nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{object: object{vaSpace: h(40)}}, h(1), h(40))
	nvp.objAdd(ctx, client, h(24), nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, h(2))
	nvp.objAdd(ctx, client, h(26), nvgpu.NV01_CONTEXT_DMA, &miscObject{}, h(1))
	for _, mem := range []uint32{21, 23, 25, 27, 28, 29, 30, 31, 32} {
		nvp.objAdd(ctx, client, h(mem), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, h(1))
	}
	for _, m := range []struct {
		virt, mem             uint32
		offset, length, gpuVA uint64
		flags                 uint32
	}{
		{20, 21, ps, 2 * ps, 0x100000, 0},
		{20, 28, 0, ps, 0x400000, 0},
		{20, 29, 0, ps, 0x600000, nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY},
		{20, 30, 0, ps, 0x700000, 0},
		{20, 31, 0, ps, 0x800000, 0},
		{20, 32, 0, ps, 0x900000, 0},
		{22, 23, 0, ps, 0x100000, 0},
		{24, 25, 0, 2 * ps, 0x300000, 0},
		{26, 27, 0, ps, 0x500000, 0},
	} {
		client.recordKernelDMAMappingLocked(h(1), h(m.virt), h(m.mem), m.offset, m.length, m.gpuVA, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE|m.flags)
	}
	mfs := make(map[string]*frontendFDMemmapFile)
	for _, m := range []struct {
		name           string
		mem            uint32
		offset, length uint64
		linearAddress  nvgpu.P64
		writable       bool
	}{
		{"cpu1", 21, ps, ps, 0x10000, true},
		{"cpu2", 21, 2 * ps, ps, 0x20000, true},
		{"cpu40", 23, 0, ps, 0x30000, true},
		{"sub", 25, ps + 0x100, 0x800, 0x40000, true},
		{"dma", 27, 0, ps, 0x50000, true},
		{"ro", 29, 0, ps, 0x60000, true},
		{"cpuro", 30, 0, ps, 0x70000, false},
		{"rw31", 31, 0, ps, 0x80000, true},
		{"ro31", 31, 0, ps, 0x90000, false},
	} {
		mfs[m.name] = &frontendFDMemmapFile{}
		client.recordCPUMappingLocked(mfs[m.name], h(1), h(m.mem), m.offset, m.length, m.linearAddress, m.writable)
	}
	for _, m := range []struct {
		name          string
		openFlags     uint32
		linearAddress nvgpu.P64
	}{
		{"rdwr32", linux.O_RDWR, 0xb0000},
		{"rdonly32", linux.O_RDONLY, 0xc0000},
	} {
		fd := testMapFile(t, nvp, m.openFlags)
		mfs[m.name] = &fd.memmapFile
		client.recordCPUMappingLocked(mfs[m.name], h(1), h(32), 0, ps, m.linearAddress, mapFileWritable(fd))
	}
	return nvp, client, mfs
}

// kernelMappedLocked finds the application's CPU mapping of the memory that a
// device maps at a GPU address in a VA space with a kernel mapping, as RM
// finds its kernel mapping.
func TestKernelMappedTarget(t *testing.T) {
	_, client, mfs := lookupTestClient(t)
	ps := uint64(hostarch.PageSize)
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	client.recordKernelDMAMappingLocked(h(1), h(20), h(28), 0, ps, 0xa00000, 0)
	for _, tc := range []struct {
		name             string
		device           uint32
		vaSpace          uint32
		gpuVA            uint64
		wantMF           string
		wantOff          uint64
		wantDMAMapped    bool
		wantComplete     bool
		wantKernelMapped bool
		wantReadOnly     bool
	}{
		{"in first CPU mapping", 1, 0, 0x100010, "cpu1", 0x10, true, true, true, false},
		{"in second CPU mapping", 1, 0, 0x100000 + 2*ps - 0x10, "cpu2", ps - 0x10, true, true, true, false},
		{"below kernel mapping", 1, 0, 0xffff0, "", 0, false, false, false, false},
		{"across kernel mapping end", 1, 0, 0x100000 + 2*ps - 8, "", 0, true, false, true, false},
		{"past kernel mapping", 1, 0, 0x100000 + 2*ps, "", 0, false, false, false, false},
		{"on other device", 5, 0, 0x100010, "", 0, false, false, false, false},
		{"in other VA space", 1, 40, 0x100000, "cpu40", 0, true, true, true, false},
		{"in VA space with no mapping", 1, 41, 0x100000, "", 0, false, false, false, false},
		{"through virtual memory of subdevice", 1, 0, 0x300000 + ps + 0x100, "sub", 0x100, true, true, true, false},
		{"in the tail of an unaligned CPU mapping", 1, 0, 0x300000 + ps + 0x880, "sub", 0x880, true, true, true, false},
		{"through context DMA", 1, 0, 0x500000, "", 0, false, false, false, false},
		{"kernel mapped without CPU mapping", 1, 0, 0x400000, "", 0, true, true, true, false},
		{"DMA mapped without kernel mapping", 1, 0, 0xa00000, "", 0, true, true, false, false},
		{"read-only kernel mapping", 1, 0, 0x600000, "ro", 0, true, true, true, true},
		{"read-only CPU mapping only", 1, 0, 0x700000, "", 0, true, true, true, false},
		{"writable CPU mapping before a read-only one", 1, 0, 0x800000, "rw31", 0, true, true, true, false},
		{"O_RDWR file's CPU mapping before a newer O_RDONLY file's", 1, 0, 0x900000, "rdwr32", 0, true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := client.kernelMappedLocked(nvgpu.Handle{Val: tc.device}, nvgpu.Handle{Val: tc.vaSpace}, tc.gpuVA, 16)
			want := kernelMappedTarget{dmaMapped: tc.wantDMAMapped, complete: tc.wantComplete, kernelMapped: tc.wantKernelMapped, readOnly: tc.wantReadOnly, mf: mfs[tc.wantMF], off: tc.wantOff}
			if got != want {
				t.Errorf("got %+v, want %+v (%q)", got, want, tc.wantMF)
			}
		})
	}
}

// kernelMappedLocked finds no CPU mapping once the kernel mapping, its
// objects or the CPU mapping are gone.
func TestKernelMappedTargetGone(t *testing.T) {
	for _, tc := range []struct {
		name             string
		teardown         func(*nvproxy, *rootClient, map[string]*frontendFDMemmapFile)
		wantKernelMapped bool
	}{
		{"after DMA unmap", func(_ *nvproxy, c *rootClient, _ map[string]*frontendFDMemmapFile) {
			c.forgetKernelDMAMappingAtLocked(nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 1}, 0x100000)
		}, false},
		{"after memory free", func(nvp *nvproxy, c *rootClient, _ map[string]*frontendFDMemmapFile) {
			nvp.objFree(context.Background(), c, nvgpu.Handle{Val: 21})
		}, false},
		{"after virtual memory free", func(nvp *nvproxy, c *rootClient, _ map[string]*frontendFDMemmapFile) {
			nvp.objFree(context.Background(), c, nvgpu.Handle{Val: 20})
		}, false},
		{"after CPU mapping file closes", func(_ *nvproxy, _ *rootClient, mfs map[string]*frontendFDMemmapFile) {
			mfs["cpu1"].closed = true
		}, true},
		{"after CPU unmap", func(_ *nvproxy, c *rootClient, _ map[string]*frontendFDMemmapFile) {
			c.forgetCPUMappingLocked(nvgpu.Handle{Val: 21}, 0x10000)
		}, true},
		{"after CPU unmap at an updated address", func(_ *nvproxy, c *rootClient, _ map[string]*frontendFDMemmapFile) {
			c.updateCPUMappingLocked(nvgpu.Handle{Val: 21}, 0x10000, 0xa0000)
			c.forgetCPUMappingLocked(nvgpu.Handle{Val: 21}, 0xa0000)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client, mfs := lookupTestClient(t)
			tc.teardown(nvp, client, mfs)
			if got := client.kernelMappedLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{}, 0x100010, 16); got.mf != nil || got.kernelMapped != tc.wantKernelMapped {
				t.Errorf("got %+v, want no file, kernel mapped %v", got, tc.wantKernelMapped)
			}
		})
	}
}
