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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// An immediate release without a complete DMA mapping fails with
// NV_ERR_INVALID_ADDRESS. A DMA mapping without a kernel mapping succeeds
// without a write, and a future release keeps its queued semantics.
func TestTimedSemaphoreImmediateReleaseDMAMapping(t *testing.T) {
	const now = 1_000_000
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	for _, tc := range []struct {
		name               string
		semaphore          uint64
		notifier           uint64
		wait               uint64
		mapLength          uint64
		wantStatus         uint32
		wantWaiting        int
		wantSemaphoreWrite bool
	}{
		{"no mapping immediate", 0x200000, 0x200010, now, 0, nvgpu.NV_ERR_INVALID_ADDRESS, 0, false},
		{"no mapping queued", 0x200000, 0x200010, now + 30_000_000_000, 0, nvgpu.NV_OK, 1, false},
		{"DMA mapping without kernel mapping", 0x400000, 0x400010, now, uint64(hostarch.PageSize), nvgpu.NV_OK, 0, false},
		{"partial DMA coverage immediate", 0x400008, 0x400010, now, 8, nvgpu.NV_ERR_INVALID_ADDRESS, 0, false},
		{"immediate notifier failure", 0x100000, 0x200010, now, 0, nvgpu.NV_ERR_INVALID_ADDRESS, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, ts, view := releaseWriteTestSemaphore(t, now)
			if tc.mapLength != 0 {
				client.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, tc.mapLength, 0x400000, 0)
			}
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: tc.semaphore, NotifierGPUVA: tc.notifier, WaitTimestamp: tc.wait, ReleaseValue: 7}
			if got := releaseTimedSemaphoreLocked(context.Background(), ts, &p, now); got != tc.wantStatus {
				t.Errorf("release status %#x, want %#x", got, tc.wantStatus)
			}
			if got := len(ts.queue.pending); got != tc.wantWaiting {
				t.Errorf("%d releases waiting, want %d", got, tc.wantWaiting)
			}
			want := [8]uint32{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}
			if tc.wantSemaphoreWrite {
				want = [8]uint32{7, 0xffffffff, uint32(now), uint32(now >> 32), 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}
			}
			if got := testReleaseWords(view); got != want {
				t.Errorf("words %#x, want %#x", got, want)
			}
			client.objsMu.Lock()
			ts.dropReleasesLocked()
			client.objsMu.Unlock()
		})
	}
}

// A flush-due release with no complete DMA mapping fails immediately, while a
// future non-flush-due release queues and a no-kernel mapping succeeds.
func TestTimedSemaphoreFlushDueRequiresDMAMapping(t *testing.T) {
	const now = 1_000_000
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	for _, tc := range []struct {
		name        string
		flushing    bool
		mapLength   uint64
		wantStatus  uint32
		wantWaiting int
	}{
		{"flush due without DMA mapping", true, 0, nvgpu.NV_ERR_INVALID_ADDRESS, 0},
		{"future non flush due", false, 0, nvgpu.NV_OK, 1},
		{"flush due without kernel mapping", true, uint64(hostarch.PageSize), nvgpu.NV_OK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, ts, view := releaseWriteTestSemaphore(t, now)
			ts.queue.flushing = tc.flushing
			ts.queue.flushLimit = now
			if tc.mapLength != 0 {
				client.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, tc.mapLength, 0x200000, 0)
			}
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x200000, NotifierGPUVA: 0x200010, WaitTimestamp: now + 1, ReleaseValue: 7}
			if got := releaseTimedSemaphoreLocked(context.Background(), ts, &p, now); got != tc.wantStatus {
				t.Errorf("release status %#x, want %#x", got, tc.wantStatus)
			}
			if got := len(ts.queue.pending); got != tc.wantWaiting {
				t.Errorf("%d releases waiting, want %d", got, tc.wantWaiting)
			}
			if got, want := testReleaseWords(view), [8]uint32{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}; got != want {
				t.Errorf("words %#x, want no writes", got)
			}
			client.objsMu.Lock()
			ts.dropReleasesLocked()
			client.objsMu.Unlock()
		})
	}
}

// DMA access is checked before complete-structure bounds and KernelVAddr.
func TestTimedSemaphoreImmediateDMAAccessOrdering(t *testing.T) {
	const now = 1_000_000
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	for _, tc := range []struct {
		name       string
		flags      uint32
		mapLength  uint64
		wantStatus uint32
	}{
		{"read-only DMA without kernel mapping", nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY, uint64(hostarch.PageSize), nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS},
		{"partial read-only DMA without kernel mapping", nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY, 8, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS},
		{"read-write DMA without kernel mapping", 0, uint64(hostarch.PageSize), nvgpu.NV_OK},
		{"read-only kernel mapping", nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE | nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY, uint64(hostarch.PageSize), nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS},
		{"partial read-write DMA without kernel mapping", 0, 8, nvgpu.NV_ERR_INVALID_ADDRESS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, ts, view := releaseWriteTestSemaphore(t, now)
			client.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, tc.mapLength, 0x400000, tc.flags)
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x400000, NotifierGPUVA: 0x100010, WaitTimestamp: now, ReleaseValue: 7}
			if got := releaseTimedSemaphoreLocked(context.Background(), ts, &p, now); got != tc.wantStatus {
				t.Errorf("release status %#x, want %#x", got, tc.wantStatus)
			}
			if got := len(ts.queue.pending); got != 0 {
				t.Errorf("%d releases waiting, want none", got)
			}
			want := [8]uint32{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, uint32(now), uint32(now >> 32), 0, nvgpu.NV9074_NOTIFICATION_STATUS_DONE << 16}
			if got := testReleaseWords(view); got != want {
				t.Errorf("words %#x, want %#x", got, want)
			}
		})
	}
}

// Immediate semaphore and notifier writes are attempted independently, with
// the first error returned after both attempts.
func TestTimedSemaphoreImmediateTargetsIndependent(t *testing.T) {
	const now = 1_000_000
	for _, tc := range []struct {
		name       string
		semaphore  uint64
		notifier   uint64
		wantStatus uint32
		wantWords  [8]uint32
	}{
		{
			name:       "semaphore fails while notifier writes",
			semaphore:  0x200000,
			notifier:   0x100010,
			wantStatus: nvgpu.NV_ERR_INVALID_ADDRESS,
			wantWords:  [8]uint32{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, uint32(now), uint32(now >> 32), 0, nvgpu.NV9074_NOTIFICATION_STATUS_DONE << 16},
		},
		{
			name:       "notifier fails while semaphore writes",
			semaphore:  0x100000,
			notifier:   0x200010,
			wantStatus: nvgpu.NV_ERR_INVALID_ADDRESS,
			wantWords:  [8]uint32{7, 0xffffffff, uint32(now), uint32(now >> 32), 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ts, view := releaseWriteTestSemaphore(t, now)
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: tc.semaphore, NotifierGPUVA: tc.notifier, WaitTimestamp: now, ReleaseValue: 7}
			if got := releaseTimedSemaphoreLocked(context.Background(), ts, &p, now); got != tc.wantStatus {
				t.Errorf("release status %#x, want %#x", got, tc.wantStatus)
			}
			if got := testReleaseWords(view); got != tc.wantWords {
				t.Errorf("words %#x, want %#x", got, tc.wantWords)
			}
			if got := len(ts.queue.pending); got != 0 {
				t.Errorf("%d releases waiting, want none", got)
			}
		})
	}
}

// An immediate release never writes a target whose DMA mapping is incomplete,
// but still writes the other valid target.
func TestTimedSemaphoreImmediatePartialDMAWrites(t *testing.T) {
	const now = 1_000_000
	for _, tc := range []struct {
		name            string
		partialNotifier bool
	}{
		{"partial semaphore", false},
		{"partial notifier", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, ts, view := releaseWriteTestSemaphore(t, now)
			if tc.partialNotifier {
				client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0x10, 8, 0x100010, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
			} else {
				client.kernelDMAMappings[0].length = 8
				client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0x10, 16, 0x100010, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
			}
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x100000, NotifierGPUVA: 0x100010, WaitTimestamp: now, ReleaseValue: 7}
			if got := releaseTimedSemaphoreLocked(context.Background(), ts, &p, now); got != nvgpu.NV_ERR_INVALID_ADDRESS {
				t.Errorf("release status %#x, want %#x", got, nvgpu.NV_ERR_INVALID_ADDRESS)
			}
			if got := len(ts.queue.pending); got != 0 {
				t.Errorf("%d releases waiting, want none", got)
			}
			want := wantReleaseWords(7, nvgpu.NV9074_NOTIFICATION_STATUS_DONE, now)
			if tc.partialNotifier {
				want[4], want[5], want[6], want[7] = 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
			} else {
				want[0], want[1], want[2], want[3] = 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
			}
			if got := testReleaseWords(view); got != want {
				t.Errorf("words %#x, want %#x", got, want)
			}
		})
	}
}

// A queued release never writes a target whose DMA mapping is incomplete when
// it becomes due, but still writes the other valid target.
func TestTimedSemaphoreQueuedPartialDMAWrites(t *testing.T) {
	const now = 1_000_000
	for _, tc := range []struct {
		name            string
		partialNotifier bool
	}{
		{"partial semaphore", false},
		{"partial notifier", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, ts, view := releaseWriteTestSemaphore(t, now)
			if tc.partialNotifier {
				client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0x10, 8, 0x100010, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
			} else {
				client.kernelDMAMappings[0].length = 8
				client.recordKernelDMAMappingLocked(nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 20}, nvgpu.Handle{Val: 21}, 0x10, 16, 0x100010, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
			}
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x100000, NotifierGPUVA: 0x100010, WaitTimestamp: now + 1, ReleaseValue: 7}
			if got := releaseTimedSemaphoreLocked(context.Background(), ts, &p, now); got != nvgpu.NV_OK {
				t.Errorf("release status %#x, want %#x", got, nvgpu.NV_OK)
			}
			if got := len(ts.queue.pending); got != 1 {
				t.Fatalf("%d releases waiting, want one", got)
			}
			due := ts.queue.popDue(now + 1)
			if len(due) != 1 {
				t.Fatalf("%d releases due, want one", len(due))
			}
			ts.sendLocked(due, now+1)
			if got := len(ts.queue.pending); got != 0 {
				t.Errorf("%d releases waiting, want none", got)
			}
			want := wantReleaseWords(7, nvgpu.NV9074_NOTIFICATION_STATUS_DONE, now+1)
			if tc.partialNotifier {
				want[4], want[5], want[6], want[7] = 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
			} else {
				want[0], want[1], want[2], want[3] = 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
			}
			if got := testReleaseWords(view); got != want {
				t.Errorf("words %#x, want %#x", got, want)
			}
		})
	}
}

// Public local handlers reject device files before nested pointer copies.
func TestTimedSemaphoreDeviceFilePointerRejection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		control    bool
		badPointer bool
	}{
		{"alloc unreadable rights", false, true},
		{"alloc valid rights", false, false},
		{"control unreadable params", true, true},
		{"control valid params", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := timedSemaphoreTestClient(t)
			ctx, task, addr := timedSemaphoreRightsTestTask(t)
			fd := testDeviceFile(nvp)
			fi := &frontendIoctlState{
				fd:              fd,
				ctx:             ctx,
				t:               task,
				ioctlParamsAddr: addr,
				ioctlParamsSize: nvgpu.SizeofNVOS64Parameters,
			}
			if tc.control {
				getTimeParams := nvgpu.NV9074_CTRL_CMD_GET_TIME_PARAMS{}
				params := nvgpu.NVOS54_PARAMETERS{HClient: client.handle, HObject: client.handle, Params: nvgpu.P64(addr + 0x100), ParamsSize: uint32(getTimeParams.SizeBytes())}
				if tc.badPointer {
					params.Params = 1
				}
				if _, err := ctrlTimedSemaphoreGetTime(fi, &params); err != linuxerr.EINVAL {
					t.Errorf("control error %v, want EINVAL", err)
				}
				return
			}
			p := nvgpu.NVOS64_PARAMETERS{HRoot: client.handle, HObjectParent: nvgpu.Handle{Val: 3}, HObjectNew: nvgpu.Handle{Val: 10}, HClass: nvgpu.GF100_TIMED_SEMAPHORE_SW, PRightsRequested: nvgpu.P64(addr + 0x100)}
			if tc.badPointer {
				p.PRightsRequested = 1
			}
			if _, err := rmAllocTimedSemaphore(fi, &p, true); err != linuxerr.EINVAL {
				t.Errorf("alloc error %v, want EINVAL", err)
			}
		})
	}
}

func timedSemaphoreRightsTestTask(t *testing.T) (context.Context, *kernel.Task, hostarch.Addr) {
	t.Helper()
	cpuid.Initialize()
	ctx := contexttest.Context(t)
	manager, err := mm.NewMemoryManager(platform.FromContext(ctx), pgalloc.MemoryFileFromContext(ctx))
	if err != nil {
		t.Fatalf("NewMemoryManager: %v", err)
	}
	if _, err := manager.SetMmapLayout(arch.New(arch.AMD64), limits.NewLimitSet()); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}
	task := &kernel.Task{}
	task.TaskImage().MemoryManager = manager
	addr, err := manager.MMap(ctx, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap: %v", err)
	}
	t.Cleanup(func() {
		manager.DecUsers(ctx)
	})
	return ctx, task, addr
}

// Timed-semaphore allocation copies the requested rights mask. An unreadable
// mask fails with NV_ERR_INVALID_ADDRESS and records no semaphore.
func TestTimedSemaphoreAllocationRights(t *testing.T) {
	for _, tc := range []struct {
		name       string
		badPointer bool
		wantStatus uint32
		wantObject bool
	}{
		{"valid rights mask", false, nvgpu.NV_OK, true},
		{"unreadable rights mask", true, nvgpu.NV_ERR_INVALID_ADDRESS, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client := timedSemaphoreTestClient(t)
			ctx, task, addr := timedSemaphoreRightsTestTask(t)
			p := nvgpu.NVOS64_PARAMETERS{
				HRoot:            client.handle,
				HObjectParent:    nvgpu.Handle{Val: 3},
				HObjectNew:       nvgpu.Handle{Val: 10},
				HClass:           nvgpu.GF100_TIMED_SEMAPHORE_SW,
				PRightsRequested: nvgpu.P64(addr + 0x100),
			}
			if tc.badPointer {
				p.PRightsRequested = 1
			}
			fi := &frontendIoctlState{
				fd:              client.controlFile,
				ctx:             ctx,
				t:               task,
				ioctlParamsAddr: addr,
				ioctlParamsSize: nvgpu.SizeofNVOS64Parameters,
			}
			if _, err := rmAllocTimedSemaphore(fi, &p, true); err != nil {
				t.Fatalf("alloc returned error %v", err)
			}
			_, gotObject := client.resources[p.HObjectNew]
			if p.Status != tc.wantStatus || gotObject != tc.wantObject {
				t.Errorf("status %#x and object %v, want %#x and %v", p.Status, gotObject, tc.wantStatus, tc.wantObject)
			}
		})
	}
}
