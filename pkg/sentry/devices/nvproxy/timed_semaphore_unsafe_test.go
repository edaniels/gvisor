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
	"encoding/binary"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

// storeUint32s makes each store that lies within the file's mapping, which
// covers its length rounded up to a page, in order, and stops at the first
// that does not, is unaligned, faults, or follows the file's close.
func TestStoreUint32s(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	// The file's length ends 0x40 bytes before the end of its first page.
	length := pageSize - 0x40
	buf, err := unix.Mmap(-1, 0, int(2*pageSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	defer unix.Munmap(buf)
	for _, tc := range []struct {
		name     string
		off      uint64
		stores   []uint32Store
		closed   bool
		readOnly bool
		want     map[uint64]uint32
	}{
		{"within the length", 0, []uint32Store{{0, 1}, {length - 4, 2}}, false, false, map[uint64]uint32{0: 1, length - 4: 2}},
		{"past the length in its last page", length, []uint32Store{{0, 1}}, false, false, map[uint64]uint32{length: 1}},
		{"past the mapping's end", pageSize - 8, []uint32Store{{0, 1}, {4, 2}, {8, 3}}, false, false, map[uint64]uint32{pageSize - 8: 1, pageSize - 4: 2}},
		{"from the mapping's end", pageSize, []uint32Store{{0, 1}}, false, false, nil},
		{"unaligned", 2, []uint32Store{{0, 1}}, false, false, nil},
		{"after close", 0, []uint32Store{{0, 1}}, true, false, nil},
		{"into a read-only mapping", 0, []uint32Store{{0, 1}}, false, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clear(buf)
			if tc.readOnly {
				if err := unix.Mprotect(buf, unix.PROT_READ); err != nil {
					t.Fatalf("mprotect: %v", err)
				}
				defer unix.Mprotect(buf, unix.PROT_READ|unix.PROT_WRITE)
			}
			mf := &frontendFDMemmapFile{
				hostFD:       -1,
				mmapLength:   length,
				mmapInternal: uintptr(unsafe.Pointer(&buf[0])),
				closed:       tc.closed,
			}
			mf.storeUint32s(tc.off, tc.stores)
			for i := uint64(0); i+4 <= uint64(len(buf)); i += 4 {
				if got, want := binary.NativeEndian.Uint32(buf[i:]), tc.want[i]; got != want {
					t.Errorf("word at %#x is %d, want %d", i, got, want)
				}
			}
		})
	}
}

// No release timer writes through a mapping file after its Close returns,
// whichever of the timers and Close runs first.
func TestTimedSemaphoreReleaseAfterCloseWritesNothing(t *testing.T) {
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	pageSize := uint64(hostarch.PageSize)
	for iter := 0; iter < 200; iter++ {
		nvp, client := timedSemaphoreTestClient(t)
		ctx := context.Background()
		nvp.objAdd(ctx, client, h(20), nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, h(1))
		nvp.objAdd(ctx, client, h(21), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, h(1))
		client.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, pageSize, 0x100000, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
		memfd, err := unix.MemfdCreate("nvproxy-test", 0)
		if err != nil {
			t.Fatalf("memfd_create: %v", err)
		}
		if err := unix.Ftruncate(memfd, int64(pageSize)); err != nil {
			t.Fatalf("ftruncate: %v", err)
		}
		view, err := unix.Mmap(memfd, 0, int(pageSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.Fatalf("mmap: %v", err)
		}
		mf := &frontendFDMemmapFile{nvp: nvp, hostFD: int32(memfd), mmapLength: pageSize}
		client.recordCPUMappingLocked(mf, h(1), h(21), 0, pageSize, 0x10000, true)
		ts, _ := client.timedSemaphoreLocked(mustAllocTestTimedSemaphore(t, nvp, client))

		// Admit maxTimedSemaphorePending releases that come due 20us apart.
		client.objsMu.Lock()
		ts.gpuBase, ts.hostBase = 1_000_000, time.Now()
		now := ts.gpuTimeFromHostLocked()
		for i := uint64(0); i < maxTimedSemaphorePending; i++ {
			r := timedSemaphoreRelease{semaphoreGPUVA: 0x100000 + 0x20*i, notifierGPUVA: 0x100010 + 0x20*i, wait: now + i*20_000, value: 0xabcd0000 | uint32(i)}
			due, ok := ts.queue.release(r, now)
			if !ok {
				t.Fatalf("release %d refused", i)
			}
			ts.sendLocked(due, now)
		}
		client.objsMu.Unlock()

		time.Sleep(time.Duration(iter%7) * 100 * time.Microsecond)
		if err := mf.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		clear(view)
		time.Sleep(3 * time.Millisecond)
		for i := 0; i+4 <= len(view); i += 4 {
			if v := binary.NativeEndian.Uint32(view[i:]); v != 0 {
				t.Fatalf("iteration %d: word at %#x is %#x after Close", iter, i, v)
			}
		}
		client.objsMu.Lock()
		ts.dropReleasesLocked()
		client.objsMu.Unlock()
		unix.Munmap(view)
	}
}

// releaseWriteTestSemaphore returns a semaphore of channel 3 of a client of
// nvp whose virtual memory 20 of device 1 maps memory 21 with a kernel
// mapping at GPU address 0x100000, for a page. The application maps memory 21
// writable through a memfd, which view also maps and which starts filled with
// 0xff bytes. The semaphore's GPU time is gpuBase as the function returns.
func releaseWriteTestSemaphore(t *testing.T, gpuBase uint64) (*nvproxy, *rootClient, *timedSemaphore, []byte) {
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	pageSize := uint64(hostarch.PageSize)
	nvp, client := timedSemaphoreTestClient(t)
	nvp.capsEnabled = nvconf.CapDisplay
	ctx := context.Background()
	nvp.objAdd(ctx, client, h(20), nvgpu.NV50_MEMORY_VIRTUAL, testRmAllocObject(client, nvgpu.NV50_MEMORY_VIRTUAL), h(1))
	nvp.objAdd(ctx, client, h(21), nvgpu.NV01_MEMORY_SYSTEM, testRmAllocObject(client, nvgpu.NV01_MEMORY_SYSTEM), h(1))
	client.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, pageSize, 0x100000, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
	memfd, err := unix.MemfdCreate("nvproxy-test", 0)
	if err != nil {
		t.Fatalf("memfd_create: %v", err)
	}
	if err := unix.Ftruncate(memfd, int64(pageSize)); err != nil {
		unix.Close(memfd)
		t.Fatalf("ftruncate: %v", err)
	}
	view, err := unix.Mmap(memfd, 0, int(pageSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		unix.Close(memfd)
		t.Fatalf("mmap: %v", err)
	}
	for i := range view {
		view[i] = 0xff
	}
	mf := &frontendFDMemmapFile{nvp: nvp, hostFD: int32(memfd), mmapLength: pageSize}
	client.recordCPUMappingLocked(mf, h(1), h(21), 0, pageSize, 0x10000, true)
	ts, _ := client.timedSemaphoreLocked(mustAllocTestTimedSemaphore(t, nvp, client))
	t.Cleanup(func() {
		client.objsMu.Lock()
		ts.dropReleasesLocked()
		client.objsMu.Unlock()
		mf.Close()
		unix.Munmap(view)
	})
	ts.gpuBase, ts.hostBase = gpuBase, time.Now()
	return nvp, client, ts, view
}

// testReleaseWords returns the eight 32-bit words of the semaphore at view's
// offset 0 and the notifier at offset 0x10.
func testReleaseWords(view []byte) [8]uint32 {
	var words [8]uint32
	for i := range words {
		words[i] = binary.NativeEndian.Uint32(view[4*i:])
	}
	return words
}

// wantReleaseWords returns the words that a release of value with notifier
// status at GPU time now leaves in the semaphore and notifier that
// testReleaseWords reads, as RM's tsemaRelease_KERNEL() writes them. The
// semaphore's second word, which RM does not write, keeps its 0xffffffff.
func wantReleaseWords(value uint32, status uint16, now uint64) [8]uint32 {
	return [8]uint32{
		value, 0xffffffff, uint32(now), uint32(now >> 32),
		uint32(now), uint32(now >> 32), 0, uint32(status) << 16,
	}
}

// A release writes the semaphore's value and timestamp and the notifier's
// timestamp and status through the application's CPU mapping, at once if it
// is due or flushed, and from the timer once it comes due otherwise.
func TestTimedSemaphoreReleaseWrites(t *testing.T) {
	const now = 0x1_0000_0000_0000
	for _, tc := range []struct {
		name       string
		flushing   bool
		wait       uint64
		wantStatus uint16
		wantAtOnce bool
	}{
		{"due at once", false, now, nvgpu.NV9074_NOTIFICATION_STATUS_DONE, true},
		{"flushed at once", true, now + 1_000_000_000, nvgpu.NV9074_NOTIFICATION_STATUS_DONE_FLUSHED, true},
		{"flushed at once past the maximum wait", true, now + maxTimedSemaphoreWaitNS + 1, nvgpu.NV9074_NOTIFICATION_STATUS_DONE_FLUSHED, true},
		{"flushed at once at the last timestamp", true, ^uint64(0), nvgpu.NV9074_NOTIFICATION_STATUS_DONE_FLUSHED, true},
		{"by the timer", false, now + 2_000_000, nvgpu.NV9074_NOTIFICATION_STATUS_DONE, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client, ts, view := releaseWriteTestSemaphore(t, now)
			ctx := context.Background()
			ts.queue.flushing, ts.queue.flushLimit = tc.flushing, now
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x100000, NotifierGPUVA: 0x100010, WaitTimestamp: tc.wait, ReleaseValue: 0x12345678}
			control := nvgpu.NVOS54_PARAMETERS{HClient: client.handle, HObject: ts.handle}
			if status, err := runTimedSemaphoreControl(ctx, nvp, client.controlFile, &control, func(ts *timedSemaphore) (uint32, error) {
				return releaseTimedSemaphoreLocked(ctx, ts, &p, now), nil
			}); status != nvgpu.NV_OK || err != nil {
				t.Fatalf("release status %#x and error %v, want NV_OK and none", status, err)
			}
			if tc.wantAtOnce {
				if got, want := testReleaseWords(view), wantReleaseWords(p.ReleaseValue, tc.wantStatus, now); got != want {
					t.Errorf("words %#x, want %#x", got, want)
				}
				return
			}
			if got := testReleaseWords(view); got[0] != 0xffffffff {
				t.Fatalf("release waiting until %d written at GPU time %d", tc.wait, now)
			}
			deadline := time.Now().Add(10 * time.Second)
			for testReleaseWords(view)[7] == 0xffffffff {
				if time.Now().After(deadline) {
					t.Fatalf("timer did not write the release in 10s")
				}
				time.Sleep(time.Millisecond)
			}
			got := testReleaseWords(view)
			written := uint64(got[2]) | uint64(got[3])<<32
			if want := wantReleaseWords(p.ReleaseValue, tc.wantStatus, written); got != want || written < tc.wait {
				t.Errorf("words %#x, want %#x at a GPU time of at least %d", got, want, tc.wait)
			}
		})
	}
}

// A DMA unmap that RM's client validation rejects leaves the owner's mapping
// records intact, so a later release still writes its semaphore and notifier.
func TestTimedSemaphoreReleaseAfterClientRejectedDMAUnmap(t *testing.T) {
	const now = 1_000_000
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	nvp, client, ts, view := releaseWriteTestSemaphore(t, now)
	ctx := context.Background()
	a := dmaMappingArgs{client: client.handle, device: h(1), dma: h(20), dmaOffset: 0x100000}
	if _, err := unmapMemoryDMAAndForget(ctx, nvp, a, func() (uintptr, dmaMappingArgs, uint32, error) {
		return 0, a, nvgpu.NV_ERR_INVALID_CLIENT, nil
	}); err != nil {
		t.Fatalf("unmap: %v", err)
	}
	p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x100000, NotifierGPUVA: 0x100010, WaitTimestamp: now, ReleaseValue: 0x12345678}
	control := nvgpu.NVOS54_PARAMETERS{HClient: client.handle, HObject: ts.handle}
	if status, err := runTimedSemaphoreControl(ctx, nvp, client.controlFile, &control, func(ts *timedSemaphore) (uint32, error) {
		return releaseTimedSemaphoreLocked(ctx, ts, &p, now), nil
	}); status != nvgpu.NV_OK || err != nil {
		t.Fatalf("release status %#x and error %v, want NV_OK and none", status, err)
	}
	if got, want := testReleaseWords(view), wantReleaseWords(p.ReleaseValue, nvgpu.NV9074_NOTIFICATION_STATUS_DONE, now); got != want {
		t.Errorf("words %#x, want %#x", got, want)
	}
}

// The timer writes nothing once the semaphore or its client is released, or
// once the memory at the release's GPU addresses has a read-only kernel
// mapping or no CPU mapping that the sentry may write.
func TestTimedSemaphoreTimerWritesNothingOnceReleasedOrUnmapped(t *testing.T) {
	const now = 1_000_000
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	for _, tc := range []struct {
		name        string
		release     func(*rootClient, *timedSemaphore)
		wantWritten bool
	}{
		{"neither released", func(*rootClient, *timedSemaphore) {}, true},
		{"semaphore released", func(_ *rootClient, ts *timedSemaphore) { ts.released = true }, false},
		{"client released", func(c *rootClient, _ *timedSemaphore) { c.released = true }, false},
		{"kernel mapping remapped read-only", func(c *rootClient, _ *timedSemaphore) {
			c.forgetKernelDMAMappingAtLocked(h(20), h(1), 0x100000)
			c.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, uint64(hostarch.PageSize), 0x100000, nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE|nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY)
		}, false},
		{"CPU mapping unmapped", func(c *rootClient, _ *timedSemaphore) {
			c.forgetCPUMappingLocked(h(21), 0x10000)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, ts, view := releaseWriteTestSemaphore(t, now)
			ts.queue.pending = []timedSemaphoreRelease{{semaphoreGPUVA: 0x100000, notifierGPUVA: 0x100010, wait: now, value: 7}}
			tc.release(client, ts)
			ts.timerFired()
			if written := testReleaseWords(view)[0] == 7; written != tc.wantWritten {
				t.Errorf("written %v, want %v", written, tc.wantWritten)
			}
		})
	}
}

// A checkpoint writes the waiting releases of a client that is not released,
// with status DONE_FLUSHED as a flush with no maximum flush time writes them,
// and leaves none waiting. It leaves the semaphore flushing, from the same
// time, only if it was before.
func TestTimedSemaphoreSaveWritesWaitingReleases(t *testing.T) {
	const now = 1_000_000
	for _, tc := range []struct {
		name           string
		clientReleased bool
		// flushing is whether the semaphore flushes, from flushLimit,
		// before the checkpoint.
		flushing    bool
		flushLimit  uint64
		wantWritten bool
	}{
		{"client not released", false, false, 0, true},
		{"client not released while flushing", false, true, now + 40_000_000_000, true},
		{"client released", true, false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client, ts, view := releaseWriteTestSemaphore(t, now)
			ctx := context.Background()
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: 0x100000, NotifierGPUVA: 0x100010, WaitTimestamp: now + 30_000_000_000, ReleaseValue: 7}
			client.objsMu.Lock()
			ts.queue.flushing, ts.queue.flushLimit = tc.flushing, tc.flushLimit
			status := releaseTimedSemaphoreLocked(ctx, ts, &p, now)
			waiting := len(ts.queue.pending)
			client.objsMu.Unlock()
			if status != nvgpu.NV_OK || waiting != 1 {
				t.Fatalf("release status %#x with %d waiting, want NV_OK with 1", status, waiting)
			}
			client.released = tc.clientReleased
			nvp.beforeSave()
			if ts.queue.flushing != tc.flushing || ts.queue.flushLimit != tc.flushLimit {
				t.Errorf("flushing %v from %d after the checkpoint, want %v from %d", ts.queue.flushing, ts.queue.flushLimit, tc.flushing, tc.flushLimit)
			}
			got := testReleaseWords(view)
			if written := got[0] == 7; written != tc.wantWritten {
				t.Fatalf("written %v, want %v", written, tc.wantWritten)
			}
			if !tc.wantWritten {
				return
			}
			saved := uint64(got[2]) | uint64(got[3])<<32
			if want := wantReleaseWords(7, nvgpu.NV9074_NOTIFICATION_STATUS_DONE_FLUSHED, saved); got != want || len(ts.queue.pending) != 0 {
				t.Errorf("words %#x with %d waiting, want %#x with none", got, len(ts.queue.pending), want)
			}
		})
	}
}
