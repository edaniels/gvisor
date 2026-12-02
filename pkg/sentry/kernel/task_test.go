// Copyright 2018 The gVisor Authors.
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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
)

func TestTaskCPU(t *testing.T) {
	for _, test := range []struct {
		mask sched.CPUSet
		tid  ThreadID
		cpu  int32
	}{
		{
			mask: []byte{0xff},
			tid:  1,
			cpu:  1,
		},
		{
			mask: []byte{0xff},
			tid:  10,
			cpu:  2,
		},
		{
			// more than 8 cpus.
			mask: []byte{0xff, 0xff},
			tid:  10,
			cpu:  10,
		},
		{
			// missing the first cpu.
			mask: []byte{0xfe},
			tid:  1,
			cpu:  2,
		},
		{
			mask: []byte{0xfe},
			tid:  10,
			cpu:  4,
		},
		{
			// missing the fifth cpu.
			mask: []byte{0xef},
			tid:  10,
			cpu:  3,
		},
		{
			// only the fifth cpu.
			mask: []byte{0x10},
			tid:  10,
			cpu:  4,
		},
	} {
		assigned := assignCPU(test.mask, test.tid)
		if test.cpu != assigned {
			t.Errorf("assignCPU(%v, %v) got %v, want %v", test.mask, test.tid, assigned, test.cpu)
		}
	}
}

func TestFSCheckpointedMemoryFilesFromContext(t *testing.T) {
	if got := FSCheckpointedMemoryFilesFromContext(nil); got != nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(nil) = %v, want nil", got)
	}
	ctx := context.Background()
	if got := FSCheckpointedMemoryFilesFromContext(ctx); got != nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(ctx) = %v, want nil", got)
	}
	mfs := make(map[checkpoint.ResourceID]struct{})
	ctx = WithFSRestore(ctx, mfs)
	if got := FSCheckpointedMemoryFilesFromContext(ctx); got == nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(ctx) = nil, want non-nil")
	}
}

func TestMatchesPaths(t *testing.T) {
	pathsMap := map[checkpoint.ResourceID]struct{}{
		{ContainerName: "c1", Path: "/data"}: {},
	}
	rid := checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}
	if !matchesPaths(rid, pathsMap, true /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=true) = false, want true", rid)
	}
	if matchesPaths(rid, pathsMap, false /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=false) = true, want false", rid)
	}
}

func TestMatchesPathsDefaultRoot(t *testing.T) {
	pathsMap := map[checkpoint.ResourceID]struct{}{
		{Path: "/"}: {},
	}
	rid := checkpoint.ResourceID{Path: "/"}
	if !matchesPaths(rid, pathsMap, true /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=true) = false, want true", rid)
	}
}

func TestPIDNamespaceLastTID(t *testing.T) {
	ns := newTaskSet(NewRootPIDNamespace(nil)).Root
	if got := ns.LastTID(); got != 0 {
		t.Errorf("ns.LastTID() = %d, want 0", got)
	}
	ns.ReserveInitTID()
	if got := ns.LastTID(); got != initTID {
		t.Errorf("ns.LastTID() = %d, want %d", got, initTID)
	}
	ns.owner.mu.Lock()
	tid, err := ns.allocateTID()
	ns.owner.mu.Unlock()
	if err != nil {
		t.Fatalf("ns.allocateTID() failed: %v", err)
	}
	if got := ns.LastTID(); got != tid {
		t.Errorf("ns.LastTID() = %d, want %d", got, tid)
	}
}

// TestFutexWaitvBuffersRetainWidestRequest checks that a Task keeps
// futex_waitv(2) storage for as many futexes as its widest request.
func TestFutexWaitvBuffersRetainWidestRequest(t *testing.T) {
	for _, test := range []struct {
		name     string
		widths   []int
		retained int
	}{
		{name: "single", widths: []int{1}, retained: 1},
		{name: "narrower reuses", widths: []int{2, 1}, retained: 2},
		{name: "wider grows", widths: []int{1, 3}, retained: 3},
		{name: "max", widths: []int{linux.FUTEX_WAITV_MAX}, retained: linux.FUTEX_WAITV_MAX},
	} {
		t.Run(test.name, func(t *testing.T) {
			task := &Task{}
			for _, n := range test.widths {
				bufs := task.FutexWaitvBuffers(n)
				if len(bufs.Waitv) != n || len(bufs.Futexes) != n || len(bufs.Waiters) != n {
					t.Errorf("FutexWaitvBuffers(%d) lengths = (%d, %d, %d), want %d each", n, len(bufs.Waitv), len(bufs.Futexes), len(bufs.Waiters), n)
				}
			}
			kept := task.futexWaitv
			if len(kept.Waitv) != test.retained || len(kept.Futexes) != test.retained || len(kept.Waiters) != test.retained {
				t.Errorf("retained lengths (%d, %d, %d) after widths %v, want %d each", len(kept.Waitv), len(kept.Futexes), len(kept.Waiters), test.widths, test.retained)
			}
		})
	}
}

// TestFutexWaitvBuffersReusedWithoutAllocation checks that a futex_waitv(2)
// call no wider than an earlier one reuses the Task's storage.
func TestFutexWaitvBuffersReusedWithoutAllocation(t *testing.T) {
	task := &Task{}
	task.FutexWaitvBuffers(linux.FUTEX_WAITV_MAX)
	for _, n := range []int{1, 2, linux.FUTEX_WAITV_MAX} {
		if allocs := testing.AllocsPerRun(10, func() { task.FutexWaitvBuffers(n) }); allocs != 0 {
			t.Errorf("FutexWaitvBuffers(%d) after FutexWaitvBuffers(%d) made %v allocations, want 0", n, linux.FUTEX_WAITV_MAX, allocs)
		}
	}
}
