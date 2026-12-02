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
	"fmt"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

// TestTimedSemaphoreNeedsDisplay checks that every driver ABI handles
// GF100_TIMED_SEMAPHORE_SW and its controls with the display capability only.
func TestTimedSemaphoreNeedsDisplay(t *testing.T) {
	Init()
	for version, entry := range abis {
		abi := entry.cons()
		if h, ok := abi.allocationClass[nvgpu.GF100_TIMED_SEMAPHORE_SW]; !ok {
			t.Errorf("driver %v does not handle GF100_TIMED_SEMAPHORE_SW", version)
		} else if h.capSet != nvconf.CapDisplay {
			t.Errorf("driver %v gates GF100_TIMED_SEMAPHORE_SW on %v, want display", version, h.capSet)
		}
		for _, cmd := range []uint32{nvgpu.NV9074_CTRL_CMD_FLUSH, nvgpu.NV9074_CTRL_CMD_GET_TIME, nvgpu.NV9074_CTRL_CMD_RELEASE} {
			if h, ok := abi.controlCmd[cmd]; !ok {
				t.Errorf("driver %v does not handle control %#x", version, cmd)
			} else if h.capSet != nvconf.CapDisplay {
				t.Errorf("driver %v gates control %#x on %v, want display", version, cmd, h.capSet)
			}
		}
	}
}

func release(wait uint64, value uint32) timedSemaphoreRelease {
	return timedSemaphoreRelease{notifierGPUVA: 0x1000, semaphoreGPUVA: 0x1010, wait: wait, value: value}
}

func values(due []dueTimedSemaphoreRelease) []uint32 {
	var vs []uint32
	for _, r := range due {
		vs = append(vs, r.value)
	}
	return vs
}

// queueWithReleases returns a queue with releases of values 0 to len(waits)-1
// waiting until waits, admitted at GPU time 1000.
func queueWithReleases(waits []uint64) *timedSemaphoreQueue {
	var q timedSemaphoreQueue
	for i, wait := range waits {
		q.release(release(wait, uint32(i)), 1000)
	}
	return &q
}

// A release is admitted unless it waits until more than
// maxTimedSemaphoreWaitNS ahead or would make more than
// maxTimedSemaphorePending releases wait. One that is due goes out at once if
// no release waits, and waits behind any that do. Releases that came due go
// out even when the new release is refused.
func TestTimedSemaphoreRelease(t *testing.T) {
	full := make([]uint64, maxTimedSemaphorePending)
	var fullValues []uint32
	for i := range full {
		full[i] = 2000
		fullValues = append(fullValues, uint32(i))
	}
	for _, tc := range []struct {
		name         string
		waits        []uint64
		wait, now    uint64
		wantAdmitted bool
		wantOut      []uint32
		wantWaiting  int
	}{
		{"within the maximum wait", nil, 1000 + maxTimedSemaphoreWaitNS, 1000, true, nil, 1},
		{"beyond the maximum wait", nil, 1000 + maxTimedSemaphoreWaitNS + 1, 1000, false, nil, 0},
		{"at the last timestamp", nil, ^uint64(0), 1000, false, nil, 0},
		{"beyond the maximum wait after a waiting release came due", []uint64{2000}, 3000 + maxTimedSemaphoreWaitNS + 1, 3000, false, []uint32{0}, 0},
		{"past the waiting limit", full, 2000, 1000, false, nil, maxTimedSemaphorePending},
		{"after every waiting release came due", full, 3000, 2000, true, fullValues, 1},
		{"due with none waiting", nil, 1000, 1000, true, []uint32{99}, 0},
		{"due behind a waiting release", []uint64{2000}, 1000, 1000, true, nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := queueWithReleases(tc.waits)
			due, ok := q.release(release(tc.wait, 99), tc.now)
			if ok != tc.wantAdmitted || !slices.Equal(values(due), tc.wantOut) || len(q.pending) != tc.wantWaiting {
				t.Errorf("admitted %v with %v out and %d waiting, want %v with %v out and %d waiting", ok, values(due), len(q.pending), tc.wantAdmitted, tc.wantOut, tc.wantWaiting)
			}
		})
	}
}

// Releases go out from the head of the list in order once due, as RM's timer
// callback sends them, stopping at the first that is not due.
func TestTimedSemaphoreReleasesGoOutInOrder(t *testing.T) {
	for _, tc := range []struct {
		name  string
		waits []uint64
		pops  []uint64
		want  [][]uint32
	}{
		{"in order when due", []uint64{2000, 3000, 4000}, []uint64{3000, 4000}, [][]uint32{{0, 1}, {2}}},
		{"behind one not due", []uint64{3000, 2000}, []uint64{2500, 3000}, [][]uint32{nil, {0, 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := queueWithReleases(tc.waits)
			for i, now := range tc.pops {
				if got := values(q.popDue(now)); !slices.Equal(got, tc.want[i]) {
					t.Errorf("out at %d: %v, want %v", now, got, tc.want[i])
				}
			}
		})
	}
}

// A flush sends the releases at the head of the list that wait until at least
// the maximum flush time past it, as tsemaCtrlCmdFlush_IMPL() does, with
// status DONE if they are due and DONE_FLUSHED otherwise. While flushing, a
// release goes out at once if no release waits, however far ahead its wait
// timestamp is, and is refused behind a waiting release if that is more than
// maxTimedSemaphoreWaitNS ahead.
func TestTimedSemaphoreFlush(t *testing.T) {
	type flush struct {
		on       bool
		max, now uint64
	}
	done, flushed := uint16(nvgpu.NV9074_NOTIFICATION_STATUS_DONE), uint16(nvgpu.NV9074_NOTIFICATION_STATUS_DONE_FLUSHED)
	for _, tc := range []struct {
		name    string
		waits   []uint64
		flushes []flush
		// release is the wait of a release made at GPU time 1000 after the
		// flushes, or 0 for none.
		release    uint64
		wantOut    []uint32
		wantStatus []uint16
	}{
		{"of every waiting release", []uint64{2000, 5000}, []flush{{true, 0, 3000}}, 0, []uint32{0, 1}, []uint16{done, flushed}},
		{"within the maximum flush time", []uint64{1900, 2500}, []flush{{true, 1000, 1000}}, 0, nil, nil},
		{"past the maximum flush time", []uint64{2500, 1900}, []flush{{true, 1000, 1000}}, 0, []uint32{0}, []uint16{flushed}},
		{"then a release", nil, []flush{{true, 0, 1000}}, 1500, []uint32{99}, []uint16{flushed}},
		{"then a release past the maximum wait", nil, []flush{{true, 0, 1000}}, 1000 + maxTimedSemaphoreWaitNS + 1, []uint32{99}, []uint16{flushed}},
		{"then a release at the last timestamp", nil, []flush{{true, 0, 1000}}, ^uint64(0), []uint32{99}, []uint16{flushed}},
		{"then a release past the maximum wait behind a waiting one", []uint64{1900}, []flush{{true, 1000, 1000}}, 1000 + maxTimedSemaphoreWaitNS + 1, nil, nil},
		{"stopped, then a release", nil, []flush{{true, 0, 1000}, {false, 0, 1000}}, 1500, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := queueWithReleases(tc.waits)
			var due []dueTimedSemaphoreRelease
			for _, f := range tc.flushes {
				if f.on {
					due = q.flush(f.max, f.now)
				} else {
					q.stopFlushing()
					due = nil
				}
			}
			if tc.release != 0 {
				due, _ = q.release(release(tc.release, 99), 1000)
			}
			var statuses []uint16
			for _, r := range due {
				statuses = append(statuses, r.status)
			}
			if !slices.Equal(values(due), tc.wantOut) || !slices.Equal(statuses, tc.wantStatus) {
				t.Errorf("out %v with statuses %v, want %v with %v", values(due), statuses, tc.wantOut, tc.wantStatus)
			}
		})
	}
}

// A flush with isFlushing clear stops flushing and succeeds without reading
// the GPU time, which here would fail on a file with no host file, and leaves
// the waiting releases as they were. A later release then waits instead of
// going out as DONE_FLUSHED.
func TestTimedSemaphoreStopFlushingReadsNoGPUTime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flushing bool
		waits    []uint64
	}{
		{"while flushing", true, nil},
		{"while not flushing", false, nil},
		{"with releases waiting", true, []uint64{2000, 5000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := timedSemaphoreTestClient(t)
			ts, _ := client.timedSemaphoreLocked(mustAllocTestTimedSemaphore(t, nvp, client))
			ts.queue = *queueWithReleases(tc.waits)
			ts.queue.flushing, ts.queue.flushLimit = tc.flushing, 1000
			status, err := flushTimedSemaphoreLocked(ts, -1, &nvgpu.NV9074_CTRL_CMD_FLUSH_PARAMS{MaxFlushTime: 1000})
			if status != nvgpu.NV_OK || err != nil {
				t.Fatalf("status %#x and error %v, want NV_OK and none", status, err)
			}
			if ts.queue.flushing || len(ts.queue.pending) != len(tc.waits) {
				t.Errorf("flushing %v with %d waiting, want not flushing with %d", ts.queue.flushing, len(ts.queue.pending), len(tc.waits))
			}
			if due, _ := ts.queue.release(release(1500, 99), 1000); len(due) != 0 {
				t.Errorf("release after stopping went out with %+v, want it to wait", due)
			}
		})
	}
}

// timedSemaphoreTestClient returns a client with device 1, its subdevice 2
// and channel 3, allocated through the control file client.controlFile, and
// the nvproxy that owns it.
func timedSemaphoreTestClient(t *testing.T) (*nvproxy, *rootClient) {
	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	return nvp, addTimedSemaphoreTestClient(nvp, 0xc1d00001)
}

// addTimedSemaphoreTestClient adds a client of nvp with handle h, device 1,
// its subdevice 2 and channel 3, allocated through the control file
// client.controlFile, and returns it. Its objects are ones that a checkpoint
// can save.
func addTimedSemaphoreTestClient(nvp *nvproxy, h uint32) *rootClient {
	client := addTestRootClient(testControlFile(nvp), h)
	ctx := context.Background()
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 1}, nvgpu.NV01_DEVICE_0, testRmAllocObject(client, nvgpu.NV01_DEVICE_0), client.handle)
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 2}, nvgpu.NV20_SUBDEVICE_0, testRmAllocObject(client, nvgpu.NV20_SUBDEVICE_0), nvgpu.Handle{Val: 1})
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 3}, nvgpu.TURING_CHANNEL_GPFIFO_A, testRmAllocObject(client, nvgpu.TURING_CHANNEL_GPFIFO_A), nvgpu.Handle{Val: 1})
	return client
}

// testRmAllocObject returns an object of class c that client's control file
// allocated with no parameters.
func testRmAllocObject(client *rootClient, c nvgpu.ClassID) *rmAllocObject {
	return newRmAllocObject[byte](client.controlFile, &nvgpu.NVOS64_PARAMETERS{HClass: c}, nvgpu.RS_ACCESS_MASK{}, nil)
}

// testAllocParams returns the parameters of a NV_ESC_RM_ALLOC of
// GF100_TIMED_SEMAPHORE_SW with handle h under parent in client.
func testAllocParams(client *rootClient, parent, h uint32) nvgpu.NVOS64_PARAMETERS {
	return nvgpu.NVOS64_PARAMETERS{
		HRoot:         client.handle,
		HObjectParent: nvgpu.Handle{Val: parent},
		HObjectNew:    nvgpu.Handle{Val: h},
		HClass:        nvgpu.GF100_TIMED_SEMAPHORE_SW,
	}
}

func allocTestTimedSemaphore(nvp *nvproxy, client *rootClient, parent, h uint32) (nvgpu.Handle, uint32) {
	p := testAllocParams(client, parent, h)
	status := allocTimedSemaphoreLocked(context.Background(), nvp, client.controlFile, client, &p)
	return p.HObjectNew, status
}

// testFiles returns the files that a test client's callers use by name. RM
// identifies the callers of "owner" and of "control file registered to
// owner" by the file that allocated the client, and the callers of the other
// control files by other files. RM refuses NV_ESC_RM_ALLOC, NV_ESC_RM_FREE and
// NV_ESC_RM_CONTROL on the device files.
func testFiles(nvp *nvproxy, client *rootClient) map[string]*frontendFD {
	other := testControlFile(nvp)
	return map[string]*frontendFD{
		"owner":                            client.controlFile,
		"control file registered to owner": registerTestFile(testControlFile(nvp), client.controlFile),
		"other control file":               other,
		"control file registered to other": registerTestFile(testControlFile(nvp), other),
		"device file registered to owner":  registerTestFile(testDeviceFile(nvp), client.controlFile),
		"unregistered device file":         testDeviceFile(nvp),
	}
}

// noRM is an RM invocation that fails the test.
func noRM(t *testing.T) func() (uintptr, error) {
	return func() (uintptr, error) {
		t.Errorf("an operation on a semaphore went to RM")
		return 0, nil
	}
}

// fileCheck is the outcome of RM's checks of the file that an operation is
// made on.
type fileCheck int

const (
	// fileAllowed is a file that may use the client.
	fileAllowed fileCheck = iota
	// fileOtherClient is a control file that RM refuses with
	// NV_ERR_INVALID_CLIENT, as rmclientValidate_IMPL() does.
	fileOtherClient
	// fileNotControl is a device file, on which RM refuses the ioctl with
	// EINVAL in src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl().
	fileNotControl
)

// Every operation that nvproxy handles without RM refuses a device file with
// EINVAL and a control file that RM would not let use the client with
// NV_ERR_INVALID_CLIENT, and leaves the client's semaphores and their waiting
// releases as they were.
func TestTimedSemaphoreLocalOperationsCheckFile(t *testing.T) {
	for _, op := range []struct {
		name string
		// run makes the operation by fd on a client holding semaphore 10
		// and returns its status and error.
		run         func(t *testing.T, nvp *nvproxy, fd *frontendFD, client *rootClient) (uint32, error)
		allowedWant uint32
	}{
		{"alloc semaphore", func(t *testing.T, nvp *nvproxy, fd *frontendFD, client *rootClient) (uint32, error) {
			p := testAllocParams(client, 3, 11)
			return allocTimedSemaphore(context.Background(), nvp, fd, &p)
		}, nvgpu.NV_OK},
		{"free semaphore", func(t *testing.T, nvp *nvproxy, fd *frontendFD, client *rootClient) (uint32, error) {
			p := nvgpu.NVOS00_PARAMETERS{HRoot: client.handle, HObjectParent: nvgpu.Handle{Val: 3}, HObjectOld: nvgpu.Handle{Val: 10}}
			client.objsMu.Lock()
			defer client.objsMu.Unlock()
			_, _, err := freeLocked(context.Background(), nvp, fd, client, &p, noRM(t))
			return p.Status, err
		}, nvgpu.NV_OK},
		{"alloc with semaphore's handle", func(t *testing.T, nvp *nvproxy, fd *frontendFD, client *rootClient) (uint32, error) {
			p := nvgpu.NVOS64_PARAMETERS{HRoot: client.handle, HObjectParent: nvgpu.Handle{Val: 1}, HObjectNew: nvgpu.Handle{Val: 10}, HClass: nvgpu.NV01_MEMORY_SYSTEM}
			client.objsMu.Lock()
			defer client.objsMu.Unlock()
			err := refuseAllocOfNvproxyObjectLocked(nvp, fd, client, &p)
			return p.Status, err
		}, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME},
		{"control", func(t *testing.T, nvp *nvproxy, fd *frontendFD, client *rootClient) (uint32, error) {
			p := nvgpu.NVOS54_PARAMETERS{HClient: client.handle, HObject: nvgpu.Handle{Val: 10}}
			return runTimedSemaphoreControl(context.Background(), nvp, fd, &p, func(*timedSemaphore) (uint32, error) {
				return nvgpu.NV_OK, nil
			})
		}, nvgpu.NV_OK},
	} {
		for _, file := range []struct {
			name  string
			check fileCheck
		}{
			{"owner", fileAllowed},
			{"control file registered to owner", fileAllowed},
			{"other control file", fileOtherClient},
			{"control file registered to other", fileOtherClient},
			{"device file registered to owner", fileNotControl},
			{"unregistered device file", fileNotControl},
		} {
			t.Run(op.name+" by "+file.name, func(t *testing.T) {
				nvp, client := timedSemaphoreTestClient(t)
				h := mustAllocTestTimedSemaphore(t, nvp, client)
				ts, _ := client.timedSemaphoreLocked(h)
				ts.queue.release(release(2000, 1), 1000)
				wantStatus, wantErr := op.allowedWant, error(nil)
				switch file.check {
				case fileOtherClient:
					wantStatus = nvgpu.NV_ERR_INVALID_CLIENT
				case fileNotControl:
					wantStatus, wantErr = 0, linuxerr.EINVAL
				}
				if gotStatus, gotErr := op.run(t, nvp, testFiles(nvp, client)[file.name], client); gotErr != wantErr || (wantErr == nil && gotStatus != wantStatus) {
					t.Errorf("status %#x and error %v, want %#x and %v", gotStatus, gotErr, wantStatus, wantErr)
				}
				if file.check == fileAllowed {
					return
				}
				if ts, _ := client.timedSemaphoreLocked(h); ts == nil || len(ts.queue.pending) != 1 || client.timedSemaphores != 1 || nvp.timedSemaphores != 1 {
					t.Errorf("refused operation changed the client: semaphore %v, %d semaphores in the client and %d in the sandbox", ts, client.timedSemaphores, nvp.timedSemaphores)
				}
			})
		}
	}
}

// NV_ESC_RM_FREE goes to RM, which makes its own client check, for every
// handle that does not name a semaphore, and only then.
func TestTimedSemaphoreFreeGoesToRMForOtherHandles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		h      uint32
		wantRM bool
	}{
		{"semaphore", 10, false},
		{"RM object", 3, true},
		{"unused handle", 99, true},
	} {
		for _, file := range []string{"owner", "other control file"} {
			t.Run(tc.name+" by "+file, func(t *testing.T) {
				nvp, client := timedSemaphoreTestClient(t)
				mustAllocTestTimedSemaphore(t, nvp, client)
				fd := testFiles(nvp, client)[file]
				calls := 0
				invoke := func() (uintptr, error) {
					calls++
					return 0, nil
				}
				free := nvgpu.NVOS00_PARAMETERS{HRoot: client.handle, HObjectOld: nvgpu.Handle{Val: tc.h}}
				client.objsMu.Lock()
				freeLocked(context.Background(), nvp, fd, client, &free, invoke)
				client.objsMu.Unlock()
				want := 0
				if tc.wantRM {
					want = 1
				}
				if calls != want {
					t.Errorf("%d calls to RM, want %d", calls, want)
				}
			})
		}
	}
}

// NV_ESC_RM_ALLOC on a device file fails with EINVAL without reaching RM if
// its handle names a semaphore, and goes to RM for any other handle, where the
// host ioctl on a file with no host file fails with EBADF. Neither records an
// object.
func TestTimedSemaphoreHandleAllocOnDeviceFile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		h       uint32
		wantErr error
	}{
		{"semaphore", 10, linuxerr.EINVAL},
		{"RM object", 3, unix.EBADF},
		{"unused handle", 99, unix.EBADF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := timedSemaphoreTestClient(t)
			mustAllocTestTimedSemaphore(t, nvp, client)
			fd := registerTestFile(testDeviceFile(nvp), client.controlFile)
			fd.hostFD = -1
			fi := &frontendIoctlState{fd: fd, ctx: context.Background(), nr: nvgpu.NV_ESC_RM_ALLOC, ioctlParamsSize: nvgpu.SizeofNVOS64Parameters}
			p := nvgpu.NVOS64_PARAMETERS{HRoot: client.handle, HObjectParent: nvgpu.Handle{Val: 1}, HObjectNew: nvgpu.Handle{Val: tc.h}, HClass: nvgpu.NV01_MEMORY_SYSTEM}
			var allocParams byte
			added := 0
			_, err := rmAllocInvoke(fi, &p, &allocParams, true, func(*frontendIoctlState, *rootClient, *nvgpu.NVOS64_PARAMETERS, nvgpu.RS_ACCESS_MASK, *byte) {
				added++
			})
			if err != tc.wantErr || p.Status != nvgpu.NV_OK || added != 0 {
				t.Errorf("error %v, status %#x and %d objects recorded, want %v, NV_OK and none", err, p.Status, added, tc.wantErr)
			}
		})
	}
}

// NV_ESC_RM_ALLOC with a semaphore's handle fails with the result of the
// first of RM's checks that nvproxy makes. These refuse an allocation other
// than of an event on a device file with EINVAL, a file that may not use the
// client with NV_ERR_INVALID_CLIENT, and a parent that names no object with
// NV_ERR_OBJECT_NOT_FOUND. Any other allocation fails as a duplicate.
func TestTimedSemaphoreHandleAllocStatus(t *testing.T) {
	const clientH = 0xc1d00001
	for _, tc := range []struct {
		name       string
		file       string
		class      nvgpu.ClassID
		parent     uint32
		wantErr    error
		wantStatus uint32
	}{
		{"under a device", "owner", nvgpu.NV01_MEMORY_SYSTEM, 1, nil, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME},
		{"under the client", "owner", nvgpu.NV01_DEVICE_0, clientH, nil, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME},
		{"under no object", "owner", nvgpu.NV01_MEMORY_SYSTEM, 99, nil, nvgpu.NV_ERR_OBJECT_NOT_FOUND},
		{"under no object by another control file", "other control file", nvgpu.NV01_MEMORY_SYSTEM, 99, nil, nvgpu.NV_ERR_INVALID_CLIENT},
		{"under no object on a device file", "device file registered to owner", nvgpu.NV01_MEMORY_SYSTEM, 99, linuxerr.EINVAL, 0},
		{"event on a device file", "device file registered to owner", nvgpu.NV01_EVENT_OS_EVENT, 1, nil, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME},
		{"event under no object on a device file", "device file registered to owner", nvgpu.NV01_EVENT_OS_EVENT, 99, nil, nvgpu.NV_ERR_OBJECT_NOT_FOUND},
		{"event under no object on an unregistered device file", "unregistered device file", nvgpu.NV01_EVENT_OS_EVENT, 99, nil, nvgpu.NV_ERR_INVALID_CLIENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := timedSemaphoreTestClient(t)
			h := mustAllocTestTimedSemaphore(t, nvp, client)
			p := nvgpu.NVOS64_PARAMETERS{HRoot: client.handle, HObjectParent: nvgpu.Handle{Val: tc.parent}, HObjectNew: h, HClass: tc.class}
			client.objsMu.Lock()
			err := refuseAllocOfNvproxyObjectLocked(nvp, testFiles(nvp, client)[tc.file], client, &p)
			client.objsMu.Unlock()
			if err != tc.wantErr || p.Status != tc.wantStatus {
				t.Errorf("status %#x and error %v, want %#x and %v", p.Status, err, tc.wantStatus, tc.wantErr)
			}
		})
	}
}

// nvproxy reads the GPU time through a subdevice of the semaphore's device
// that the client owns, or, since RM's NV9074_CTRL_CMD_GET_TIME needs none,
// through a client of its own on the instance that the device was allocated
// with, which is 0 for a device allocated without parameters. Once the
// subdevice it found is freed, it finds another or uses its own client.
func TestTimedSemaphoreGPUTimeSource(t *testing.T) {
	for _, tc := range []struct {
		name    string
		channel uint32
		// deviceParams are the parameters device 4 is allocated with, or nil
		// for none.
		deviceParams *nvgpu.NV0080_ALLOC_PARAMETERS
		// changeSubdevices changes the client's subdevices after the
		// semaphore first finds one, or is nil for no change.
		changeSubdevices func(*nvproxy, *rootClient)
		wantSub          uint32
		wantInst         uint32
	}{
		{"device with a subdevice", 3, &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 7}, nil, 2, 0},
		{"device with no subdevice", 5, &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 7}, nil, 0, 7},
		{"device with no subdevice or parameters", 5, nil, nil, 0, 0},
		{"device whose subdevice was freed", 3, nil, func(nvp *nvproxy, client *rootClient) {
			nvp.objFree(context.Background(), client, nvgpu.Handle{Val: 2})
		}, 0, 0},
		{"device whose subdevice was replaced", 3, nil, func(nvp *nvproxy, client *rootClient) {
			nvp.objFree(context.Background(), client, nvgpu.Handle{Val: 2})
			nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 7}, nvgpu.NV20_SUBDEVICE_0, testRmAllocObject(client, nvgpu.NV20_SUBDEVICE_0), nvgpu.Handle{Val: 1})
		}, 7, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := timedSemaphoreTestClient(t)
			ctx := context.Background()
			device := newRmAllocObject(client.controlFile, &nvgpu.NVOS64_PARAMETERS{HClass: nvgpu.NV01_DEVICE_0}, nvgpu.RS_ACCESS_MASK{}, tc.deviceParams)
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 4}, nvgpu.NV01_DEVICE_0, device, client.handle)
			nvp.objAdd(ctx, client, nvgpu.Handle{Val: 5}, nvgpu.TURING_CHANNEL_GPFIFO_A, &miscObject{}, nvgpu.Handle{Val: 4})
			h, status := allocTestTimedSemaphore(nvp, client, tc.channel, 0)
			if status != nvgpu.NV_OK {
				t.Fatalf("alloc status %#x, want NV_OK", status)
			}
			ts, _ := client.timedSemaphoreLocked(h)
			if tc.changeSubdevices != nil {
				ts.subdeviceLocked()
				tc.changeSubdevices(nvp, client)
			}
			sub, _ := ts.subdeviceLocked()
			inst, instOK := ts.deviceInstanceLocked()
			if sub.Val != tc.wantSub || (tc.wantSub == 0 && (!instOK || inst != tc.wantInst)) {
				t.Errorf("subdevice %v and device instance %d (found %v), want %d and %d", sub, inst, instOK, tc.wantSub, tc.wantInst)
			}
		})
	}
}

// A semaphore is allocated under a channel, with its device, and with the
// handle asked for or one past the handles RM generates if none is asked for.
// Otherwise the allocation fails as RM fails it, with the status of the first
// check that RM's serverAllocResourceUnderLock() fails, except for a handle in
// the range RM generates handles from, which RM allows.
func TestTimedSemaphoreAllocStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parent uint32
		h      uint32
		want   uint32
	}{
		{"under a channel", 3, 10, nvgpu.NV_OK},
		{"with no handle", 3, 0, nvgpu.NV_OK},
		{"under a device", 1, 10, nvgpu.NV_ERR_INVALID_OBJECT_PARENT},
		{"under a channel group", 50, 10, nvgpu.NV_ERR_INVALID_OBJECT_PARENT},
		{"with a used handle", 3, 2, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME},
		{"with the client's handle", 3, 0xc1d00001, nvgpu.NV_ERR_INVALID_OBJECT_PARENT},
		{"with the client's handle under a device", 1, 0xc1d00001, nvgpu.NV_ERR_INVALID_OBJECT_PARENT},
		{"with a handle RM generates", 3, rmHandleBase + 5, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
		{"under no object", 99, 10, nvgpu.NV_ERR_OBJECT_NOT_FOUND},
		{"with a used handle under no object", 99, 2, nvgpu.NV_ERR_OBJECT_NOT_FOUND},
		{"with the client's handle under no object", 99, 0xc1d00001, nvgpu.NV_ERR_INVALID_OBJECT_PARENT},
		{"with a handle RM refuses for every client", 3, rmFirmwareHandleBase + 5, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
		{"with the first handle RM refuses for every client", 3, rmFirmwareHandleBase, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
		{"with the last handle RM refuses for every client", 3, rmFirmwareHandleLimit - 1, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
		{"with the handle past those RM refuses for every client", 3, rmFirmwareHandleLimit, nvgpu.NV_OK},
		{"with a handle RM refuses for every client under no object", 99, rmFirmwareHandleBase + 5, nvgpu.NV_ERR_OBJECT_NOT_FOUND},
		{"with a handle RM refuses for every client under a device", 1, rmFirmwareHandleBase + 5, nvgpu.NV_ERR_INVALID_OBJECT_PARENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := timedSemaphoreTestClient(t)
			nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 50}, nvgpu.KEPLER_CHANNEL_GROUP_A, &miscObject{}, nvgpu.Handle{Val: 1})
			h, status := allocTestTimedSemaphore(nvp, client, tc.parent, tc.h)
			if status != tc.want {
				t.Fatalf("status %#x, want %#x", status, tc.want)
			}
			if status != nvgpu.NV_OK {
				return
			}
			ts, _ := client.timedSemaphoreLocked(h)
			if ts == nil || ts.device.Val != 1 || (tc.h == 0 && h.Val < timedSemaphoreHandleBase) {
				t.Errorf("allocated %v as %+v, want a semaphore of device 1", h, ts)
			}
		})
	}
}

// A semaphore may be allocated under a channel of every class that nvproxy
// knows, under a device or in a channel group, and belongs to the device.
func TestTimedSemaphoreAllocUnderEveryChannelClass(t *testing.T) {
	for _, class := range []nvgpu.ClassID{nvgpu.TURING_CHANNEL_GPFIFO_A, nvgpu.AMPERE_CHANNEL_GPFIFO_A, nvgpu.HOPPER_CHANNEL_GPFIFO_A, nvgpu.BLACKWELL_CHANNEL_GPFIFO_A, nvgpu.BLACKWELL_CHANNEL_GPFIFO_B} {
		for _, placement := range []struct {
			name    string
			grouped bool
		}{
			{"under a device", false},
			{"in a channel group", true},
		} {
			t.Run(fmt.Sprintf("class %#x %s", uint32(class), placement.name), func(t *testing.T) {
				nvp, client := timedSemaphoreTestClient(t)
				ctx := context.Background()
				parent := nvgpu.Handle{Val: 1}
				if placement.grouped {
					parent = nvgpu.Handle{Val: 50}
					nvp.objAdd(ctx, client, parent, nvgpu.KEPLER_CHANNEL_GROUP_A, &miscObject{}, nvgpu.Handle{Val: 1})
				}
				nvp.objAdd(ctx, client, nvgpu.Handle{Val: 51}, class, &miscObject{}, parent)
				h, status := allocTestTimedSemaphore(nvp, client, 51, 0)
				if status != nvgpu.NV_OK {
					t.Fatalf("status %#x, want NV_OK", status)
				}
				if ts, _ := client.timedSemaphoreLocked(h); ts.device.Val != 1 {
					t.Errorf("semaphore of device %v, want 1", ts.device)
				}
			})
		}
	}
}

func TestTimedSemaphoreFreeingChannelDropsWaitingReleases(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	h, _ := allocTestTimedSemaphore(nvp, client, 3, 10)
	ts, _ := client.timedSemaphoreLocked(h)
	ts.queue.release(release(2000, 1), 1000)
	nvp.objFree(context.Background(), client, nvgpu.Handle{Val: 3})
	if !ts.released || len(ts.queue.pending) != 0 {
		t.Errorf("after freeing the channel: released %v with %d waiting, want released with none", ts.released, len(ts.queue.pending))
	}
	if _, status := client.timedSemaphoreLocked(h); status != nvgpu.NV_ERR_OBJECT_NOT_FOUND {
		t.Errorf("control after freeing the channel: status %#x, want NV_ERR_OBJECT_NOT_FOUND", status)
	}
}

// RM does not know a semaphore's handle and can give it to an RM object,
// which then replaces the semaphore.
func TestTimedSemaphoreReplacedByRMObjectWithItsHandle(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	h, _ := allocTestTimedSemaphore(nvp, client, 3, 10)
	ts, _ := client.timedSemaphoreLocked(h)
	ts.queue.release(release(2000, 1), 1000)
	other := &miscObject{}
	nvp.objAdd(context.Background(), client, h, nvgpu.NV01_MEMORY_SYSTEM, other, nvgpu.Handle{Val: 1})
	if !ts.released || len(ts.queue.pending) != 0 || client.timedSemaphores != 0 {
		t.Errorf("replaced semaphore: released %v with %d waiting and %d counted, want released, none waiting, 0 counted", ts.released, len(ts.queue.pending), client.timedSemaphores)
	}
	nvp.objFree(context.Background(), client, nvgpu.Handle{Val: 3})
	if client.resources[h] != &other.object {
		t.Errorf("freeing the channel removed the RM object with the semaphore's old handle")
	}
}

func TestTimedSemaphoreIsNoDependency(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	h, _ := allocTestTimedSemaphore(nvp, client, 3, 10)
	ctx := context.Background()
	dependent := &miscObject{}
	nvp.objAdd(ctx, client, nvgpu.Handle{Val: 30}, nvgpu.NV01_MEMORY_SYSTEM, dependent, nvgpu.Handle{Val: 1}, h)
	nvp.objAdd(ctx, client, h, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, nvgpu.Handle{Val: 1})
	if client.resources[nvgpu.Handle{Val: 30}] != &dependent.object {
		t.Errorf("replacing the semaphore freed an object that named it as a dependency")
	}
}

// A semaphore control on another object fails as RM fails it, with
// NV_ERR_NOT_SUPPORTED for an object of another class and
// NV_ERR_OBJECT_NOT_FOUND for a handle that names no object.
func TestTimedSemaphoreControlStatus(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	h := mustAllocTestTimedSemaphore(t, nvp, client)
	for _, tc := range []struct {
		name   string
		h      nvgpu.Handle
		status uint32
	}{
		{"semaphore", h, nvgpu.NV_OK},
		{"channel", nvgpu.Handle{Val: 3}, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"unknown handle", nvgpu.Handle{Val: 99}, nvgpu.NV_ERR_OBJECT_NOT_FOUND},
	} {
		if _, status := client.timedSemaphoreLocked(tc.h); status != tc.status {
			t.Errorf("control on %s: status %#x, want %#x", tc.name, status, tc.status)
		}
	}
}

// A client may hold maxTimedSemaphoresPerClient semaphores, and freeing them
// returns their slots.
func TestTimedSemaphoresPerClientAreLimited(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	for i := 0; i < maxTimedSemaphoresPerClient; i++ {
		if _, status := allocTestTimedSemaphore(nvp, client, 3, 0); status != nvgpu.NV_OK {
			t.Fatalf("semaphore %d: status %#x, want NV_OK", i+1, status)
		}
	}
	if _, status := allocTestTimedSemaphore(nvp, client, 3, 0); status != nvgpu.NV_ERR_INSUFFICIENT_RESOURCES {
		t.Errorf("semaphore %d: status %#x, want NV_ERR_INSUFFICIENT_RESOURCES", maxTimedSemaphoresPerClient+1, status)
	}
	nvp.objFree(context.Background(), client, nvgpu.Handle{Val: 3})
	nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 4}, nvgpu.TURING_CHANNEL_GPFIFO_A, &miscObject{}, nvgpu.Handle{Val: 1})
	if _, status := allocTestTimedSemaphore(nvp, client, 4, 0); status != nvgpu.NV_OK {
		t.Errorf("semaphore after freeing the channel: status %#x, want NV_OK", status)
	}
}

// A checkpoint must be able to save a sandbox that holds a semaphore.
func TestTimedSemaphoreIsRestorable(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	h, _ := allocTestTimedSemaphore(nvp, client, 3, 10)
	if _, ok := client.resources[h].impl.(restorableObjectImpl); !ok {
		t.Errorf("GF100_TIMED_SEMAPHORE_SW is not restorable")
	}
}

func TestTimedSemaphoreTakesChannelVASpace(t *testing.T) {
	nvp, client := timedSemaphoreTestClient(t)
	nvp.objAdd(context.Background(), client, nvgpu.Handle{Val: 4}, nvgpu.TURING_CHANNEL_GPFIFO_A, &miscObject{object: object{vaSpace: nvgpu.Handle{Val: 40}}}, nvgpu.Handle{Val: 1})
	h, status := allocTestTimedSemaphore(nvp, client, 4, 0)
	if status != nvgpu.NV_OK {
		t.Fatalf("alloc status %#x, want NV_OK", status)
	}
	if ts, _ := client.timedSemaphoreLocked(h); ts.vaSpace.Val != 40 {
		t.Errorf("semaphore VA space %v, want 40", ts.vaSpace)
	}
}

// A release is refused before it waits if its semaphore or notifier is in a
// read-only kernel mapping, or if RM would write through a kernel mapping of
// memory that nvproxy cannot store to. RM writes nothing through a DMA
// mapping without a kernel mapping and fails an immediate release with
// NV_ERR_INVALID_ADDRESS if no DMA mapping covers the complete structure.
func TestTimedSemaphoreReleaseTargetStatus(t *testing.T) {
	for _, tc := range []struct {
		name       string
		semaphore  uint64
		notifier   uint64
		wantTarget uint64
		wantStatus uint32
	}{
		{"both CPU mapped", 0x100000, 0x100010, 0, nvgpu.NV_OK},
		{"semaphore not CPU mapped", 0x101000, 0x100010, 0x101000, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"notifier not CPU mapped", 0x100000, 0x101010, 0x101010, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"no DMA mapping", 0x200000, 0x200010, 0x200000, nvgpu.NV_ERR_INVALID_ADDRESS},
		{"DMA mapping without kernel mapping", 0x400000, 0x400010, 0, nvgpu.NV_OK},
		{"partial DMA coverage", 0x401ff8, 0x400010, 0x401ff8, nvgpu.NV_ERR_INVALID_ADDRESS},
		{"immediate notifier with no DMA mapping", 0x400000, 0x200010, 0x200010, nvgpu.NV_ERR_INVALID_ADDRESS},
		{"semaphore in read-only kernel mapping", 0x300000, 0x100010, 0x300000, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS},
		{"semaphore CPU mapped read-only only", 0x600000, 0x100010, 0x600000, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"notifier CPU mapped read-only only", 0x100000, 0x600010, 0x600010, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"unaligned semaphore", 0x100002, 0x100010, 0x100002, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"unaligned notifier", 0x100000, 0x100012, 0x100012, nvgpu.NV_ERR_NOT_SUPPORTED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ts := releaseTargetTestSemaphore(t)
			r := timedSemaphoreRelease{semaphoreGPUVA: tc.semaphore, notifierGPUVA: tc.notifier}
			target, status := ts.releaseTargetStatusLocked(r, 0)
			if status != tc.wantStatus || (status != nvgpu.NV_OK && target != tc.wantTarget) {
				t.Errorf("got target %#x status %#x, want target %#x status %#x", target, status, tc.wantTarget, tc.wantStatus)
			}
		})
	}
}

// releaseTargetTestSemaphore returns a semaphore of channel 3 of a client
// whose virtual memory 20 of device 1 maps, with kernel mappings, memory 21
// for 0x2000 bytes at GPU address 0x100000, memory 22 read-only for 0x1000
// bytes at 0x300000, memory 25 for 0x1000 bytes at 0x600000, and memory 23
// without a kernel mapping for 0x2000 bytes at 0x400000. The application maps
// the first 0x1000 bytes of memory 21 and 22 writable and of memory 25 read-only.
func releaseTargetTestSemaphore(t *testing.T) (*nvproxy, *rootClient, *timedSemaphore) {
	nvp, client := timedSemaphoreTestClient(t)
	ctx := context.Background()
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	nvp.objAdd(ctx, client, h(20), nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, h(1))
	for _, mem := range []uint32{21, 22, 23, 25} {
		nvp.objAdd(ctx, client, h(mem), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, h(1))
	}
	kernel := uint32(nvgpu.NVOS46_FLAGS_KERNEL_MAPPING_ENABLE)
	client.recordKernelDMAMappingLocked(h(1), h(20), h(21), 0, 0x2000, 0x100000, kernel)
	client.recordKernelDMAMappingLocked(h(1), h(20), h(22), 0, 0x1000, 0x300000, kernel|nvgpu.NVOS46_FLAGS_ACCESS_READ_ONLY)
	client.recordKernelDMAMappingLocked(h(1), h(20), h(25), 0, 0x1000, 0x600000, kernel)
	client.recordKernelDMAMappingLocked(h(1), h(20), h(23), 0, 0x2000, 0x400000, 0)
	client.recordCPUMappingLocked(&frontendFDMemmapFile{}, h(1), h(21), 0, 0x1000, 0, true)
	client.recordCPUMappingLocked(&frontendFDMemmapFile{}, h(1), h(22), 0, 0x1000, 0, true)
	client.recordCPUMappingLocked(&frontendFDMemmapFile{}, h(1), h(25), 0, 0x1000, 0, false)
	ts, _ := client.timedSemaphoreLocked(mustAllocTestTimedSemaphore(t, nvp, client))
	return nvp, client, ts
}

// NV9074_CTRL_CMD_RELEASE fails before anything waits if
// releaseTargetStatusLocked refuses its semaphore or notifier, or if it would
// wait too long.
func TestTimedSemaphoreReleaseRefusedBeforeItWaits(t *testing.T) {
	const now = 1_000_000
	for _, tc := range []struct {
		name        string
		semaphore   uint64
		wait        uint64
		wantStatus  uint32
		wantWaiting int
	}{
		{"into CPU-mapped memory", 0x100000, now + 30_000_000_000, nvgpu.NV_OK, 1},
		{"into a read-only kernel mapping", 0x300000, now + 30_000_000_000, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS, 0},
		{"into memory that is not CPU mapped", 0x101000, now + 30_000_000_000, nvgpu.NV_ERR_NOT_SUPPORTED, 0},
		{"waiting too long", 0x100000, now + maxTimedSemaphoreWaitNS + 1, nvgpu.NV_ERR_INVALID_ARGUMENT, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client, ts := releaseTargetTestSemaphore(t)
			ctx := context.Background()
			p := nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS{SemaphoreGPUVA: tc.semaphore, NotifierGPUVA: 0x100010, WaitTimestamp: tc.wait, ReleaseValue: 1}
			control := nvgpu.NVOS54_PARAMETERS{HClient: client.handle, HObject: ts.handle}
			status, err := runTimedSemaphoreControl(ctx, nvp, client.controlFile, &control, func(ts *timedSemaphore) (uint32, error) {
				return releaseTimedSemaphoreLocked(ctx, ts, &p, now), nil
			})
			client.objsMu.Lock()
			waiting := len(ts.queue.pending)
			ts.dropReleasesLocked()
			client.objsMu.Unlock()
			if status != tc.wantStatus || err != nil || waiting != tc.wantWaiting {
				t.Errorf("status %#x, error %v and %d waiting, want %#x, none and %d", status, err, waiting, tc.wantStatus, tc.wantWaiting)
			}
		})
	}
}

// The sandbox may hold maxTimedSemaphores semaphores across its clients, and
// freeing them returns their slots.
func TestTimedSemaphoresPerSandboxAreLimited(t *testing.T) {
	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	var clients []*rootClient
	for i := 0; i <= maxTimedSemaphores/maxTimedSemaphoresPerClient; i++ {
		clients = append(clients, addTimedSemaphoreTestClient(nvp, 0xc1d00001+uint32(i)))
	}
	full, last := clients[:len(clients)-1], clients[len(clients)-1]
	for _, client := range full {
		for i := 0; i < maxTimedSemaphoresPerClient; i++ {
			if _, status := allocTestTimedSemaphore(nvp, client, 3, 0); status != nvgpu.NV_OK {
				t.Fatalf("client %v semaphore %d: status %#x, want NV_OK", client.handle, i+1, status)
			}
		}
	}
	if _, status := allocTestTimedSemaphore(nvp, last, 3, 0); status != nvgpu.NV_ERR_INSUFFICIENT_RESOURCES {
		t.Errorf("semaphore %d of the sandbox: status %#x, want NV_ERR_INSUFFICIENT_RESOURCES", maxTimedSemaphores+1, status)
	}
	nvp.objFree(context.Background(), full[0], nvgpu.Handle{Val: 3})
	if _, status := allocTestTimedSemaphore(nvp, last, 3, 0); status != nvgpu.NV_OK {
		t.Errorf("semaphore after freeing a channel: status %#x, want NV_OK", status)
	}
}

func mustAllocTestTimedSemaphore(t *testing.T, nvp *nvproxy, client *rootClient) nvgpu.Handle {
	h, status := allocTestTimedSemaphore(nvp, client, 3, 10)
	if status != nvgpu.NV_OK {
		t.Fatalf("alloc status %#x, want NV_OK", status)
	}
	return h
}
