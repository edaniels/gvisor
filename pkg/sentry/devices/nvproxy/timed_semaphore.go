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
	"time"

	"golang.org/x/time/rate"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
)

const (
	// maxTimedSemaphoreWaitNS is how far, in nanoseconds of GPU time, the
	// wait timestamp of a GF100_TIMED_SEMAPHORE_SW release that waits may be
	// ahead of the GPU's current time.
	maxTimedSemaphoreWaitNS = 60_000_000_000

	// maxTimedSemaphorePending is the number of releases that may wait on
	// one GF100_TIMED_SEMAPHORE_SW at a time.
	maxTimedSemaphorePending = 64

	// maxTimedSemaphoresPerClient and maxTimedSemaphores are the numbers of
	// GF100_TIMED_SEMAPHORE_SW objects that one client and the sandbox may
	// hold. RM objects count against RM's resources, but these exist only in
	// the sentry. The Vulkan driver holds one per swapchain.
	maxTimedSemaphoresPerClient = 1024
	maxTimedSemaphores          = 4096

	// rmHandleBase and rmHandleLimit bound the handles RM generates for a
	// client (RS_UNIQUE_HANDLE_BASE and RS_UNIQUE_HANDLE_RANGE). A semaphore
	// may not use one, since RM could later give it to an RM object.
	rmHandleBase  = 0xcaf00000
	rmHandleLimit = 0xcaf80000

	// rmFirmwareHandleBase and rmFirmwareHandleLimit bound the handles that
	// RM refuses for every client's objects (RS_FW_UNIQUE_HANDLE_BASE and
	// RS_UNIQUE_HANDLE_RANGE), which
	// src/nvidia/src/kernel/rmapi/client.c:rmclientConstruct_IMPL() sets with
	// clientSetRestrictedRange().
	rmFirmwareHandleBase  = 0xc9f00000
	rmFirmwareHandleLimit = 0xc9f80000

	// timedSemaphoreHandleBase is the first handle nvproxy gives a
	// GF100_TIMED_SEMAPHORE_SW allocated with no handle, just past the
	// handles RM generates.
	timedSemaphoreHandleBase = rmHandleLimit

	// nvGPUSemaphoreSize and notificationSize are the sizes of
	// NvGpuSemaphore, from src/common/sdk/nvidia/inc/nvgputypes.h, and
	// NOTIFICATION, from
	// src/nvidia/inc/kernel/gpu/mem_mgr/virt_mem_allocator_common.h, which a
	// release writes.
	nvGPUSemaphoreSize = 16
	notificationSize   = 16
)

// refusedReleaseLimit limits warnings of GF100_TIMED_SEMAPHORE_SW releases
// that nvproxy refuses to one a minute.
var refusedReleaseLimit = rate.NewLimiter(rate.Every(time.Minute), 1)

// timedSemaphoreRelease is one NV9074_CTRL_CMD_RELEASE.
type timedSemaphoreRelease struct {
	notifierGPUVA  uint64
	semaphoreGPUVA uint64
	wait           uint64
	value          uint32
}

// dueTimedSemaphoreRelease is a release that goes out, with the status its
// notifier gets.
type dueTimedSemaphoreRelease struct {
	timedSemaphoreRelease
	status uint16
}

// timedSemaphoreQueue is the list of waiting releases and the flush state
// that RM keeps for each GF100_TIMED_SEMAPHORE_SW, in
// src/nvidia/src/kernel/gpu/timed_semaphore.c, with nvproxy's bounds on it.
type timedSemaphoreQueue struct {
	pending    []timedSemaphoreRelease
	flushing   bool
	flushLimit uint64
}

// releaseStatus returns the notifier status of a release that waits until
// wait, and true if it goes out at GPU time now, as
// _9074TimedSemReleaseNow() decides.
func (q *timedSemaphoreQueue) releaseStatus(wait, now uint64) (uint16, bool) {
	if wait <= now {
		return nvgpu.NV9074_NOTIFICATION_STATUS_DONE, true
	}
	if q.flushing && wait >= q.flushLimit {
		return nvgpu.NV9074_NOTIFICATION_STATUS_DONE_FLUSHED, true
	}
	return 0, false
}

// popDue removes the releases at the head of the list that go out at GPU
// time now and returns them in order, as _class9074TimerCallback() does. It
// stops at the first release that does not go out, even if releases behind
// it would.
func (q *timedSemaphoreQueue) popDue(now uint64) []dueTimedSemaphoreRelease {
	var due []dueTimedSemaphoreRelease
	n := 0
	for n < len(q.pending) {
		status, ok := q.releaseStatus(q.pending[n].wait, now)
		if !ok {
			break
		}
		due = append(due, dueTimedSemaphoreRelease{q.pending[n], status})
		n++
	}
	q.pending = append(q.pending[:0], q.pending[n:]...)
	return due
}

// release applies NV9074_CTRL_CMD_RELEASE at GPU time now, and returns the
// releases that go out now, in order. These include r if no release was
// waiting and r goes out at once, as _9074TimedSemRequest() sends it then
// whatever its wait timestamp. Otherwise r joins the waiting releases,
// unless its wait timestamp is more than maxTimedSemaphoreWaitNS ahead or it
// would make more than maxTimedSemaphorePending releases wait, and then
// release returns false.
func (q *timedSemaphoreQueue) release(r timedSemaphoreRelease, now uint64) ([]dueTimedSemaphoreRelease, bool) {
	// RM leaves due releases in the list until its timer callback runs.
	// Sending them first only moves that callback earlier.
	due := q.popDue(now)
	if len(q.pending) == 0 {
		if status, ok := q.releaseStatus(r.wait, now); ok {
			return append(due, dueTimedSemaphoreRelease{r, status}), true
		}
	}
	if r.wait > now && r.wait-now > maxTimedSemaphoreWaitNS {
		return due, false
	}
	if len(q.pending) >= maxTimedSemaphorePending {
		return due, false
	}
	q.pending = append(q.pending, r)
	return due, true
}

// flush applies NV9074_CTRL_CMD_FLUSH with isFlushing set at GPU time now, and
// returns the releases that go out, as tsemaCtrlCmdFlush_IMPL() does by
// running the timer callback at once.
func (q *timedSemaphoreQueue) flush(maxFlushTime, now uint64) []dueTimedSemaphoreRelease {
	q.flushing = true
	q.flushLimit = now + maxFlushTime
	return q.popDue(now)
}

// stopFlushing applies NV9074_CTRL_CMD_FLUSH with isFlushing clear, which
// leaves the waiting releases as they were.
func (q *timedSemaphoreQueue) stopFlushing() {
	q.flushing = false
}

// timedSemaphore is an objectImpl for a GF100_TIMED_SEMAPHORE_SW. It exists
// only in nvproxy, never in RM, so the class adds no RM object that a sandbox
// can reach. nvproxy answers the controls itself, and NVIDIA's userspace
// driver uses only the controls.
//
// A release writes the semaphore and its notifier as RM's
// tsemaRelease_KERNEL() does, through the application's own CPU mapping of
// the memory that the channel's device maps at the release's GPU addresses
// with NVOS46_FLAGS_KERNEL_MAPPING_ENABLE, in the VA space of the channel,
// which object.vaSpace holds. nvproxy keeps a release waiting until the GPU
// time reaches its wait timestamp, and writes it from a timer.
//
// +stateify savable
type timedSemaphore struct {
	object

	// device is the handle of the device of the semaphore's channel. It is
	// immutable.
	device nvgpu.Handle

	// The following fields are protected by the objsMu of the rootClient that
	// owns the semaphore. A restored sandbox runs on another GPU timer, so
	// its semaphores start with no waiting releases.

	queue    timedSemaphoreQueue `state:"nosave"`
	timer    *time.Timer         `state:"nosave"`
	released bool                `state:"nosave"`

	// subdevice is the handle of a subdevice of device that the client
	// owns, whose timer is the GPU time that releases wait for, or zero if
	// it has not been looked up.
	subdevice    nvgpu.Handle `state:"nosave"`
	subdeviceObj *object      `state:"nosave"`

	// gpuBase is the GPU time last read from the subdevice, and hostBase the
	// host monotonic time it was read at. The timer tells the GPU time from
	// them without an ioctl.
	gpuBase  uint64    `state:"nosave"`
	hostBase time.Time `state:"nosave"`

	// gpuTime holds the parameters of the RM ioctls that gpuTimeLocked reads
	// the GPU time with.
	gpuTime gpuTimeParams `state:"nosave"`
}

// gpuTimeParams are the parameters of the RM ioctls that read the GPU time,
// with the parameters that they point to.
type gpuTimeParams struct {
	// control and getTime are the parameters of
	// NV2080_CTRL_CMD_TIMER_GET_TIME, and control.Params points to getTime.
	control nvgpu.NVOS54_PARAMETERS
	getTime nvgpu.NV2080_CTRL_TIMER_GET_TIME_PARAMS

	// alloc and free are the parameters of the NV_ESC_RM_ALLOC and
	// NV_ESC_RM_FREE that allocate and free a client of nvproxy's own, and
	// alloc.PAllocParms points to device or subdevice.
	alloc     nvgpu.NVOS64_PARAMETERS
	free      nvgpu.NVOS00_PARAMETERS
	device    nvgpu.NV0080_ALLOC_PARAMETERS
	subdevice nvgpu.NV2080_ALLOC_PARAMETERS
}

// Release implements objectImpl.Release. RM frees the waiting releases of a
// semaphore with it, so they never go out.
func (ts *timedSemaphore) Release(ctx context.Context) func() {
	ts.released = true
	ts.client.timedSemaphores--
	ts.nvp.clientsMu.Lock()
	ts.nvp.timedSemaphores--
	ts.nvp.clientsMu.Unlock()
	ts.dropReleasesLocked()
	return nil
}

// flushForSaveLocked sends every waiting release at once, as a flush with no
// maximum flush time does, and stops the timer, so that a checkpoint saves
// the memory with the releases written and no timer writes during the save.
// It keeps whether the semaphore is flushing and the time from which it
// flushes, so that later releases go out as they would have without the save.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) flushForSaveLocked() {
	if len(ts.queue.pending) == 0 {
		return
	}
	now := ts.gpuTimeFromHostLocked()
	flushing, limit := ts.queue.flushing, ts.queue.flushLimit
	due := ts.queue.flush(0, now)
	ts.queue.flushing, ts.queue.flushLimit = flushing, limit
	for _, r := range due {
		ts.client.writeTimedSemaphoreReleaseLocked(ts.device, ts.vaSpace, r, now)
	}
	ts.dropReleasesLocked()
}

// dropReleasesLocked forgets the semaphore's waiting releases and stops its
// timer.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) dropReleasesLocked() {
	ts.queue.pending = nil
	if ts.timer != nil {
		ts.timer.Stop()
	}
}

// isChannelClass returns true if c is a class of channel that a
// GF100_TIMED_SEMAPHORE_SW may be allocated under.
func isChannelClass(c nvgpu.ClassID) bool {
	switch c {
	case nvgpu.TURING_CHANNEL_GPFIFO_A, nvgpu.AMPERE_CHANNEL_GPFIFO_A, nvgpu.HOPPER_CHANNEL_GPFIFO_A, nvgpu.BLACKWELL_CHANNEL_GPFIFO_A, nvgpu.BLACKWELL_CHANNEL_GPFIFO_B:
		return true
	}
	return false
}

// channelDeviceLocked returns the handle of the device that the channel with
// handle h belongs to, directly or through a channel group, and true, or
// false if h is not a channel of the client.
//
// c.objsMu must be locked.
func (c *rootClient) channelDeviceLocked(h nvgpu.Handle) (nvgpu.Handle, bool) {
	ch, ok := c.resources[h]
	if !ok || !isChannelClass(ch.class) {
		return nvgpu.Handle{}, false
	}
	parent, ok := c.resources[ch.parent]
	if ok && parent.class == nvgpu.KEPLER_CHANNEL_GROUP_A {
		parent, ok = c.resources[parent.parent]
	}
	if !ok || parent.class != nvgpu.NV01_DEVICE_0 {
		return nvgpu.Handle{}, false
	}
	return parent.handle, true
}

// newTimedSemaphoreHandleLocked returns a handle that no object of the client
// uses, for a GF100_TIMED_SEMAPHORE_SW allocated with no handle.
//
// c.objsMu must be locked.
func (c *rootClient) newTimedSemaphoreHandleLocked() (nvgpu.Handle, bool) {
	if c.nextTimedSemaphoreHandle < timedSemaphoreHandleBase {
		c.nextTimedSemaphoreHandle = timedSemaphoreHandleBase
	}
	start := c.nextTimedSemaphoreHandle
	for _, r := range [][2]uint64{{uint64(start), 1 << 32}, {timedSemaphoreHandleBase, uint64(start)}} {
		for v := r[0]; v < r[1]; v++ {
			h := nvgpu.Handle{Val: uint32(v)}
			if _, ok := c.resources[h]; !ok {
				c.nextTimedSemaphoreHandle = uint32(v + 1)
				return h, true
			}
		}
	}
	return nvgpu.Handle{}, false
}

// rmAllocTimedSemaphore handles NV_ESC_RM_ALLOC of GF100_TIMED_SEMAPHORE_SW,
// which takes no parameters and must be the child of a channel, without
// asking RM. It copies PRightsRequested as the common allocation path does,
// returning NV_ERR_INVALID_ADDRESS for an unreadable mask.
func rmAllocTimedSemaphore(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	if !fi.fd.dev.isCtlDevice() {
		return 0, linuxerr.EINVAL
	}
	var rightsRequested nvgpu.RS_ACCESS_MASK
	if ioctlParams.PRightsRequested != 0 {
		if _, err := rightsRequested.CopyIn(fi.t, addrFromP64(ioctlParams.PRightsRequested)); err != nil {
			return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, nvgpu.NV_ERR_INVALID_ADDRESS)
		}
	}
	status, err := allocTimedSemaphore(fi.ctx, fi.fd.dev.nvp, fi.fd, ioctlParams)
	if err != nil {
		return 0, err
	}
	ioctlParams.Status = status
	if ioctlParams.PRightsRequested != 0 {
		if _, err := rightsRequested.CopyOut(fi.t, addrFromP64(ioctlParams.PRightsRequested)); err != nil {
			return 0, err
		}
	}
	outIoctlParams := nvgpu.GetRmAllocParamObj(isNVOS64)
	outIoctlParams.FromOS64(*ioctlParams)
	if _, err := outIoctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	return 0, nil
}

// allocTimedSemaphore records a GF100_TIMED_SEMAPHORE_SW that fd allocates by
// ioctlParams, as allocTimedSemaphoreLocked does, and returns the status RM
// would return. It returns EINVAL if fd is not a file of the control device,
// as RM refuses NV_ESC_RM_ALLOC on other files, and NV_ERR_INVALID_CLIENT for
// a client that nvproxy does not know.
func allocTimedSemaphore(ctx context.Context, nvp *nvproxy, fd *frontendFD, ioctlParams *nvgpu.NVOS64_PARAMETERS) (uint32, error) {
	if !fd.dev.isCtlDevice() {
		return 0, linuxerr.EINVAL
	}
	client, unlock := nvp.getClientWithLock(ctx, ioctlParams.HRoot)
	if client == nil {
		return nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	defer unlock()
	return allocTimedSemaphoreLocked(ctx, nvp, fd, client, ioctlParams), nil
}

// allocTimedSemaphoreLocked records a GF100_TIMED_SEMAPHORE_SW that fd
// allocates by ioctlParams in client, setting ioctlParams.HObjectNew if the
// application left it zero for RM to pick, and returns the status RM would
// return, from the checks of
// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocResourceUnderLock() in
// its order. That is NV_ERR_INVALID_CLIENT if fd may not use client,
// NV_ERR_INVALID_OBJECT_PARENT for the client's own handle,
// NV_ERR_OBJECT_NOT_FOUND for a parent that names no object,
// NV_ERR_INVALID_OBJECT_PARENT for a parent that is not a channel,
// NV_ERR_INVALID_OBJECT_HANDLE for a handle in the range RM refuses for every
// client, and NV_ERR_INSERT_DUPLICATE_NAME for a handle in use. A handle in
// the range that RM generates handles from also fails with
// NV_ERR_INVALID_OBJECT_HANDLE, where RM allows it, since RM could later give
// it to an RM object. Past the client's or the sandbox's limit of semaphores,
// it returns NV_ERR_INSUFFICIENT_RESOURCES.
//
// client.objsMu must be locked.
func allocTimedSemaphoreLocked(ctx context.Context, nvp *nvproxy, fd *frontendFD, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS) uint32 {
	if !nvp.fileMayUseClient(fd, client) {
		return nvgpu.NV_ERR_INVALID_CLIENT
	}
	if ioctlParams.HObjectNew == client.handle {
		return nvgpu.NV_ERR_INVALID_OBJECT_PARENT
	}
	if _, ok := client.resources[ioctlParams.HObjectParent]; !ok {
		return nvgpu.NV_ERR_OBJECT_NOT_FOUND
	}
	device, ok := client.channelDeviceLocked(ioctlParams.HObjectParent)
	if !ok {
		return nvgpu.NV_ERR_INVALID_OBJECT_PARENT
	}
	h := ioctlParams.HObjectNew
	if h.Val == nvgpu.NV01_NULL_OBJECT {
		if h, ok = client.newTimedSemaphoreHandleLocked(); !ok {
			return nvgpu.NV_ERR_INSERT_DUPLICATE_NAME
		}
	} else if (h.Val >= rmFirmwareHandleBase && h.Val < rmFirmwareHandleLimit) || (h.Val >= rmHandleBase && h.Val < rmHandleLimit) {
		return nvgpu.NV_ERR_INVALID_OBJECT_HANDLE
	} else if _, ok := client.resources[h]; ok {
		return nvgpu.NV_ERR_INSERT_DUPLICATE_NAME
	}
	if client.timedSemaphores >= maxTimedSemaphoresPerClient {
		return nvgpu.NV_ERR_INSUFFICIENT_RESOURCES
	}
	nvp.clientsMu.Lock()
	full := nvp.timedSemaphores >= maxTimedSemaphores
	if !full {
		nvp.timedSemaphores++
	}
	nvp.clientsMu.Unlock()
	if full {
		return nvgpu.NV_ERR_INSUFFICIENT_RESOURCES
	}
	ts := &timedSemaphore{device: device}
	ts.vaSpace = client.resources[ioctlParams.HObjectParent].vaSpace
	nvp.objAdd(ctx, client, h, ioctlParams.HClass, ts, ioctlParams.HObjectParent)
	client.timedSemaphores++
	ioctlParams.HObjectNew = h
	return nvgpu.NV_OK
}

// usedOnlyByNvproxyLocked returns true if h is the handle of an object that
// exists only in nvproxy, which RM does not know.
//
// c.objsMu must be locked.
func (c *rootClient) usedOnlyByNvproxyLocked(h nvgpu.Handle) bool {
	o, ok := c.resources[h]
	if !ok {
		return false
	}
	_, ok = o.impl.(*timedSemaphore)
	return ok
}

// timedSemaphoreLocked returns the GF100_TIMED_SEMAPHORE_SW with handle h, or
// the status RM returns for a control of the class on h. That is
// NV_ERR_OBJECT_NOT_FOUND for a handle that names no object, from
// src/nvidia/src/libraries/resserv/src/rs_client.c:clientGetResourceRef(),
// and NV_ERR_NOT_SUPPORTED for an object of another class.
//
// c.objsMu must be locked.
func (c *rootClient) timedSemaphoreLocked(h nvgpu.Handle) (*timedSemaphore, uint32) {
	o, ok := c.resources[h]
	if !ok {
		return nil, nvgpu.NV_ERR_OBJECT_NOT_FOUND
	}
	ts, ok := o.impl.(*timedSemaphore)
	if !ok {
		return nil, nvgpu.NV_ERR_NOT_SUPPORTED
	}
	return ts, nvgpu.NV_OK
}

// subdeviceLocked returns the handle of a subdevice of the semaphore's device
// that its client owns, or false if there is none.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) subdeviceLocked() (nvgpu.Handle, bool) {
	if ts.subdeviceObj != nil && ts.client.resources[ts.subdevice] == ts.subdeviceObj {
		return ts.subdevice, true
	}
	ts.subdeviceObj = nil
	for h, o := range ts.client.resources {
		if o.class == nvgpu.NV20_SUBDEVICE_0 && o.parent == ts.device {
			ts.subdevice, ts.subdeviceObj = h, o
			return h, true
		}
	}
	return nvgpu.Handle{}, false
}

// deviceInstanceLocked returns the instance that the semaphore's device was
// allocated with, NV0080_ALLOC_PARAMETERS.deviceId, and true, or false if
// nvproxy did not capture the device's allocation. A device allocated without
// parameters has instance 0, as
// src/nvidia/src/kernel/gpu/device.c:deviceConstruct_IMPL() treats it.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) deviceInstanceLocked() (uint32, bool) {
	o, ok := ts.client.resources[ts.device]
	if !ok {
		return 0, false
	}
	d, ok := o.impl.(*rmAllocObject)
	if !ok {
		return 0, false
	}
	var params nvgpu.NV0080_ALLOC_PARAMETERS
	switch n := len(d.params.allocParams); {
	case n == 0:
	case n < params.SizeBytes():
		return 0, false
	default:
		params.UnmarshalBytes(d.params.allocParams)
	}
	return params.DeviceID, true
}

// gpuTimeLocked reads the GPU time of the semaphore's device through hostFD,
// with NV2080_CTRL_CMD_TIMER_GET_TIME, which reads the same timer as RM's
// NV9074_CTRL_CMD_GET_TIME. RM's tsemaCtrlCmdGetTime_IMPL() reads the timer
// directly and needs no subdevice, so if the client owns no subdevice of
// the device, gpuTimeLocked reads it through a client of its own. It
// returns RM's status, and NV_ERR_INVALID_STATE if neither works because
// nvproxy did not capture the device's instance.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) gpuTimeLocked(hostFD int32) (uint64, uint32, error) {
	var (
		now    uint64
		status uint32
		err    error
	)
	if sub, ok := ts.subdeviceLocked(); ok {
		now, status, err = timerGetTime(hostFD, ts.client.handle, sub, &ts.gpuTime)
	} else if inst, ok := ts.deviceInstanceLocked(); ok {
		now, status, err = timerGetTimeOnNewClient(hostFD, inst, &ts.gpuTime)
	} else {
		return 0, nvgpu.NV_ERR_INVALID_STATE, nil
	}
	if err == nil && status == nvgpu.NV_OK {
		ts.gpuBase = now
		ts.hostBase = time.Now()
	}
	return now, status, err
}

// gpuTimeFromHostLocked returns the GPU time, told from the last read and the
// host monotonic time since. The two clocks can drift apart over the at most
// maxTimedSemaphoreWaitNS that a release waits, which moves the release's
// write by as much as the drift, as a late timer would.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) gpuTimeFromHostLocked() uint64 {
	return ts.gpuBase + uint64(time.Since(ts.hostBase))
}

// sendLocked writes due releases at GPU time now, in order, and arms the
// timer for the release at the head of the list, if any.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) sendLocked(due []dueTimedSemaphoreRelease, now uint64) {
	for _, r := range due {
		ts.client.writeTimedSemaphoreReleaseLocked(ts.device, ts.vaSpace, r, now)
	}
	if len(ts.queue.pending) == 0 {
		return
	}
	d := time.Duration(0)
	if wait := ts.queue.pending[0].wait; wait > now {
		d = time.Duration(wait - now)
	}
	if ts.timer == nil {
		ts.timer = time.AfterFunc(d, ts.timerFired)
	} else {
		ts.timer.Reset(d)
	}
}

// timerFired writes the releases that have come due.
func (ts *timedSemaphore) timerFired() {
	ts.client.objsMu.Lock()
	defer ts.client.objsMu.Unlock()
	// Write nothing once the semaphore or its client is released. Closing the
	// file that allocated the client marks it released under objsMu before
	// its host file closes, so RM frees the client no sooner.
	if ts.released || ts.client.released {
		return
	}
	now := ts.gpuTimeFromHostLocked()
	ts.sendLocked(ts.queue.popDue(now), now)
}

// writeTimedSemaphoreReleaseLocked writes release r at GPU time now as RM's
// tsemaRelease_KERNEL() does, the semaphore's timestamp and then its value,
// then the notifier's timestamp and then its status, through the CPU mapping
// of the memory that device maps at the GPU address in VA space vaSpace with
// NVOS46_FLAGS_KERNEL_MAPPING_ENABLE. RM writes each through its kernel
// mapping of that memory. Like RM, it writes nothing for a structure that no
// complete DMA mapping with a kernel mapping covers. It also writes nothing
// for a structure whose kernel mapping is read-only, or whose CPU mapping the
// application dropped after the release was admitted.
//
// c.objsMu must be locked.
func (c *rootClient) writeTimedSemaphoreReleaseLocked(device, vaSpace nvgpu.Handle, r dueTimedSemaphoreRelease, now uint64) {
	// semaphoreFillGPUVATimestamp()
	if t := c.kernelMappedLocked(device, vaSpace, r.semaphoreGPUVA, nvGPUSemaphoreSize); t.complete && t.mf != nil && !t.readOnly {
		t.mf.storeUint32s(t.off, []uint32Store{
			{8, uint32(now)},
			{12, uint32(now >> 32)},
			{0, r.value},
		})
	}
	// notifyFillNOTIFICATION()
	if t := c.kernelMappedLocked(device, vaSpace, r.notifierGPUVA, notificationSize); t.complete && t.mf != nil && !t.readOnly {
		t.mf.storeUint32s(t.off, []uint32Store{
			{8, 0},
			{4, uint32(now >> 32)},
			{0, uint32(now)},
			{12, uint32(r.status) << 16},
		})
	}
}

// uint32Store is one 32-bit store at an offset.
type uint32Store struct {
	off   uint64
	value uint32
}

// releaseTargetAttemptStatusLocked checks one target of release r at GPU time
// now and returns its address and status. It returns NV_OK if nvproxy can write
// the target wherever RM would, or if no kernel mapping covers it. Otherwise
// it returns the status for the first condition that refuses the target.
//
//   - NV_ERR_INVALID_ADDRESS if an immediate release has no DMA mapping at the
//     starting address, or the mapping does not cover the complete structure.
//   - NV_ERR_INSUFFICIENT_PERMISSIONS if an immediate release targets a
//     read-only DMA mapping, or a queued release targets a read-only kernel
//     mapping. The DMA access check precedes the bounds and kernel-address
//     checks for an immediate release.
//   - NV_ERR_NOT_SUPPORTED if memory that RM would write through its own
//     kernel mapping has no writable application mapping, or if the target is
//     not 4-byte aligned.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) releaseTargetAttemptStatusLocked(r timedSemaphoreRelease, gpuVA, size, now uint64) (uint64, uint32) {
	t := ts.client.kernelMappedLocked(ts.device, ts.vaSpace, gpuVA, size)
	_, immediate := ts.queue.releaseStatus(r.wait, now)
	immediate = immediate && len(ts.queue.pending) == 0
	switch {
	case !t.dmaMapped && immediate:
		// RM fails a release that goes out at once with
		// NV_ERR_INVALID_ADDRESS if no DMA mapping holds the whole
		// structure, in
		// src/nvidia/src/kernel/gpu/mem_mgr/method_notification.c:semaphoreFillGPUVATimestamp()
		// and notifyFillNotifierGPUVATimestamp().
		return gpuVA, nvgpu.NV_ERR_INVALID_ADDRESS
	case t.dmaMapped && t.readOnly && (t.kernelMapped || immediate):
		// RM checks DMA access before the bounds and KernelVAddr checks.
		return gpuVA, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	case !t.complete && immediate:
		return gpuVA, nvgpu.NV_ERR_INVALID_ADDRESS
	case !t.kernelMapped:
		// RM writes nothing when a DMA mapping has no kernel mapping. A
		// release that queues does not perform an immediate lookup.
	case t.mf == nil || t.off%4 != 0:
		return gpuVA, nvgpu.NV_ERR_NOT_SUPPORTED
	}
	return 0, nvgpu.NV_OK
}

// releaseTargetStatusLocked returns the first target error for release r at
// GPU time now.
//
// ts.client.objsMu must be locked.
func (ts *timedSemaphore) releaseTargetStatusLocked(r timedSemaphoreRelease, now uint64) (uint64, uint32) {
	for _, s := range []struct {
		gpuVA uint64
		size  uint64
	}{
		{r.semaphoreGPUVA, nvGPUSemaphoreSize},
		{r.notifierGPUVA, notificationSize},
	} {
		if target, status := ts.releaseTargetAttemptStatusLocked(r, s.gpuVA, s.size, now); status != nvgpu.NV_OK {
			return target, status
		}
	}
	return 0, nvgpu.NV_OK
}

// runTimedSemaphoreControl runs f, with the client's objsMu locked, on the
// GF100_TIMED_SEMAPHORE_SW that ioctlParams names for a control by fd, and
// returns f's status and error. Without running f, it returns EINVAL if fd is
// not a file of the control device, as RM refuses NV_ESC_RM_CONTROL on other
// files, NV_ERR_INVALID_CLIENT for a client that nvproxy does not know or
// that fd may not use, and the status of timedSemaphoreLocked for a handle
// that names no semaphore.
func runTimedSemaphoreControl(ctx context.Context, nvp *nvproxy, fd *frontendFD, ioctlParams *nvgpu.NVOS54_PARAMETERS, f func(ts *timedSemaphore) (uint32, error)) (uint32, error) {
	if !fd.dev.isCtlDevice() {
		return 0, linuxerr.EINVAL
	}
	client, unlock := nvp.getClientWithLock(ctx, ioctlParams.HClient)
	if client == nil {
		return nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	defer unlock()
	if !nvp.fileMayUseClient(fd, client) {
		return nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	ts, status := client.timedSemaphoreLocked(ioctlParams.HObject)
	if ts == nil {
		return status, nil
	}
	return f(ts)
}

// timedSemaphoreControl runs control f on the GF100_TIMED_SEMAPHORE_SW named
// by ioctlParams with its client's objsMu locked, and copies the status and
// ctrlParams out to the application after unlocking.
func timedSemaphoreControl[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS, f func(ts *timedSemaphore, ctrlParams PtrParams) (uint32, error)) (uintptr, error) {
	if !fi.fd.dev.isCtlDevice() {
		return 0, linuxerr.EINVAL
	}
	var ctrlParamsValue Params
	ctrlParams := PtrParams(&ctrlParamsValue)
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	status, err := runTimedSemaphoreControl(fi.ctx, fi.fd.dev.nvp, fi.fd, ioctlParams, func(ts *timedSemaphore) (uint32, error) {
		return f(ts, ctrlParams)
	})
	if err != nil {
		return 0, err
	}
	if status != nvgpu.NV_OK {
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	ioctlParams.Status = nvgpu.NV_OK
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	return 0, nil
}

// ctrlTimedSemaphoreGetTime handles NV9074_CTRL_CMD_GET_TIME.
func ctrlTimedSemaphoreGetTime(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	return timedSemaphoreControl(fi, ioctlParams, func(ts *timedSemaphore, p *nvgpu.NV9074_CTRL_CMD_GET_TIME_PARAMS) (uint32, error) {
		now, status, err := ts.gpuTimeLocked(fi.fd.hostFD)
		p.CurrentTime = now
		return status, err
	})
}

// ctrlTimedSemaphoreFlush handles NV9074_CTRL_CMD_FLUSH.
func ctrlTimedSemaphoreFlush(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	return timedSemaphoreControl(fi, ioctlParams, func(ts *timedSemaphore, p *nvgpu.NV9074_CTRL_CMD_FLUSH_PARAMS) (uint32, error) {
		return flushTimedSemaphoreLocked(ts, fi.fd.hostFD, p)
	})
}

// flushTimedSemaphoreLocked applies NV9074_CTRL_CMD_FLUSH with parameters p
// to ts and returns its status and error. A flush with isFlushing clear stops
// flushing and returns NV_OK without reading the GPU time, as
// tsemaCtrlCmdFlush_IMPL() leaves the timer alone then. Otherwise it reads the
// GPU time through hostFD, returning the status and error of gpuTimeLocked if
// that fails, and sends the releases that go out.
//
// ts.client.objsMu must be locked.
func flushTimedSemaphoreLocked(ts *timedSemaphore, hostFD int32, p *nvgpu.NV9074_CTRL_CMD_FLUSH_PARAMS) (uint32, error) {
	if p.IsFlushing == 0 {
		ts.queue.stopFlushing()
		return nvgpu.NV_OK, nil
	}
	now, status, err := ts.gpuTimeLocked(hostFD)
	if err != nil || status != nvgpu.NV_OK {
		return status, err
	}
	ts.sendLocked(ts.queue.flush(p.MaxFlushTime, now), now)
	return nvgpu.NV_OK, nil
}

// ctrlTimedSemaphoreRelease handles NV9074_CTRL_CMD_RELEASE.
func ctrlTimedSemaphoreRelease(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	return timedSemaphoreControl(fi, ioctlParams, func(ts *timedSemaphore, p *nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS) (uint32, error) {
		now, status, err := ts.gpuTimeLocked(fi.fd.hostFD)
		if err != nil || status != nvgpu.NV_OK {
			return status, err
		}
		return releaseTimedSemaphoreLocked(fi.ctx, ts, p, now), nil
	})
}

// releaseTimedSemaphoreLocked applies NV9074_CTRL_CMD_RELEASE with parameters
// p to ts at GPU time now, and returns its status. It fails a release that
// releaseTargetStatusLocked refuses with that status, and one that
// timedSemaphoreQueue.release refuses with NV_ERR_INVALID_ARGUMENT, before it
// waits. An immediate release attempts both target writes independently and
// returns the first target error after both attempts. Unlike RM, which signals
// the semaphore's events for a release with
// the notify flag, it signals nothing, since RM refuses an event whose
// hSrcResource is a semaphore that RM does not have with
// NV_ERR_INVALID_OBJECT, so no such event exists.
//
// ts.client.objsMu must be locked.
func releaseTimedSemaphoreLocked(ctx context.Context, ts *timedSemaphore, p *nvgpu.NV9074_CTRL_CMD_RELEASE_PARAMS, now uint64) uint32 {
	r := timedSemaphoreRelease{
		notifierGPUVA:  p.NotifierGPUVA,
		semaphoreGPUVA: p.SemaphoreGPUVA,
		wait:           p.WaitTimestamp,
		value:          p.ReleaseValue,
	}
	immediate := len(ts.queue.pending) == 0
	if immediate {
		_, immediate = ts.queue.releaseStatus(r.wait, now)
	}
	if immediate {
		_, semaphoreStatus := ts.releaseTargetAttemptStatusLocked(r, r.semaphoreGPUVA, nvGPUSemaphoreSize, now)
		_, notifierStatus := ts.releaseTargetAttemptStatusLocked(r, r.notifierGPUVA, notificationSize, now)
		if semaphoreStatus != nvgpu.NV_OK || notifierStatus != nvgpu.NV_OK {
			completionStatus, _ := ts.queue.releaseStatus(r.wait, now)
			ts.client.writeTimedSemaphoreReleaseLocked(ts.device, ts.vaSpace, dueTimedSemaphoreRelease{timedSemaphoreRelease: r, status: completionStatus}, now)
			gpuVA, status := r.semaphoreGPUVA, semaphoreStatus
			if status == nvgpu.NV_OK {
				gpuVA, status = r.notifierGPUVA, notifierStatus
			}
			if refusedReleaseLimit.Allow() {
				ctx.Warningf("nvproxy: refused GF100_TIMED_SEMAPHORE_SW release to kernel-mapped GPU address %#x with status %#x", gpuVA, status)
			}
			return status
		}
	} else if gpuVA, status := ts.releaseTargetStatusLocked(r, now); status != nvgpu.NV_OK {
		if refusedReleaseLimit.Allow() {
			ctx.Warningf("nvproxy: refused GF100_TIMED_SEMAPHORE_SW release to kernel-mapped GPU address %#x with status %#x", gpuVA, status)
		}
		return status
	}
	due, ok := ts.queue.release(r, now)
	ts.sendLocked(due, now)
	if !ok {
		if log.IsLogging(log.Debug) {
			ctx.Debugf("nvproxy: refused timed semaphore release waiting until %d at GPU time %d with %d waiting", p.WaitTimestamp, now, len(ts.queue.pending))
		}
		return nvgpu.NV_ERR_INVALID_ARGUMENT
	}
	return nvgpu.NV_OK
}
