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
	"bytes"
	"fmt"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// testFiller is the byte that newTestIoctl fills the application page with.
const testFiller = 0xa5

// testUnmappedAddr is an address that is never mapped in a task's memory.
const testUnmappedAddr = hostarch.MinPageSize

// testTask is a task of a test kernel with a read-write page and a read-only
// page of its memory. The tests of this package share one testTask so that
// their cases do not each boot a kernel, and so must not run in parallel.
type testTask struct {
	task         *kernel.Task
	page         hostarch.Addr
	readOnlyPage hostarch.Addr
}

var (
	sharedTestTaskOnce sync.Once
	sharedTestTask     testTask
	sharedTestTaskErr  error
)

// bootTestTask boots a test kernel and returns a task of it.
func bootTestTask() (testTask, error) {
	k, err := testutil.Boot()
	if err != nil {
		return testTask{}, fmt.Errorf("boot kernel: %w", err)
	}
	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		return testTask{}, fmt.Errorf("create mount namespace: %w", err)
	}
	root := mntns.Root(ctx)
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(ctx, "nvproxy", tg, mntns, root, root)
	if err != nil {
		return testTask{}, fmt.Errorf("create task: %w", err)
	}
	if _, err := task.MemoryManager().SetMmapLayout(task.Arch(), tg.Limits()); err != nil {
		return testTask{}, fmt.Errorf("set mmap layout: %w", err)
	}
	pages, err := task.MemoryManager().MMap(ctx, memmap.MMapOpts{
		Length:   2 * uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		return testTask{}, fmt.Errorf("mmap: %w", err)
	}
	readOnlyPage := pages + hostarch.Addr(hostarch.PageSize)
	if _, err := task.CopyOutBytes(readOnlyPage, bytes.Repeat([]byte{testFiller}, int(hostarch.PageSize))); err != nil {
		return testTask{}, fmt.Errorf("fill read-only page: %w", err)
	}
	if err := task.MemoryManager().MProtect(readOnlyPage, uint64(hostarch.PageSize), hostarch.Read, false); err != nil {
		return testTask{}, fmt.Errorf("mprotect: %w", err)
	}
	return testTask{task: task, page: pages, readOnlyPage: readOnlyPage}, nil
}

// newTestIoctl returns the state of a frontend ioctl made by the shared test
// task on an nvproxy that has no clients. The parameters are at the start of
// the task's read-write page, which is filled with testFiller. It skips the
// test in race builds, where kernel.Task methods must run on the task
// goroutine, and the test kernel does not start one.
func newTestIoctl(t *testing.T) *frontendIoctlState {
	t.Helper()
	if sync.RaceEnabled {
		t.Skip("kernel.Task methods must run on the task goroutine in race builds, and the test kernel does not start one")
	}
	sharedTestTaskOnce.Do(func() {
		sharedTestTask, sharedTestTaskErr = bootTestTask()
	})
	if sharedTestTaskErr != nil {
		t.Fatalf("bootTestTask failed: %v", sharedTestTaskErr)
	}
	task := sharedTestTask.task
	if _, err := task.CopyOutBytes(sharedTestTask.page, bytes.Repeat([]byte{testFiller}, int(hostarch.PageSize))); err != nil {
		t.Fatalf("CopyOutBytes failed: %v", err)
	}
	return &frontendIoctlState{
		fd:              &frontendFD{dev: &frontendDevice{nvp: &nvproxy{}}},
		ctx:             task,
		t:               task,
		ioctlParamsAddr: sharedTestTask.page,
	}
}

// vidHeapAllocFields are the fields of the parameters of an NVOS32 allocation
// function that nvproxy reads or writes.
type vidHeapAllocFields struct {
	hMemory *nvgpu.Handle
	flags   *uint32
	attr    *uint32
	address *nvgpu.P64
}

// vidHeapAllocFunction is an NVOS32 allocation function whose parameters hold
// an address.
type vidHeapAllocFunction struct {
	name     string
	function uint32
	// fields returns the fields of the function's parameters in params.Data.
	fields func(params *nvgpu.NVOS32_PARAMETERS) vidHeapAllocFields
}

// vidHeapAllocFunctions are the NVOS32 allocation functions whose parameters
// hold an address.
var vidHeapAllocFunctions = []vidHeapAllocFunction{
	{"ALLOC_SIZE", nvgpu.NVOS32_FUNCTION_ALLOC_SIZE, func(params *nvgpu.NVOS32_PARAMETERS) vidHeapAllocFields {
		p := (*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&params.Data))
		return vidHeapAllocFields{hMemory: &p.HMemory, flags: &p.Flags, attr: &p.Attr, address: &p.Address}
	}},
	{"ALLOC_TILED_PITCH_HEIGHT", nvgpu.NVOS32_FUNCTION_ALLOC_TILED_PITCH_HEIGHT, func(params *nvgpu.NVOS32_PARAMETERS) vidHeapAllocFields {
		p := (*nvgpu.NVOS32AllocTiledPitchHeight)(unsafe.Pointer(&params.Data))
		return vidHeapAllocFields{hMemory: &p.HMemory, flags: &p.Flags, attr: &p.Attr, address: &p.Address}
	}},
}

// testApplicationAddresses are values of the address in an NVOS32 allocation
// request, by what they point to in the task of newTestIoctl.
var testApplicationAddresses = []struct {
	name    string
	address func(fi *frontendIoctlState) nvgpu.P64
	// filled is true if the 8 bytes at address hold testFiller.
	filled bool
}{
	{"null", func(*frontendIoctlState) nvgpu.P64 { return 0 }, false},
	{"writable", func(fi *frontendIoctlState) nvgpu.P64 {
		return nvgpu.P64(uint64(fi.ioctlParamsAddr) + uint64(nvgpu.SizeofNVOS32Parameters))
	}, true},
	{"read-only", func(*frontendIoctlState) nvgpu.P64 { return nvgpu.P64(sharedTestTask.readOnlyPage) }, true},
	{"unmapped", func(*frontendIoctlState) nvgpu.P64 { return testUnmappedAddr }, false},
}

// checkPointeeUnchanged checks that the 8 bytes at address in fi's task still
// hold testFiller.
func checkPointeeUnchanged(t *testing.T, fi *frontendIoctlState, address nvgpu.P64) {
	t.Helper()
	pointee := make([]byte, 8)
	if _, err := fi.t.CopyInBytes(addrFromP64(address), pointee); err != nil {
		t.Fatalf("CopyInBytes failed: %v", err)
	}
	if want := bytes.Repeat([]byte{testFiller}, len(pointee)); !bytes.Equal(pointee, want) {
		t.Errorf("bytes at Address = %#x, want them unchanged (%#x)", pointee, want)
	}
}

// TestVidHeapControlAllocInvalidClientCopiesOutApplicationAddress checks that
// NV_ESC_RM_VID_HEAP_CONTROL allocation functions with an unknown client copy
// out the application's Address unchanged with NV_ERR_INVALID_CLIENT, whatever
// memory Address points to, and leave that memory unchanged.
func TestVidHeapControlAllocInvalidClientCopiesOutApplicationAddress(t *testing.T) {
	for _, fn := range vidHeapAllocFunctions {
		for _, addr := range testApplicationAddresses {
			t.Run(fn.name+" with "+addr.name+" address", func(t *testing.T) {
				fi := newTestIoctl(t)
				fi.fd.dev.nvp.capsEnabled = nvconf.CapCompute | nvconf.CapDisplay
				var params nvgpu.NVOS32_PARAMETERS
				fi.nr = nvgpu.NV_ESC_RM_VID_HEAP_CONTROL
				fi.ioctlParamsSize = uint32(params.SizeBytes())
				params.HRoot = nvgpu.Handle{Val: 0xc1d00001}
				params.Function = fn.function
				appAddress := addr.address(fi)
				*fn.fields(&params).address = appAddress
				if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
					t.Fatalf("CopyOut failed: %v", err)
				}
				if _, err := rmVidHeapControl(fi); err != nil {
					t.Fatalf("rmVidHeapControl failed: %v", err)
				}

				var got nvgpu.NVOS32_PARAMETERS
				if _, err := got.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
					t.Fatalf("CopyIn failed: %v", err)
				}
				if got.Status != nvgpu.NV_ERR_INVALID_CLIENT {
					t.Errorf("Status = %#x, want NV_ERR_INVALID_CLIENT (%#x)", got.Status, nvgpu.NV_ERR_INVALID_CLIENT)
				}
				if gotAddress := *fn.fields(&got).address; gotAddress != appAddress {
					t.Errorf("Address = %#x, want the application's %#x", gotAddress, appAddress)
				}
				if addr.filled {
					checkPointeeUnchanged(t, fi, appAddress)
				}
			})
		}
	}
}

// Handles of the client and device that addTestClient registers, of the
// memory that the tests allocate under the device, and of a VA space that
// tests of virtual memory register under the device.
var (
	testClientHandle  = nvgpu.Handle{Val: 0xc1d00001}
	testDeviceHandle  = nvgpu.Handle{Val: 0xcaf00001}
	testMemoryHandle  = nvgpu.Handle{Val: 0xcaf00002}
	testVASpaceHandle = nvgpu.Handle{Val: 0xcaf00003}
)

// addTestClient registers in fi's nvproxy a client with handle
// testClientHandle that holds a device with handle testDeviceHandle, and
// returns the client.
func addTestClient(fi *frontendIoctlState) *rootClient {
	nvp := fi.fd.dev.nvp
	client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
	nvp.objAdd(fi.ctx, client, testClientHandle, nvgpu.NV01_ROOT_CLIENT, client, nvgpu.Handle{})
	nvp.objAdd(fi.ctx, client, testDeviceHandle, nvgpu.NV01_DEVICE_0, &miscObject{}, testClientHandle)
	nvp.clients = map[nvgpu.Handle]*rootClient{testClientHandle: client}
	return client
}

// callWithFakeHostDriver replaces the shared NVOS32 allocation host call with
// a synchronous call to serve, calls f and restores the host call. serve may
// change the ioctl's parameters.
func callWithFakeHostDriver(t *testing.T, serve func(params *nvgpu.NVOS32_PARAMETERS), f func()) {
	t.Helper()
	origHostInvoke := rmVidHeapControlAllocHostInvoke
	rmVidHeapControlAllocHostInvoke = func(_ *frontendIoctlState, params *nvgpu.NVOS32_PARAMETERS) (uintptr, error) {
		serve(params)
		return 0, nil
	}
	defer func() {
		rmVidHeapControlAllocHostInvoke = origHostInvoke
	}()
	f()
}

// fakeRMVidHeapAlloc returns a fake host driver that completes an fn
// allocation as RM does when it succeeds. It appends the parameters of each
// call to received, then sets the status to NV_OK, hMemory to
// testMemoryHandle, the address to NULL and attr to rmAttr. RM returns the
// requested hMemory, or the handle that it generates for a request whose
// hMemory is 0.
func fakeRMVidHeapAlloc(fn vidHeapAllocFunction, received *[]nvgpu.NVOS32_PARAMETERS, rmAttr uint32) func(params *nvgpu.NVOS32_PARAMETERS) {
	return func(params *nvgpu.NVOS32_PARAMETERS) {
		*received = append(*received, *params)
		params.Status = nvgpu.NV_OK
		fields := fn.fields(params)
		*fields.hMemory = testMemoryHandle
		*fields.address = 0
		*fields.attr = rmAttr
	}
}

// newVidHeapAllocRequest sets fi up for an NV_ESC_RM_VID_HEAP_CONTROL ioctl,
// and returns an fn request from the client testClientHandle for memory with
// handle testMemoryHandle under the device testDeviceHandle.
func newVidHeapAllocRequest(fi *frontendIoctlState, fn vidHeapAllocFunction) nvgpu.NVOS32_PARAMETERS {
	fi.nr = nvgpu.NV_ESC_RM_VID_HEAP_CONTROL
	fi.ioctlParamsSize = nvgpu.SizeofNVOS32Parameters
	params := nvgpu.NVOS32_PARAMETERS{
		HRoot:         testClientHandle,
		HObjectParent: testDeviceHandle,
		Function:      fn.function,
	}
	*fn.fields(&params).hMemory = testMemoryHandle
	return params
}

// TestVidHeapControlAllocPassesHostNullAddress checks that NVOS32 allocation
// functions pass the host driver a NULL address in place of the application's,
// succeed whatever memory the application's address points to and leave that
// memory unchanged, and copy out the address that the driver returns.
func TestVidHeapControlAllocPassesHostNullAddress(t *testing.T) {
	for _, fn := range vidHeapAllocFunctions {
		for _, addr := range testApplicationAddresses {
			t.Run(fn.name+" with "+addr.name+" address", func(t *testing.T) {
				fi := newTestIoctl(t)
				fi.fd.dev.nvp.capsEnabled = nvconf.CapCompute | nvconf.CapDisplay
				addTestClient(fi)
				params := newVidHeapAllocRequest(fi, fn)
				appAddress := addr.address(fi)
				*fn.fields(&params).address = appAddress
				if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
					t.Fatalf("CopyOut failed: %v", err)
				}
				var received []nvgpu.NVOS32_PARAMETERS
				var err error
				callWithFakeHostDriver(t, fakeRMVidHeapAlloc(fn, &received, 0), func() {
					_, err = rmVidHeapControl(fi)
				})
				if err != nil {
					t.Fatalf("rmVidHeapControl failed: %v", err)
				}
				if len(received) == 0 {
					t.Fatal("the host driver received no ioctl")
				}
				if hostAddress := *fn.fields(&received[0]).address; hostAddress != 0 {
					t.Errorf("the host driver received Address %#x, want NULL", hostAddress)
				}

				var got nvgpu.NVOS32_PARAMETERS
				if _, err := got.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
					t.Fatalf("CopyIn failed: %v", err)
				}
				if got.Status != nvgpu.NV_OK {
					t.Errorf("Status = %#x, want NV_OK", got.Status)
				}
				if gotAddress := *fn.fields(&got).address; gotAddress != 0 {
					t.Errorf("Address = %#x, want the driver's NULL", gotAddress)
				}
				if addr.filled {
					checkPointeeUnchanged(t, fi, appAddress)
				}
			})
		}
	}
}

// testAttrLocationAny is NVOS32_ATTR_LOCATION_ANY in attr.
const testAttrLocationAny = 3 << nvgpu.NVOS32_ATTR_LOCATION_SHIFT

// TestVidHeapControlAllocRecordsRequestedClass checks that a successful NVOS32
// allocation records the memory, under its parent, with the class that RM
// picks from the requested flags and attr, whatever attr RM copies back.
func TestVidHeapControlAllocRecordsRequestedClass(t *testing.T) {
	vidmem := uint32(nvgpu.NVOS32_ATTR_LOCATION_VIDMEM << nvgpu.NVOS32_ATTR_LOCATION_SHIFT)
	for _, fn := range vidHeapAllocFunctions {
		for _, tc := range []struct {
			name  string
			flags uint32
			attr  uint32
			// rmAttr is the attr that RM copies back.
			rmAttr uint32
			want   nvgpu.ClassID
		}{
			{"vidmem", 0, vidmem, vidmem, nvgpu.NV01_MEMORY_LOCAL_USER},
			{"any location placed in vidmem", 0, testAttrLocationAny, vidmem, nvgpu.NV01_MEMORY_SYSTEM},
			{"virtual", nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL, vidmem, vidmem, nvgpu.NV50_MEMORY_VIRTUAL},
		} {
			t.Run(fn.name+" "+tc.name, func(t *testing.T) {
				fi := newTestIoctl(t)
				fi.fd.dev.nvp.capsEnabled = nvconf.CapCompute | nvconf.CapDisplay
				client := addTestClient(fi)
				params := newVidHeapAllocRequest(fi, fn)
				fields := fn.fields(&params)
				*fields.flags = tc.flags
				*fields.attr = tc.attr
				if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
					t.Fatalf("CopyOut failed: %v", err)
				}
				var received []nvgpu.NVOS32_PARAMETERS
				var err error
				callWithFakeHostDriver(t, fakeRMVidHeapAlloc(fn, &received, tc.rmAttr), func() {
					_, err = rmVidHeapControl(fi)
				})
				if err != nil {
					t.Fatalf("rmVidHeapControl failed: %v", err)
				}

				memory, ok := client.resources[testMemoryHandle]
				if !ok {
					t.Fatalf("no object recorded for the memory %v", testMemoryHandle)
				}
				if memory.class != tc.want {
					t.Errorf("class = %v, want %v", memory.class, tc.want)
				}
				if memory.parent != testDeviceHandle {
					t.Errorf("parent = %v, want the device %v", memory.parent, testDeviceHandle)
				}
			})
		}
	}
}

// TestVidHeapControlAllocRecordsReturnedHandle checks that a successful NVOS32
// allocation records the memory under the hMemory that RM returns, which RM
// generates when the request's hMemory is 0.
func TestVidHeapControlAllocRecordsReturnedHandle(t *testing.T) {
	for _, fn := range vidHeapAllocFunctions {
		for _, tc := range []struct {
			name    string
			hMemory nvgpu.Handle
		}{
			{"requested handle", testMemoryHandle},
			{"handle generated by RM", nvgpu.Handle{}},
		} {
			t.Run(fn.name+" "+tc.name, func(t *testing.T) {
				fi := newTestIoctl(t)
				fi.fd.dev.nvp.capsEnabled = nvconf.CapCompute | nvconf.CapDisplay
				client := addTestClient(fi)
				params := newVidHeapAllocRequest(fi, fn)
				*fn.fields(&params).hMemory = tc.hMemory
				if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
					t.Fatalf("CopyOut failed: %v", err)
				}
				var received []nvgpu.NVOS32_PARAMETERS
				var err error
				callWithFakeHostDriver(t, fakeRMVidHeapAlloc(fn, &received, 0), func() {
					_, err = rmVidHeapControl(fi)
				})
				if err != nil {
					t.Fatalf("rmVidHeapControl failed: %v", err)
				}

				if _, ok := client.resources[testMemoryHandle]; !ok {
					t.Errorf("no object recorded for the memory %v that RM returned", testMemoryHandle)
				}
			})
		}
	}
}

// TestVidHeapControlAllocVirtualFreedWithVASpace checks that freeing the VA
// space named by a successful NVOS32 allocation of virtual memory also frees
// the memory, since RM makes the memory depend on the VA space.
func TestVidHeapControlAllocVirtualFreedWithVASpace(t *testing.T) {
	for _, fn := range vidHeapAllocFunctions {
		t.Run(fn.name, func(t *testing.T) {
			fi := newTestIoctl(t)
			fi.fd.dev.nvp.capsEnabled = nvconf.CapCompute | nvconf.CapDisplay
			client := addTestClient(fi)
			nvp := fi.fd.dev.nvp
			nvp.objAdd(fi.ctx, client, testVASpaceHandle, nvgpu.FERMI_VASPACE_A, &miscObject{}, testDeviceHandle)
			params := newVidHeapAllocRequest(fi, fn)
			params.HVASpace = testVASpaceHandle
			*fn.fields(&params).flags = nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL
			if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
				t.Fatalf("CopyOut failed: %v", err)
			}
			var received []nvgpu.NVOS32_PARAMETERS
			var err error
			callWithFakeHostDriver(t, fakeRMVidHeapAlloc(fn, &received, 0), func() {
				_, err = rmVidHeapControl(fi)
			})
			if err != nil {
				t.Fatalf("rmVidHeapControl failed: %v", err)
			}
			if _, ok := client.resources[testMemoryHandle]; !ok {
				t.Fatalf("no object recorded for the memory %v", testMemoryHandle)
			}

			lockedClient, unlock := nvp.getClientWithLock(fi.ctx, testClientHandle)
			if lockedClient == nil {
				t.Fatalf("getClientWithLock(%v) found no client", testClientHandle)
			}
			nvp.objFree(fi.ctx, lockedClient, testVASpaceHandle)
			unlock()
			if _, ok := client.resources[testMemoryHandle]; ok {
				t.Errorf("the memory %v is still recorded after its VA space %v was freed", testMemoryHandle, testVASpaceHandle)
			}
		})
	}
}
