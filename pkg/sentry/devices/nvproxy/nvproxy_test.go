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
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

func TestInit(t *testing.T) {
	// Test that initializing all driverABI works (does not panic or anything).
	Init()
	for _, abi := range abis {
		abi.cons()
	}
}

// TestAllSupportedHashesPresent tests that all the supported versions in nvproxy have hash entries
// in this tool's map. If you're here because of failures run:
// `make sudo TARGETS=//tools/gpu:main ARGS="validate_checksum"`and fix mismatches.
func TestAllSupportedHashesPresent(t *testing.T) {
	Init()
	for version, abi := range abis {
		if !abi.supported {
			continue
		}
		if abi.checksums.X86_64 == "" || abi.checksums.ARM64 == "" {
			t.Errorf("unexpected empty value for driver %q", version.String())
		}
	}
}

func TestPublicInstallerUnavailable(t *testing.T) {
	digest := strings.Repeat("a", 64)
	public := NewChecksums(digest, digest)
	noPublicAMD := public
	noPublicAMD.NoPublicX86_64Installer = true
	noPublicARM := public
	noPublicARM.NoPublicARM64Installer = true
	emptyAMD := noPublicAMD
	emptyAMD.X86_64 = ""
	emptyARM := noPublicARM
	emptyARM.ARM64 = ""
	for _, test := range []struct {
		name        string
		checksums   Checksums
		arch        string
		unavailable bool
		wantErr     bool
	}{
		{"public_amd", public, "amd64", false, false},
		{"public_arm", public, "arm64", false, false},
		{"no_driver", NewChecksums(ChecksumNoDriver, ChecksumNoDriver), "amd64", true, false},
		{"unavailable_amd", noPublicAMD, "amd64", true, false},
		{"unavailable_arm", noPublicARM, "arm64", true, false},
		{"only_amd_unavailable", noPublicAMD, "arm64", false, false},
		{"only_arm_unavailable", noPublicARM, "amd64", false, false},
		{"empty_amd", emptyAMD, "amd64", false, true},
		{"empty_arm", emptyARM, "arm64", false, true},
		{"unknown_architecture", noPublicARM, "unknown", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			unavailable, err := test.checksums.PublicInstallerUnavailable(test.arch)
			if got, want := err != nil, test.wantErr; got != want {
				t.Fatalf("PublicInstallerUnavailable error = %v, want error %t", err, want)
			}
			if got, want := unavailable, test.unavailable; got != want {
				t.Errorf("PublicInstallerUnavailable = %t, want %t", got, want)
			}
		})
	}
}

// TestABIStructNamesInSync tests that all the supported ioctls in an ABI version are also mapped
// by GetStructNames.
func TestABIStructNamesInSync(t *testing.T) {
	Init()
	for version, abiEntry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := abiEntry.cons()
			info := abi.getInfo()

			for ioctl := range abi.frontendIoctl {
				if _, ok := info.FrontendInfos[ioctl]; !ok {
					t.Errorf("Frontend ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.frontendIoctl) != len(info.FrontendInfos) {
				t.Errorf("Frontend ioctl count mismatch for version %s: %d != %d", version, len(abi.frontendIoctl), len(info.FrontendInfos))
			}
			for ioctl := range abi.uvmIoctl {
				if _, ok := info.UvmInfos[ioctl]; !ok {
					t.Errorf("UVM ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.uvmIoctl) != len(info.UvmInfos) {
				t.Errorf("UVM ioctl count mismatch for version %s: %d != %d", version, len(abi.uvmIoctl), len(info.UvmInfos))
			}
			for ioctl := range abi.controlCmd {
				if _, ok := info.ControlInfos[ioctl]; !ok {
					t.Errorf("Control command %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.controlCmd) != len(info.ControlInfos) {
				t.Errorf("Control command count mismatch for version %s: %d != %d", version, len(abi.controlCmd), len(info.ControlInfos))
			}
			for ioctl := range abi.allocationClass {
				if _, ok := info.AllocationInfos[ioctl]; !ok {
					t.Errorf("Alloc class %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.allocationClass) != len(info.AllocationInfos) {
				t.Errorf("Alloc class count mismatch for version %s: %d != %d", version, len(abi.allocationClass), len(info.AllocationInfos))
			}
		})
	}
}

// testHandler is a helper function to test an ioctl handler type.
// `handleFn` must call the `Handler`'s `handle` method with the given `Input`.
// `validHandler` must accept `CapCompute` and return 42.
// `validInput` must be a valid input for the handler that enables `CapCompute`.
// `invalidInput` must not enable `CapCompute`.
func testHandler[Handler, Input any](
	t *testing.T,
	handleFn func(Handler, Input) (uintptr, error),
	validHandler Handler,
	validInput, invalidInput Input,
) {
	t.Helper()
	for _, test := range []struct {
		name       string
		handler    Handler
		input      Input
		wantResult uintptr
		wantErr    error
	}{
		{
			name:       "valid",
			handler:    validHandler,
			input:      validInput,
			wantResult: 42,
		},
		{
			name:    "undefined handler",
			wantErr: &errUndefinedHandler,
		},
		{
			name:    "missing capability",
			handler: validHandler,
			input:   invalidInput,
			wantErr: &errMissingCapability,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := handleFn(test.handler, test.input)
			if err != test.wantErr {
				t.Errorf("handle returned err=%v wantErr=%t", err, test.wantErr)
			}
			if got != test.wantResult {
				t.Errorf("handle returned got=%v want=%v", got, test.wantResult)
			}
		})
	}
}

func TestHandlers(t *testing.T) {
	capComputeNVP := &nvproxy{
		capsEnabled: nvconf.CapCompute,
	}
	capComputeState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capComputeNVP},
		},
	}
	capUtilityNVP := &nvproxy{
		capsEnabled: nvconf.CapUtility,
	}
	capUtilityState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capUtilityNVP},
		},
	}
	capCompute := nvconf.CapCompute
	t.Run("frontend", func(t *testing.T) {
		testHandler(
			t,
			func(handler frontendIoctlHandler, fi *frontendIoctlState) (uintptr, error) {
				return handler.handle(fi)
			},
			feHandler(func(*frontendIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			capComputeState,
			capUtilityState,
		)
	})
	t.Run("control command", func(t *testing.T) {
		type controlCmdInput struct {
			fi     *frontendIoctlState
			params *nvgpu.NVOS54_PARAMETERS
		}
		testHandler(
			t,
			func(handler controlCmdHandler, input controlCmdInput) (uintptr, error) {
				return handler.handle(input.fi, input.params)
			},
			ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
				return 42, nil
			}, capCompute),
			controlCmdInput{fi: capComputeState},
			controlCmdInput{fi: capUtilityState},
		)
	})
	t.Run("allocation class", func(t *testing.T) {
		type allocClassInput struct {
			fi          *frontendIoctlState
			ioctlParams *nvgpu.NVOS64_PARAMETERS
			isNVOS64    bool
		}
		testHandler(
			t,
			func(handler allocationClassHandler, input allocClassInput) (uintptr, error) {
				return handler.handle(input.fi, input.ioctlParams, input.isNVOS64)
			},
			allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
				return 42, nil
			}, capCompute),
			allocClassInput{fi: capComputeState},
			allocClassInput{fi: capUtilityState},
		)
	})
	t.Run("uvm", func(t *testing.T) {
		testHandler(
			t,
			func(handler uvmIoctlHandler, ui *uvmIoctlState) (uintptr, error) {
				return handler.handle(ui)
			},
			uvmHandler(func(*uvmIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			&uvmIoctlState{nvp: capComputeNVP},
			&uvmIoctlState{nvp: capUtilityNVP},
		)
	})
}

// NVOS32 attr and attr2 values that select the class of the memory.
const (
	testAttrVidmem = nvgpu.NVOS32_ATTR_LOCATION_VIDMEM << nvgpu.NVOS32_ATTR_LOCATION_SHIFT
	testAttrPCI    = nvgpu.NVOS32_ATTR_LOCATION_PCI << nvgpu.NVOS32_ATTR_LOCATION_SHIFT
	testAttrAny    = nvgpu.NVOS32_ATTR_LOCATION_ANY << nvgpu.NVOS32_ATTR_LOCATION_SHIFT
	testAttr2EGM   = nvgpu.NVOS32_ATTR2_USE_EGM_TRUE << nvgpu.NVOS32_ATTR2_USE_EGM_SHIFT
)

// testVidHeapAllocClass returns wantWithEGM for drivers from 550.40.07 until
// 595.44.02, which allocate NV_MEMORY_EXTENDED_USER for
// NVOS32_ATTR2_USE_EGM_TRUE, and wantWithoutEGM for every other driver.
func testVidHeapAllocClass(version nvconf.DriverVersion, wantWithEGM, wantWithoutEGM nvgpu.ClassID) nvgpu.ClassID {
	firstWithEGM := nvconf.NewDriverVersion(550, 40, 7)
	firstWithoutEGM := nvconf.NewDriverVersion(595, 44, 2)
	atLeastFirstWithEGM := version.Equals(firstWithEGM) || version.IsGreaterThan(firstWithEGM)
	atLeastFirstWithoutEGM := version.Equals(firstWithoutEGM) || version.IsGreaterThan(firstWithoutEGM)
	if atLeastFirstWithEGM && !atLeastFirstWithoutEGM {
		return wantWithEGM
	}
	return wantWithoutEGM
}

// testVidHeapAllocSize runs an NVOS32_FUNCTION_ALLOC_SIZE of hMemory in
// client, requested with flags, attr, attr2, hParent and hVASpace, against a
// driver with abi whose ioctl is driverIoctl. It returns the error of
// driverIoctl.
func testVidHeapAllocSize(abi *driverABI, client *rootClient, hMemory, hParent, hVASpace nvgpu.Handle, flags, attr, attr2 uint32, driverIoctl func(ioctlParams *nvgpu.NVOS32_PARAMETERS) error) error {
	fi := &frontendIoctlState{
		fd:  &frontendFD{dev: &frontendDevice{nvp: &nvproxy{abi: abi}}},
		ctx: context.Background(),
	}
	ioctlParams := &nvgpu.NVOS32_PARAMETERS{
		HObjectParent: hParent,
		Function:      nvgpu.NVOS32_FUNCTION_ALLOC_SIZE,
		HVASpace:      hVASpace,
	}
	allocSizeParams := (*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&ioctlParams.Data))
	allocSizeParams.HMemory = hMemory
	allocSizeParams.Flags = flags
	allocSizeParams.Attr = attr
	allocSizeParams.Attr2 = attr2
	_, err := vidHeapAllocSizeInvoke(fi, client, ioctlParams, func() (uintptr, error) {
		return 0, driverIoctl(ioctlParams)
	})
	return err
}

// testVidHeapAllocSucceeds returns a driver ioctl for
// NVOS32_FUNCTION_ALLOC_SIZE that succeeds and copies back copyBackAttr and
// copyBackAttr2.
func testVidHeapAllocSucceeds(copyBackAttr, copyBackAttr2 uint32) func(ioctlParams *nvgpu.NVOS32_PARAMETERS) error {
	return func(ioctlParams *nvgpu.NVOS32_PARAMETERS) error {
		allocSizeParams := (*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&ioctlParams.Data))
		allocSizeParams.Attr = copyBackAttr
		allocSizeParams.Attr2 = copyBackAttr2
		ioctlParams.Status = nvgpu.NV_OK
		return nil
	}
}

// TestVidHeapAllocRecordsDriverClass checks that a successful non-virtual
// NVOS32_FUNCTION_ALLOC_SIZE records the class that the driver allocates for
// the requested attr and attr2. See
// src/nvidia/interface/deprecated/rmapi_deprecated_vidheapctrl.c:_rmVidHeapControlAllocCommon().
func TestVidHeapAllocRecordsDriverClass(t *testing.T) {
	hMemory := nvgpu.Handle{Val: 0xcaf00001}
	Init()
	for _, tc := range []struct {
		name           string
		attr           uint32
		attr2          uint32
		wantWithEGM    nvgpu.ClassID
		wantWithoutEGM nvgpu.ClassID
	}{
		{"vidmem", testAttrVidmem, 0, nvgpu.NV01_MEMORY_LOCAL_USER, nvgpu.NV01_MEMORY_LOCAL_USER},
		{"sysmem", testAttrPCI, 0, nvgpu.NV01_MEMORY_SYSTEM, nvgpu.NV01_MEMORY_SYSTEM},
		{"any", testAttrAny, 0, nvgpu.NV01_MEMORY_SYSTEM, nvgpu.NV01_MEMORY_SYSTEM},
		{"vidmem with EGM", testAttrVidmem, testAttr2EGM, nvgpu.NV_MEMORY_EXTENDED_USER, nvgpu.NV01_MEMORY_LOCAL_USER},
		{"sysmem with EGM", testAttrPCI, testAttr2EGM, nvgpu.NV_MEMORY_EXTENDED_USER, nvgpu.NV01_MEMORY_SYSTEM},
		{"any with EGM", testAttrAny, testAttr2EGM, nvgpu.NV_MEMORY_EXTENDED_USER, nvgpu.NV01_MEMORY_SYSTEM},
	} {
		for version, abiEntry := range abis {
			t.Run(tc.name+" on "+version.String(), func(t *testing.T) {
				client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
				if err := testVidHeapAllocSize(abiEntry.cons(), client, hMemory, nvgpu.Handle{}, nvgpu.Handle{}, 0, tc.attr, tc.attr2, testVidHeapAllocSucceeds(tc.attr, tc.attr2)); err != nil {
					t.Fatalf("ALLOC_SIZE failed: %v", err)
				}
				obj, ok := client.resources[hMemory]
				if !ok {
					t.Fatalf("no object recorded for handle %v", hMemory)
				}
				if want := testVidHeapAllocClass(version, tc.wantWithEGM, tc.wantWithoutEGM); obj.class != want {
					t.Errorf("recorded class %v, want %v", obj.class, want)
				}
			})
		}
	}
}

// TestVidHeapAllocRecordsRequestedClass checks that a successful non-virtual
// NVOS32_FUNCTION_ALLOC_SIZE records the class that the driver picks from the
// requested attr and attr2, not from the attr and attr2 that it copies back.
// See src/nvidia/src/kernel/mem_mgr/system_mem.c:sysmemConstruct_IMPL().
func TestVidHeapAllocRecordsRequestedClass(t *testing.T) {
	hMemory := nvgpu.Handle{Val: 0xcaf00001}
	Init()
	for _, tc := range []struct {
		name           string
		attr           uint32
		attr2          uint32
		copyBackAttr   uint32
		copyBackAttr2  uint32
		wantWithEGM    nvgpu.ClassID
		wantWithoutEGM nvgpu.ClassID
	}{
		{"sysmem copied back as vidmem", testAttrPCI, 0, testAttrVidmem, 0, nvgpu.NV01_MEMORY_SYSTEM, nvgpu.NV01_MEMORY_SYSTEM},
		{"EGM copied back without EGM", testAttrPCI, testAttr2EGM, testAttrPCI, 0, nvgpu.NV_MEMORY_EXTENDED_USER, nvgpu.NV01_MEMORY_SYSTEM},
	} {
		for version, abiEntry := range abis {
			t.Run(tc.name+" on "+version.String(), func(t *testing.T) {
				client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
				if err := testVidHeapAllocSize(abiEntry.cons(), client, hMemory, nvgpu.Handle{}, nvgpu.Handle{}, 0, tc.attr, tc.attr2, testVidHeapAllocSucceeds(tc.copyBackAttr, tc.copyBackAttr2)); err != nil {
					t.Fatalf("ALLOC_SIZE failed: %v", err)
				}
				obj, ok := client.resources[hMemory]
				if !ok {
					t.Fatalf("no object recorded for handle %v", hMemory)
				}
				if want := testVidHeapAllocClass(version, tc.wantWithEGM, tc.wantWithoutEGM); obj.class != want {
					t.Errorf("recorded class %v, want %v", obj.class, want)
				}
			})
		}
	}
}

// TestVidHeapAllocRecordsVirtualMemory checks that a successful
// NVOS32_FUNCTION_ALLOC_SIZE with NVOS32_ALLOC_FLAGS_VIRTUAL records
// NV50_MEMORY_VIRTUAL, dependent on the requested VA space, whatever its attr
// and attr2. See
// src/nvidia/interface/deprecated/rmapi_deprecated_vidheapctrl.c:_rmVidHeapControlAllocCommon()
// and src/nvidia/src/kernel/mem_mgr/virtual_mem.c:virtmemConstruct_IMPL().
func TestVidHeapAllocRecordsVirtualMemory(t *testing.T) {
	hMemory := nvgpu.Handle{Val: 0xcaf00001}
	hVASpace := nvgpu.Handle{Val: 0xcaf00002}
	Init()
	for _, tc := range []struct {
		name  string
		attr  uint32
		attr2 uint32
	}{
		{"vidmem", testAttrVidmem, 0},
		{"sysmem", testAttrPCI, 0},
		{"vidmem with EGM", testAttrVidmem, testAttr2EGM},
		{"sysmem with EGM", testAttrPCI, testAttr2EGM},
	} {
		for version, abiEntry := range abis {
			t.Run(tc.name+" on "+version.String(), func(t *testing.T) {
				abi := abiEntry.cons()
				nvp := &nvproxy{abi: abi}
				client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
				vaSpace := &miscObject{}
				nvp.objAdd(context.Background(), client, hVASpace, nvgpu.FERMI_VASPACE_A, vaSpace, nvgpu.Handle{})
				if err := testVidHeapAllocSize(abi, client, hMemory, nvgpu.Handle{}, hVASpace, nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL, tc.attr, tc.attr2, testVidHeapAllocSucceeds(tc.attr, tc.attr2)); err != nil {
					t.Fatalf("ALLOC_SIZE failed: %v", err)
				}
				obj, ok := client.resources[hMemory]
				if !ok {
					t.Fatalf("no object recorded for handle %v", hMemory)
				}
				if obj.class != nvgpu.NV50_MEMORY_VIRTUAL {
					t.Errorf("recorded class %v, want %v", obj.class, nvgpu.ClassID(nvgpu.NV50_MEMORY_VIRTUAL))
				}
				if _, ok := obj.deps[vaSpace.Object()]; !ok {
					t.Errorf("recorded object does not depend on VA space %v", hVASpace)
				}
			})
		}
	}
}

// TestVidHeapAllocRecordsParent checks that a successful
// NVOS32_FUNCTION_ALLOC_SIZE records its object as a child of the requested
// parent, so that freeing the parent also frees the object. See
// src/nvidia/interface/deprecated/rmapi_deprecated_vidheapctrl.c:_rmVidHeapControlAllocCommon().
func TestVidHeapAllocRecordsParent(t *testing.T) {
	hMemory := nvgpu.Handle{Val: 0xcaf00001}
	hVASpace := nvgpu.Handle{Val: 0xcaf00002}
	hParent := nvgpu.Handle{Val: 0xcaf00003}
	Init()
	for _, tc := range []struct {
		name  string
		flags uint32
	}{
		{"physical", 0},
		{"virtual", nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL},
	} {
		for version, abiEntry := range abis {
			t.Run(tc.name+" on "+version.String(), func(t *testing.T) {
				abi := abiEntry.cons()
				nvp := &nvproxy{abi: abi}
				client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
				nvp.objAdd(context.Background(), client, hParent, nvgpu.NV01_DEVICE_0, &miscObject{}, nvgpu.Handle{})
				nvp.objAdd(context.Background(), client, hVASpace, nvgpu.FERMI_VASPACE_A, &miscObject{}, nvgpu.Handle{})
				if err := testVidHeapAllocSize(abi, client, hMemory, hParent, hVASpace, tc.flags, testAttrPCI, 0, testVidHeapAllocSucceeds(testAttrPCI, 0)); err != nil {
					t.Fatalf("ALLOC_SIZE failed: %v", err)
				}
				obj, ok := client.resources[hMemory]
				if !ok {
					t.Fatalf("no object recorded for handle %v", hMemory)
				}
				if obj.parent != hParent {
					t.Errorf("recorded parent %v, want %v", obj.parent, hParent)
				}
				nvp.objFree(context.Background(), client, hParent)
				if obj, ok := client.resources[hMemory]; ok {
					t.Errorf("object of class %v for handle %v is still recorded after freeing parent %v", obj.class, hMemory, hParent)
				}
			})
		}
	}
}

// TestVidHeapAllocFailureRecordsNothing checks that an
// NVOS32_FUNCTION_ALLOC_SIZE whose ioctl fails, or that RM fails with a status
// other than NV_OK, records no object and returns the error of the ioctl.
func TestVidHeapAllocFailureRecordsNothing(t *testing.T) {
	hMemory := nvgpu.Handle{Val: 0xcaf00001}
	hVASpace := nvgpu.Handle{Val: 0xcaf00002}
	Init()
	for _, tc := range []struct {
		name   string
		flags  uint32
		status uint32
		err    error
	}{
		{"RM status", 0, nvgpu.NV_ERR_INVALID_ARGUMENT, nil},
		{"ioctl error", 0, nvgpu.NV_OK, unix.EFAULT},
		{"virtual with RM status", nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL, nvgpu.NV_ERR_INVALID_ARGUMENT, nil},
		{"virtual with ioctl error", nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL, nvgpu.NV_OK, unix.EFAULT},
	} {
		for version, abiEntry := range abis {
			t.Run(tc.name+" on "+version.String(), func(t *testing.T) {
				abi := abiEntry.cons()
				nvp := &nvproxy{abi: abi}
				client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
				nvp.objAdd(context.Background(), client, hVASpace, nvgpu.FERMI_VASPACE_A, &miscObject{}, nvgpu.Handle{})
				err := testVidHeapAllocSize(abi, client, hMemory, nvgpu.Handle{}, hVASpace, tc.flags, testAttrPCI, 0, func(ioctlParams *nvgpu.NVOS32_PARAMETERS) error {
					ioctlParams.Status = tc.status
					return tc.err
				})
				if err != tc.err {
					t.Errorf("ALLOC_SIZE returned error %v, want %v", err, tc.err)
				}
				if obj, ok := client.resources[hMemory]; ok {
					t.Errorf("recorded object of class %v for handle %v", obj.class, hMemory)
				}
			})
		}
	}
}

// TestVidHeapAllocRecordsReturnedHandle checks that a successful
// NVOS32_FUNCTION_ALLOC_SIZE without NVOS32_ALLOC_FLAGS_MEMORY_HANDLE_PROVIDED
// records its object under the handle that RM generates and copies back, not
// under the requested handle, which RM ignores. See
// src/nvidia/interface/deprecated/rmapi_deprecated_vidheapctrl.c:_rmVidHeapControlAllocCommon().
func TestVidHeapAllocRecordsReturnedHandle(t *testing.T) {
	hRequested := nvgpu.Handle{Val: 0xcaf00001}
	hVASpace := nvgpu.Handle{Val: 0xcaf00002}
	hReturned := nvgpu.Handle{Val: 0xcaf00003}
	Init()
	for _, tc := range []struct {
		name  string
		flags uint32
	}{
		{"physical", 0},
		{"virtual", nvgpu.NVOS32_ALLOC_FLAGS_VIRTUAL},
	} {
		for version, abiEntry := range abis {
			t.Run(tc.name+" on "+version.String(), func(t *testing.T) {
				abi := abiEntry.cons()
				nvp := &nvproxy{abi: abi}
				client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
				nvp.objAdd(context.Background(), client, hVASpace, nvgpu.FERMI_VASPACE_A, &miscObject{}, nvgpu.Handle{})
				err := testVidHeapAllocSize(abi, client, hRequested, nvgpu.Handle{}, hVASpace, tc.flags, testAttrPCI, 0, func(ioctlParams *nvgpu.NVOS32_PARAMETERS) error {
					allocSizeParams := (*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&ioctlParams.Data))
					allocSizeParams.HMemory = hReturned
					ioctlParams.Status = nvgpu.NV_OK
					return nil
				})
				if err != nil {
					t.Fatalf("ALLOC_SIZE failed: %v", err)
				}
				if _, ok := client.resources[hReturned]; !ok {
					t.Errorf("no object recorded for returned handle %v", hReturned)
				}
				if obj, ok := client.resources[hRequested]; ok {
					t.Errorf("recorded object of class %v for requested handle %v", obj.class, hRequested)
				}
			})
		}
	}
}

// TestFilterCapabilities loosely verifies that the seccomp filters have the
// expected number of entries relative to the capabilities that are enabled
// by comparing them against what the ABI handlers would suggest.
// This also acts as a useful reminder to keep the seccomp filters in sync
// with the ABI handers.
func TestFilterCapabilities(t *testing.T) {
	var (
		// Set of frontend ioctls that nvproxy accepts but does not forward to the
		// host.
		nonForwardedFrontendIoctls = map[uint32]struct{}{
			nvgpu.NV_ESC_NUMA_INFO:      struct{}{},
			nvgpu.NV_ESC_IOCTL_XFER_CMD: struct{}{},
		}

		// Set of frontend ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyFrontendIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy accepts but does not forward to the host.
		nonForwardedUVMIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyUVMIoctls = map[uint32]struct{}{
			// UVM_TOOLS_READ_PROCESS_MEMORY is manually invoked by
			// nvproxy when handling reads for UVM memory-mapped data.
			nvgpu.UVM_TOOLS_READ_PROCESS_MEMORY: struct{}{},
			// Similar deal for writing to UVM memory-mapped data.
			nvgpu.UVM_TOOLS_WRITE_PROCESS_MEMORY: struct{}{},
		}
	)

	// Build list of interesting capability sets.
	capSets := []nvconf.DriverCaps{
		0,
		nvconf.ValidCapabilities,
		nvconf.SupportedDriverCaps,
		nvconf.DefaultDriverCaps,
	}
	for _, capName := range strings.Split(nvconf.ValidCapabilities.String(), ",") {
		individualCap, _, err := nvconf.DriverCapsFromString(capName)
		if err != nil {
			t.Fatalf("nvconf.DriverCapsFromString(%q) failed: %v", capName, err)
		}
		capSets = append(capSets, individualCap)
	}
	capSets = append(capSets, nvconf.PopularCapabilitySets()...)

	// Build all the ABIs.
	Init()
	allAbis := make(map[string]*driverABI, len(abis))
	for version, abiEntry := range abis {
		allAbis[version.String()] = abiEntry.cons()
	}

	// Check that the filters are correct for each capability set.
	// Dedupe the capability sets to avoid redundant tests.
	tried := make(map[nvconf.DriverCaps]struct{}, len(capSets))
	for _, caps := range capSets {
		if _, ok := tried[caps]; ok {
			continue
		}
		tried[caps] = struct{}{}
		testName := caps.String()
		if testName == "" {
			testName = "no_capabilities"
		}
		t.Run(testName, func(t *testing.T) {
			frontendIoctls := map[uint32]struct{}{}
			uvmIoctls := map[uint32]struct{}{}
			if caps != 0 {
				for frontendIoctl := range nvproxyOnlyFrontendIoctls {
					frontendIoctls[frontendIoctl] = struct{}{}
				}
				for uvmIoctl := range nvproxyOnlyUVMIoctls {
					uvmIoctls[uvmIoctl] = struct{}{}
				}
				for _, abi := range allAbis {
					for ioctl, feHandler := range abi.frontendIoctl {
						if _, nonForwarded := nonForwardedFrontendIoctls[ioctl]; nonForwarded {
							continue
						}
						if feHandler.capSet&caps != 0 {
							frontendIoctls[ioctl] = struct{}{}
						}
					}
					for ioctl, uvmHandler := range abi.uvmIoctl {
						if _, nonForwarded := nonForwardedUVMIoctls[ioctl]; nonForwarded {
							continue
						}
						if uvmHandler.capSet&caps != 0 {
							uvmIoctls[ioctl] = struct{}{}
						}
					}
				}
			}
			wantFrontendIoctls := len(frontendIoctls)
			if gotFrontendIoctls := len(frontendIoctlFilters(caps)); gotFrontendIoctls != wantFrontendIoctls {
				t.Errorf("frontendIoctlFilters(%q) returned %d frontend ioctls, expected %d", caps.String(), gotFrontendIoctls, wantFrontendIoctls)
			}
			wantUvmIoctls := len(uvmIoctls)
			if gotUvmIoctls := len(uvmIoctlFilters(caps)); gotUvmIoctls != wantUvmIoctls {
				t.Errorf("uvmIoctlFilters(%q) returned %d UVM ioctls, expected %d", caps.String(), gotUvmIoctls, wantUvmIoctls)
			}
			if t.Failed() {
				return
			}
			// Check that the total adds up too.
			ioctlRules := Filters(caps).Get(unix.SYS_IOCTL)
			if ioctlRules == nil {
				t.Fatalf("Filters(%q) returned no SYS_IOCTL rules", caps.String())
			}
			ioctlOr, isOr := ioctlRules.(seccomp.Or)
			if !isOr {
				t.Fatalf("Filters(%q) returned a non-Or rule for SYS_IOCTL: %v (type: %T)", caps.String(), ioctlRules, ioctlRules)
			}
			wantTotalIoctls := wantFrontendIoctls + wantUvmIoctls
			if gotTotalIoctls := len(ioctlOr); gotTotalIoctls != wantTotalIoctls {
				t.Errorf("Filters(%q) returned %d total ioctl rules, expected %d", caps.String(), gotTotalIoctls, wantTotalIoctls)
			}
		})
	}
}
