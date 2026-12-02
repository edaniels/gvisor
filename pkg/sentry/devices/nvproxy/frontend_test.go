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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// testHostFD is the host FD of frontend files that installTestFrontendFD
// creates. No host file is open at it.
const testHostFD = 1000

// installTestFrontendFD installs a frontend file whose host FD is testHostFD
// in the FD table of fi's task for the duration of the test and returns its
// application FD. The file is removed from the table without being released,
// so its Release, which closes the host FD, never runs.
func installTestFrontendFD(t *testing.T, fi *frontendIoctlState) int32 {
	t.Helper()
	root := fi.t.FSContext().RootDirectory()
	defer root.DecRef(fi.ctx)
	fd := &frontendFD{dev: fi.fd.dev, hostFD: testHostFD}
	if err := fd.vfsfd.Init(fd, linux.O_RDWR, fi.t.Credentials(), root.Mount(), root.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	appFD, err := fi.t.NewFDFrom(0, &fd.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFDFrom failed: %v", err)
	}
	t.Cleanup(func() { fi.t.FDTable().Remove(fi.ctx, appFD) })
	return appFD
}

// rmAllocMemoryForTest makes an NV_ESC_RM_ALLOC_MEMORY ioctl with params on
// fi, which has no clients, and returns the parameters that it copied out and
// the ioctl's error.
func rmAllocMemoryForTest(t *testing.T, fi *frontendIoctlState, params nvgpu.IoctlNVOS02ParametersWithFD) (nvgpu.IoctlNVOS02ParametersWithFD, error) {
	t.Helper()
	fi.nr = nvgpu.NV_ESC_RM_ALLOC_MEMORY
	fi.ioctlParamsSize = nvgpu.SizeofIoctlNVOS02ParametersWithFD
	if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		t.Fatalf("CopyOut failed: %v", err)
	}
	_, ioctlErr := rmAllocMemory(fi)
	var got nvgpu.IoctlNVOS02ParametersWithFD
	if _, err := got.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		t.Fatalf("CopyIn failed: %v", err)
	}
	return got, ioctlErr
}

// TestRmAllocMemoryFailureCopiesOutApplicationFD checks that
// NV_ESC_RM_ALLOC_MEMORY requests that nvproxy fails copy out the
// application's FD with the failure status, not the FD that stands in for it
// while the ioctl runs.
func TestRmAllocMemoryFailureCopiesOutApplicationFD(t *testing.T) {
	for _, tc := range []struct {
		name       string
		class      nvgpu.ClassID
		frontendFD bool
		hObjectNew uint32
		wantStatus uint32
	}{
		{"NV01_MEMORY_SYSTEM with unknown client", nvgpu.NV01_MEMORY_SYSTEM, true, 0xcaf00001, nvgpu.NV_ERR_INVALID_CLIENT},
		{"NV01_MEMORY_SYSTEM with null handle", nvgpu.NV01_MEMORY_SYSTEM, true, nvgpu.NV01_NULL_OBJECT, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
		{"NV01_MEMORY_LOCAL_USER with unknown client", nvgpu.NV01_MEMORY_LOCAL_USER, false, 0xcaf00001, nvgpu.NV_ERR_INVALID_CLIENT},
		{"NV01_MEMORY_LOCAL_USER with null handle", nvgpu.NV01_MEMORY_LOCAL_USER, false, nvgpu.NV01_NULL_OBJECT, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
		{"NV01_MEMORY_SYSTEM_DYNAMIC with unknown client", nvgpu.NV01_MEMORY_SYSTEM_DYNAMIC, false, 0xcaf00001, nvgpu.NV_ERR_INVALID_CLIENT},
		{"NV01_MEMORY_SYSTEM_DYNAMIC with null handle", nvgpu.NV01_MEMORY_SYSTEM_DYNAMIC, false, nvgpu.NV01_NULL_OBJECT, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi := newTestIoctl(t)
			fi.fd.dev.nvp.capsEnabled = nvconf.CapCompute | nvconf.CapGraphics | nvconf.CapDisplay
			appFD := int32(7)
			if tc.frontendFD {
				appFD = installTestFrontendFD(t, fi)
			}
			got, err := rmAllocMemoryForTest(t, fi, nvgpu.IoctlNVOS02ParametersWithFD{
				Params: nvgpu.NVOS02_PARAMETERS{
					HRoot:         nvgpu.Handle{Val: 0xc1d00001},
					HObjectParent: nvgpu.Handle{Val: 0xc1d00002},
					HObjectNew:    nvgpu.Handle{Val: tc.hObjectNew},
					HClass:        tc.class,
				},
				FD: appFD,
			})
			if err != nil {
				t.Fatalf("rmAllocMemory failed: %v", err)
			}
			if got.Params.Status != tc.wantStatus {
				t.Errorf("Status = %#x, want %#x", got.Params.Status, tc.wantStatus)
			}
			if got.FD != appFD {
				t.Errorf("FD = %d, want the application's %d", got.FD, appFD)
			}
		})
	}
}

// TestRmAllocMemorySystemDynamicNeedsDisplayAndGraphicsOrVideo checks that
// NV_ESC_RM_ALLOC_MEMORY of NV01_MEMORY_SYSTEM_DYNAMIC fails with EINVAL
// unless display and graphics or video are enabled. Otherwise the request
// reaches the client check, which fails it with NV_ERR_INVALID_CLIENT.
func TestRmAllocMemorySystemDynamicNeedsDisplayAndGraphicsOrVideo(t *testing.T) {
	for _, tc := range []struct {
		name    string
		caps    nvconf.DriverCaps
		allowed bool
	}{
		{"compute,graphics", nvconf.CapCompute | nvconf.CapGraphics, false},
		{"compute,video", nvconf.CapCompute | nvconf.CapVideo, false},
		{"compute,display", nvconf.CapCompute | nvconf.CapDisplay, false},
		{"utility,display", nvconf.CapUtility | nvconf.CapDisplay, false},
		{"graphics,display", nvconf.CapGraphics | nvconf.CapDisplay, true},
		{"compute,video,display", nvconf.CapCompute | nvconf.CapVideo | nvconf.CapDisplay, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi := newTestIoctl(t)
			fi.fd.dev.nvp.capsEnabled = tc.caps
			got, err := rmAllocMemoryForTest(t, fi, nvgpu.IoctlNVOS02ParametersWithFD{
				Params: nvgpu.NVOS02_PARAMETERS{
					HRoot:         nvgpu.Handle{Val: 0xc1d00001},
					HObjectParent: nvgpu.Handle{Val: 0xc1d00002},
					HObjectNew:    nvgpu.Handle{Val: 0xcaf00001},
					HClass:        nvgpu.NV01_MEMORY_SYSTEM_DYNAMIC,
				},
				FD: -1,
			})
			if !tc.allowed {
				if !linuxerr.Equals(linuxerr.EINVAL, err) {
					t.Errorf("rmAllocMemory returned %v, want EINVAL", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("rmAllocMemory failed: %v", err)
			}
			if got.Params.Status != nvgpu.NV_ERR_INVALID_CLIENT {
				t.Errorf("Status = %#x, want NV_ERR_INVALID_CLIENT (%#x)", got.Params.Status, nvgpu.NV_ERR_INVALID_CLIENT)
			}
		})
	}
}

// TestVidHeapControlAllocTiledPitchHeightNeedsDisplay checks that
// NVOS32_FUNCTION_ALLOC_TILED_PITCH_HEIGHT fails with EINVAL unless display is
// enabled. Otherwise the request reaches the client check, which fails it with
// NV_ERR_INVALID_CLIENT.
func TestVidHeapControlAllocTiledPitchHeightNeedsDisplay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		caps    nvconf.DriverCaps
		allowed bool
	}{
		{"compute", nvconf.CapCompute, false},
		{"compute,utility,graphics,video", nvconf.CapCompute | nvconf.CapUtility | nvconf.CapGraphics | nvconf.CapVideo, false},
		{"compute,display", nvconf.CapCompute | nvconf.CapDisplay, true},
		{"utility,graphics,display", nvconf.CapUtility | nvconf.CapGraphics | nvconf.CapDisplay, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi := newTestIoctl(t)
			fi.fd.dev.nvp.capsEnabled = tc.caps
			params := nvgpu.NVOS32_PARAMETERS{
				HRoot:    nvgpu.Handle{Val: 0xc1d00001},
				Function: nvgpu.NVOS32_FUNCTION_ALLOC_TILED_PITCH_HEIGHT,
			}
			fi.nr = nvgpu.NV_ESC_RM_VID_HEAP_CONTROL
			fi.ioctlParamsSize = uint32(params.SizeBytes())
			if _, err := params.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
				t.Fatalf("CopyOut failed: %v", err)
			}
			_, err := rmVidHeapControl(fi)
			if !tc.allowed {
				if !linuxerr.Equals(linuxerr.EINVAL, err) {
					t.Errorf("rmVidHeapControl returned %v, want EINVAL", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("rmVidHeapControl failed: %v", err)
			}
			var got nvgpu.NVOS32_PARAMETERS
			if _, err := got.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
				t.Fatalf("CopyIn failed: %v", err)
			}
			if got.Status != nvgpu.NV_ERR_INVALID_CLIENT {
				t.Errorf("Status = %#x, want NV_ERR_INVALID_CLIENT (%#x)", got.Status, nvgpu.NV_ERR_INVALID_CLIENT)
			}
		})
	}
}
