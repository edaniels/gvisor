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
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
)

// testControlFile returns a file of nvp on the control device.
func testControlFile(nvp *nvproxy) *frontendFD {
	return &frontendFD{dev: &frontendDevice{nvp: nvp, minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE}}
}

// testDeviceFile returns a file of nvp on GPU device 0.
func testDeviceFile(nvp *nvproxy) *frontendFD {
	return &frontendFD{dev: &frontendDevice{nvp: nvp}}
}

// registerTestFile records that NV_ESC_REGISTER_FD registered control file
// ctl on fd, and returns fd.
func registerTestFile(fd, ctl *frontendFD) *frontendFD {
	fd.registerMu.Lock()
	defer fd.registerMu.Unlock()
	fd.setRegisteredControlFile(ctl)
	return fd
}

// addTestRootClient adds a root client with handle h that RM allocated
// through fd.
func addTestRootClient(fd *frontendFD, h uint32) *rootClient {
	client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
	client.params.fd = fd
	fd.registerMu.Lock()
	defer fd.registerMu.Unlock()
	addRootClient(context.Background(), fd, client, nvgpu.Handle{Val: h}, nvgpu.NV01_ROOT_CLIENT)
	return client
}

// A root client records the file that RM identified its allocator by, which
// is the control file NV_ESC_REGISTER_FD registered on the allocating file,
// or else that file.
func TestRootClientControlFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		// allocator returns the file that allocates the client, and the file
		// that the client should record.
		allocator func(nvp *nvproxy) (allocator, want *frontendFD)
	}{
		{"allocated by an unregistered control file", func(nvp *nvproxy) (*frontendFD, *frontendFD) {
			ctl := testControlFile(nvp)
			return ctl, ctl
		}},
		{"allocated by a control file registered to another", func(nvp *nvproxy) (*frontendFD, *frontendFD) {
			ctl := testControlFile(nvp)
			return registerTestFile(testControlFile(nvp), ctl), ctl
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
			allocator, want := tc.allocator(nvp)
			client := addTestRootClient(allocator, 0xc1d00001)
			if client.controlFile != want {
				t.Errorf("client records file %p, want %p", client.controlFile, want)
			}
			if nvp.clients[nvgpu.Handle{Val: 0xc1d00001}] != client {
				t.Errorf("client is not in nvproxy's clients")
			}
		})
	}
}

// A concurrent lookup finds a root client in nvproxy's clients only once the
// client holds its root object.
func TestRootClientFoundWithRootObject(t *testing.T) {
	h := nvgpu.Handle{Val: 0xc1d00001}
	for i := 0; i < 2000; i++ {
		nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
		done := make(chan struct{})
		go func() {
			defer close(done)
			addTestRootClient(testControlFile(nvp), h.Val)
		}()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d: client was not published with its root object before deadline", i)
			}
			nvp.clientsMu.RLock()
			client := nvp.clients[h]
			nvp.clientsMu.RUnlock()
			if client == nil {
				runtime.Gosched()
				continue
			}
			client.objsMu.Lock()
			_, ok := client.resources[h]
			handle := client.handle
			client.objsMu.Unlock()
			if !ok || handle != h {
				t.Fatalf("iteration %d: found client with handle %v and root object %v, want handle %v with its root object", i, handle, ok, h)
			}
			break
		}
		<-done
	}
}

// Restore reopens files with no registered control files and allocates each
// client again through the file that allocated it, so a restored client
// records that file. Here the allocation fails on a file with no host file.
func TestRestoredClientControlFile(t *testing.T) {
	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	ctl := testControlFile(nvp)
	allocator := registerTestFile(testControlFile(nvp), ctl)
	allocator.hostFD = -1
	client := addTestRootClient(allocator, 0xc1d00001)
	if err := client.Restore(context.Background()); err != unix.EBADF {
		t.Errorf("Restore returned %v, want EBADF", err)
	}
	if client.controlFile != allocator {
		t.Errorf("restored client records file %p, want the allocating file %p", client.controlFile, allocator)
	}
}

// NV_ESC_REGISTER_FD records the control file it registers only once RM has
// registered it.
func TestRegisterFDRecordsControlFileOnlyWhenRMRegisters(t *testing.T) {
	for _, tc := range []struct {
		name           string
		err            error
		wantRegistered bool
	}{
		{"registered", nil, true},
		{"refused by RM", unix.EINVAL, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
			fd, ctl := testDeviceFile(nvp), testControlFile(nvp)
			if _, err := registerControlFile(fd, ctl, func() (uintptr, error) { return 0, tc.err }); err != tc.err {
				t.Fatalf("register returned %v, want %v", err, tc.err)
			}
			fd.registerMu.Lock()
			registered := fd.controlFileLocked() == ctl
			fd.registerMu.Unlock()
			if registered != tc.wantRegistered {
				t.Errorf("registered %v, want %v", registered, tc.wantRegistered)
			}
		})
	}
}
