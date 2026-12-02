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
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

func mappingRound2Handle(v uint32) nvgpu.Handle {
	return nvgpu.Handle{Val: v}
}

func recordMappingRound2CPU(client *rootClient, mf *frontendFDMemmapFile, mem nvgpu.Handle, addr nvgpu.P64) {
	client.recordCPUMappingLocked(mf, mappingRound2Handle(1), mem, 0, 0x1000, addr, true)
}

func failMappingRound2CPU(t *testing.T, nvp *nvproxy, client *rootClient, mem nvgpu.Handle, addr nvgpu.P64, status uint32, invokeErr error) {
	t.Helper()
	p := nvgpu.IoctlNVOS33ParametersWithFD{}
	p.Params.HClient = client.handle
	p.Params.HDevice = mappingRound2Handle(1)
	p.Params.HMemory = mem
	p.Params.Length = 0x1000
	mapFile := testMapFile(t, nvp, 0)
	_, err := mapMemoryAndRecord(context.Background(), nvp, client.controlFile, mapFile, &p, func() (uintptr, error) {
		p.Params.Status = status
		p.Params.PLinearAddress = addr
		return 0, invokeErr
	})
	if err != invokeErr {
		t.Fatalf("map returned error %v, want %v", err, invokeErr)
	}
}

func mappingRound2Validities(client *rootClient) []bool {
	var valid []bool
	for i := range client.cpuMappings {
		valid = append(valid, client.cpuMappingValidLocked(&client.cpuMappings[i]))
	}
	return valid
}

func mappingRound2Addresses(client *rootClient) []nvgpu.P64 {
	var addresses []nvgpu.P64
	for _, m := range client.cpuMappings {
		addresses = append(addresses, m.linearAddress)
	}
	return addresses
}

// An RM-reported failed map makes every existing file at its memory and
// address ineligible, without changing records or affecting other mappings.
func TestFailedCPUMapMakesSameAddressFilesIneligible(t *testing.T) {
	for _, tc := range []struct {
		name      string
		version   nvconf.DriverVersion
		status    uint32
		invokeErr error
		wantValid []bool
	}{
		{"RM failure on 580.196.07", nvconf.NewDriverVersion(580, 196, 7), nvgpu.NV_ERR_NO_MEMORY, nil, []bool{false, false, true, true}},
		{"conservative RM failure on 620.70.10", nvconf.NewDriverVersion(620, 70, 10), nvgpu.NV_ERR_NO_MEMORY, nil, []bool{false, false, true, true}},
		{"host transport error", nvconf.NewDriverVersion(580, 196, 7), nvgpu.NV_OK, unix.EFAULT, []bool{true, true, true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			nvp.version = tc.version
			nvp.objAdd(context.Background(), client, mappingRound2Handle(22), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, mappingRound2Handle(1))
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x8000)
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(22), 0x7000)
			failMappingRound2CPU(t, nvp, client, mappingRound2Handle(21), 0x7000, tc.status, tc.invokeErr)
			if got := mappingRound2Addresses(client); !slices.Equal(got, []nvgpu.P64{0x7000, 0x7000, 0x8000, 0x7000}) {
				t.Fatalf("CPU mapping addresses %v, want four unchanged records", got)
			}
			if got := mappingRound2Validities(client); !slices.Equal(got, tc.wantValid) {
				t.Errorf("CPU mapping validity %v, want %v", got, tc.wantValid)
			}
		})
	}
}

// A caller that fails strict file-client validation leaves existing mappings
// eligible, while an authorized caller's NV_ERR_INVALID_CLIENT remains
// ambiguous because rollback can use the same status.
func TestFailedCPUMapPreValidationDoesNotInvalidate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		otherFile bool
		wantValid bool
	}{
		{"unauthorized control file", true, true},
		{"authorized invalid client", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			owner := testControlFile(nvp)
			other := testControlFile(nvp)
			client.controlFile = owner
			callingFile := owner
			if tc.otherFile {
				callingFile = other
			}
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
			p := nvgpu.IoctlNVOS33ParametersWithFD{}
			p.Params.HClient = client.handle
			p.Params.HDevice = mappingRound2Handle(1)
			p.Params.HMemory = mappingRound2Handle(21)
			p.Params.Length = 0x1000
			_, err := mapMemoryAndRecord(context.Background(), nvp, callingFile, callingFile, &p, func() (uintptr, error) {
				p.Params.Status = nvgpu.NV_ERR_INVALID_CLIENT
				p.Params.PLinearAddress = 0x7000
				return 0, nil
			})
			if err != nil {
				t.Fatalf("map returned error %v", err)
			}
			if got := client.cpuMappingValidLocked(&client.cpuMappings[0]); got != tc.wantValid {
				t.Errorf("CPU mapping valid %v, want %v", got, tc.wantValid)
			}
		})
	}
}

// A failed map uses the caller identity from its invocation, not a later registration.
func TestFailedCPUMapCallerIdentityDuringInvoke(t *testing.T) {
	for _, tc := range []struct {
		name                string
		initiallyAuthorized bool
		status              uint32
		wantValid           bool
	}{
		{"authorized then unauthorized", true, nvgpu.NV_ERR_NO_MEMORY, false},
		{"unauthorized then authorized", false, nvgpu.NV_ERR_INVALID_CLIENT, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp, client := displayMappingTestClient(t)
			owner, other := testControlFile(nvp), testControlFile(nvp)
			client.controlFile = owner
			callingFile := testDeviceFile(nvp)
			if tc.initiallyAuthorized {
				registerTestFile(callingFile, owner)
			}
			mapFile := testMapFile(t, nvp, unix.O_RDWR)
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
			recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x8000)
			p := nvgpu.IoctlNVOS33ParametersWithFD{}
			p.Params.HClient = client.handle
			p.Params.HDevice = mappingRound2Handle(1)
			p.Params.HMemory = mappingRound2Handle(21)
			p.Params.Length = 0x1000
			invokeStarted := make(chan struct{})
			finishInvoke := make(chan struct{})
			mapDone := make(chan error, 1)
			go func() {
				_, err := mapMemoryAndRecord(context.Background(), nvp, callingFile, mapFile, &p, func() (uintptr, error) {
					p.Params.Status = tc.status
					p.Params.PLinearAddress = 0x7000
					close(invokeStarted)
					<-finishInvoke
					return 0, nil
				})
				mapDone <- err
			}()
			select {
			case <-invokeStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("map invocation did not start before deadline")
			}
			newControl := owner
			if tc.initiallyAuthorized {
				newControl = other
			}
			registerMuFree := callingFile.registerMu.TryLock()
			if registerMuFree {
				callingFile.registerMu.Unlock()
				registerTestFile(callingFile, newControl)
			}
			close(finishInvoke)
			select {
			case err := <-mapDone:
				if err != nil {
					t.Fatalf("map returned error %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("map invocation did not return before deadline")
			}
			if !registerMuFree {
				registerTestFile(callingFile, newControl)
			}
			if got := mappingRound2Addresses(client); !slices.Equal(got, []nvgpu.P64{0x7000, 0x8000}) {
				t.Fatalf("CPU mapping addresses %v, want unchanged oldest-first records", got)
			}
			if got := mappingRound2Validities(client); !slices.Equal(got, []bool{tc.wantValid, true}) {
				t.Errorf("CPU mapping validity %v, want [%v true]", got, tc.wantValid)
			}
			if got := client.cpuMappingIndexLocked(mappingRound2Handle(21), 0x7000); got != 0 {
				t.Errorf("oldest mapping index %d, want 0", got)
			}
		})
	}
}

// Ambiguous records retain their positions for RM's oldest-match updates and
// unmaps, while later successful mappings remain eligible.
func TestAmbiguousCPUMappingsPreserveRMOldestMatch(t *testing.T) {
	nvp, client := displayMappingTestClient(t)
	nvp.version = nvconf.NewDriverVersion(580, 196, 7)
	recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
	recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
	recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x8000)
	failMappingRound2CPU(t, nvp, client, mappingRound2Handle(21), 0x7000, nvgpu.NV_ERR_NO_MEMORY, nil)
	if got := mappingRound2Validities(client); !slices.Equal(got, []bool{false, false, true}) {
		t.Fatalf("validity after failed map %v, want false, false, true", got)
	}
	if got := client.cpuMappingIndexLocked(mappingRound2Handle(21), 0x7000); got != 0 {
		t.Fatalf("oldest mapping index %d, want 0", got)
	}
	client.updateCPUMappingLocked(mappingRound2Handle(21), 0x7000, 0x9000)
	if got := mappingRound2Addresses(client); !slices.Equal(got, []nvgpu.P64{0x9000, 0x7000, 0x8000}) {
		t.Fatalf("addresses after update %v, want 0x9000, 0x7000, 0x8000", got)
	}
	if got := client.cpuMappingIndexLocked(mappingRound2Handle(21), 0x9000); got != 0 {
		t.Errorf("updated mapping index %d, want 0", got)
	}
	client.forgetCPUMappingLocked(mappingRound2Handle(21), 0x9000)
	if got := mappingRound2Addresses(client); !slices.Equal(got, []nvgpu.P64{0x7000, 0x8000}) {
		t.Fatalf("addresses after unmap %v, want 0x7000, 0x8000", got)
	}
	if got := mappingRound2Validities(client); !slices.Equal(got, []bool{false, true}) {
		t.Errorf("validity after unmap %v, want false, true", got)
	}
	recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
	client.forgetCPUMappingLocked(mappingRound2Handle(21), 0x7000)
	if got := mappingRound2Addresses(client); !slices.Equal(got, []nvgpu.P64{0x8000, 0x7000}) {
		t.Fatalf("addresses after oldest unmap %v, want control at 0x8000 followed by new mapping at 0x7000", got)
	}
	if got := mappingRound2Validities(client); !slices.Equal(got, []bool{true, true}) {
		t.Errorf("validity after oldest unmap %v, want true, true", got)
	}
}

func waitMappingRound2Finalizers(t *testing.T, done <-chan struct{}, count int) {
	t.Helper()
	runtime.GC()
	runtime.GC()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for i := 0; i < count; i++ {
		select {
		case <-done:
		case <-timer.C:
			t.Fatalf("received %d of %d finalizers before deadline", i, count)
		}
	}
}

// Freeing a batch of mapped objects releases them without another mapping.
func TestFreedMappingObjectsAreNotRetained(t *testing.T) {
	nvp, client := mappingTestClient(t)
	ctx := context.Background()
	const batch = 4
	done := make(chan struct{}, batch+2)
	virt := &miscObject{}
	runtime.SetFinalizer(virt, func(*miscObject) { done <- struct{}{} })
	nvp.objAdd(ctx, client, mappingRound2Handle(20), nvgpu.NV50_MEMORY_VIRTUAL, virt, mappingRound2Handle(1))
	ctxMisc := client.resources[mappingRound2Handle(2)].impl.(*miscObject)
	runtime.SetFinalizer(ctxMisc, func(*miscObject) { done <- struct{}{} })
	memObjects := make([]*miscObject, 0, batch)
	for i := 0; i < batch; i++ {
		mem := &miscObject{}
		memObjects = append(memObjects, mem)
		runtime.SetFinalizer(mem, func(*miscObject) { done <- struct{}{} })
		h := mappingRound2Handle(uint32(30 + i))
		nvp.objAdd(ctx, client, h, nvgpu.NV01_MEMORY_SYSTEM, mem, mappingRound2Handle(1))
		client.recordKernelDMAMappingLocked(mappingRound2Handle(2), mappingRound2Handle(20), h, 0, 0x1000, uint64(i)*0x1000, 0)
		client.recordCPUMappingLocked(&frontendFDMemmapFile{}, mappingRound2Handle(2), h, 0, 0x1000, nvgpu.P64(i)*0x1000, true)
	}
	for i := range memObjects {
		nvp.objFree(ctx, client, mappingRound2Handle(uint32(30+i)))
	}
	nvp.objFree(ctx, client, mappingRound2Handle(20))
	nvp.objFree(ctx, client, mappingRound2Handle(2))
	clear(memObjects)
	memObjects = nil
	virt = nil
	ctxMisc = nil
	waitMappingRound2Finalizers(t, done, batch+2)
	runtime.KeepAlive(client)
}

// Closing mapping files releases them without another mapping while their
// records stay in RM order.
func TestClosedMappingFilesAreNotRetained(t *testing.T) {
	_, client := displayMappingTestClient(t)
	const batch = 4
	done := make(chan struct{}, batch)
	files := make([]*frontendFDMemmapFile, 0, batch)
	for i := 0; i < batch; i++ {
		mf := &frontendFDMemmapFile{hostFD: -1}
		files = append(files, mf)
		runtime.SetFinalizer(mf, func(*frontendFDMemmapFile) { done <- struct{}{} })
		recordMappingRound2CPU(client, mf, mappingRound2Handle(21), nvgpu.P64(0x7000+i*0x1000))
	}
	for _, mf := range files {
		if err := mf.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	if got := mappingRound2Validities(client); !slices.Equal(got, []bool{false, false, false, false}) {
		t.Errorf("validity after close %v, want all false", got)
	}
	if got := len(client.cpuMappings); got != batch {
		t.Fatalf("records after close %d, want %d", got, batch)
	}
	clear(files)
	files = nil
	waitMappingRound2Finalizers(t, done, batch)
	runtime.KeepAlive(client)
}

// A shared mapping file closes for every client that has a record of it.
func TestMappingFileCloseAcrossClients(t *testing.T) {
	nvp, client1 := displayMappingTestClient(t)
	ctx := context.Background()
	client2 := &rootClient{resources: make(map[nvgpu.Handle]*object)}
	client2H := mappingRound2Handle(0xc1d00002)
	nvp.objAdd(ctx, client2, client2H, nvgpu.NV01_ROOT_CLIENT, client2, nvgpu.Handle{})
	nvp.objAdd(ctx, client2, mappingRound2Handle(1), nvgpu.NV01_DEVICE_0, &miscObject{}, client2H)
	nvp.objAdd(ctx, client2, mappingRound2Handle(21), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, mappingRound2Handle(1))
	mf := &frontendFDMemmapFile{nvp: nvp, hostFD: -1}
	recordMappingRound2CPU(client1, mf, mappingRound2Handle(21), 0x7000)
	recordMappingRound2CPU(client2, mf, mappingRound2Handle(21), 0x7000)
	if err := mf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := mappingRound2Validities(client1); !slices.Equal(got, []bool{false}) {
		t.Errorf("client 1 validity %v, want false", got)
	}
	if got := mappingRound2Validities(client2); !slices.Equal(got, []bool{false}) {
		t.Errorf("client 2 validity %v, want false", got)
	}
}

// A freed object's handle can be reused without reviving its old records.
func TestMappingIdentitiesRejectHandleReuse(t *testing.T) {
	nvp, client := displayMappingTestClient(t)
	ctx := context.Background()
	nvp.objAdd(ctx, client, mappingRound2Handle(20), nvgpu.NV50_MEMORY_VIRTUAL, &miscObject{}, mappingRound2Handle(1))
	client.recordKernelDMAMappingLocked(mappingRound2Handle(1), mappingRound2Handle(20), mappingRound2Handle(21), 0, 0x1000, 0x100000, 0)
	recordMappingRound2CPU(client, &frontendFDMemmapFile{}, mappingRound2Handle(21), 0x7000)
	nvp.objFree(ctx, client, mappingRound2Handle(21))
	nvp.objAdd(ctx, client, mappingRound2Handle(21), nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, mappingRound2Handle(1))
	if client.kernelDMAMappingValidLocked(&client.kernelDMAMappings[0]) {
		t.Errorf("kernel record revived by handle reuse")
	}
	if client.cpuMappingInRMLocked(&client.cpuMappings[0]) {
		t.Errorf("CPU record revived by handle reuse")
	}
	client.recordKernelDMAMappingLocked(mappingRound2Handle(1), mappingRound2Handle(20), mappingRound2Handle(21), 0, 0x1000, 0x200000, 0)
	if !client.kernelDMAMappingValidLocked(&client.kernelDMAMappings[1]) {
		t.Errorf("record of replacement object is invalid")
	}
}

// The VA-space handle uses the existing alignment gap and does not grow object
// or standalone miscObject allocations on 64-bit platforms.
func TestObjectFitsOriginalAllocationClass(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("object layout assertion is for 64-bit platforms")
	}
	var o object
	if got := unsafe.Offsetof(o.vaSpace); got != 28 {
		t.Errorf("vaSpace offset %d, want 28", got)
	}
	if got := unsafe.Offsetof(o.impl); got != 32 {
		t.Errorf("impl offset %d, want 32", got)
	}
	if got := unsafe.Offsetof(o.deps); got != 48 {
		t.Errorf("deps offset %d, want 48", got)
	}
	if got := unsafe.Sizeof(o); got != 80 {
		t.Errorf("object size %d, want 80", got)
	}
	if got := unsafe.Sizeof(miscObject{}); got != 80 {
		t.Errorf("miscObject size %d, want 80", got)
	}
}
