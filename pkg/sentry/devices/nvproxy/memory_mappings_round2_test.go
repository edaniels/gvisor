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
	"slices"
	"testing"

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

// An RM-reported failed map at a mapped address makes its memory ineligible,
// without changing records or affecting other memory.
func TestFailedCPUMapMakesSameAddressFilesIneligible(t *testing.T) {
	for _, tc := range []struct {
		name      string
		version   nvconf.DriverVersion
		status    uint32
		invokeErr error
		wantValid []bool
	}{
		{"RM failure on 580.196.07", nvconf.NewDriverVersion(580, 196, 7), nvgpu.NV_ERR_NO_MEMORY, nil, []bool{false, false, false, true}},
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
