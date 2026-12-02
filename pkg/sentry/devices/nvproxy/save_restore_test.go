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
	"io"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/state"
)

// TestSaveFailsWithMiscObject checks that saving nvproxy returns an error,
// rather than crashing, while a client holds memory that nvproxy tracks as a
// miscObject. nvproxy tracks NV_ESC_RM_VID_HEAP_CONTROL allocations and
// NV_ESC_RM_ALLOC_MEMORY of the classes that use neither the FD nor the
// address this way.
func TestSaveFailsWithMiscObject(t *testing.T) {
	for _, tc := range []struct {
		name    string
		class   nvgpu.ClassID
		wantErr bool
	}{
		{"client only", 0, false},
		{"NV01_MEMORY_SYSTEM", nvgpu.NV01_MEMORY_SYSTEM, true},
		{"NV01_MEMORY_LOCAL_USER", nvgpu.NV01_MEMORY_LOCAL_USER, true},
		{"NV50_MEMORY_VIRTUAL", nvgpu.NV50_MEMORY_VIRTUAL, true},
		{"NV01_MEMORY_SYSTEM_DYNAMIC", nvgpu.NV01_MEMORY_SYSTEM_DYNAMIC, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
			hClient := nvgpu.Handle{Val: 0xc1d00001}
			client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
			nvp.objAdd(ctx, client, hClient, nvgpu.NV01_ROOT_CLIENT, client, nvgpu.Handle{})
			nvp.clients[hClient] = client
			if tc.class != 0 {
				nvp.objAdd(ctx, client, nvgpu.Handle{Val: 0xcaf00001}, tc.class, &miscObject{}, hClient)
			}

			_, err := state.Save(t.Context(), io.Discard, nvp)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("state.Save failed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "is not restorable") {
				t.Errorf("state.Save returned %v, want an error that the object is not restorable", err)
			}
		})
	}
}
