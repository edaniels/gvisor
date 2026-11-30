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

package ptrace

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/platform/ptrace/stubfilter"
)

// TestStubFilterPrecompiled checks that the precompiled stub programs have
// the same bytecode as freshly compiled ones.
func TestStubFilterPrecompiled(t *testing.T) {
	for _, defaultAction := range stubfilter.DefaultActions {
		name := stubfilter.ProgramName(defaultAction)
		t.Run(name, func(t *testing.T) {
			want, _, err := stubfilter.Program(defaultAction).Build()
			if err != nil {
				t.Fatalf("cannot build program: %v", err)
			}
			program, ok := GetPrecompiled(name)
			if !ok {
				t.Fatalf("precompiled program not found")
			}
			got, err := program.RenderInstructions(nil)
			if err != nil {
				t.Fatalf("cannot render precompiled program: %v", err)
			}
			if !slices.Equal(got, want) {
				t.Errorf("precompiled program differs from compiled program:\ngot:  %v\nwant: %v", got, want)
			}
		})
	}
}

// rseqFlagSliceExtDefaultOn is RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, which registers
// an rseq area with time slice extensions enabled.
const rseqFlagSliceExtDefaultOn = 1 << 1

// TestStubFilterAllowsOnlyRSeqUnregister checks that the precompiled stub
// programs allow rseq only to unregister an area.
func TestStubFilterAllowsOnlyRSeqUnregister(t *testing.T) {
	for _, test := range []struct {
		name          string
		defaultAction seccomp.Action
		flags         uint64
		want          linux.BPFAction
	}{
		{"unregister", seccomp.KillThread, linux.RSEQ_FLAG_UNREGISTER, linux.SECCOMP_RET_ALLOW},
		{"register", seccomp.KillThread, 0, linux.SECCOMP_RET_KILL_THREAD},
		{"register_slice_ext", seccomp.KillThread, rseqFlagSliceExtDefaultOn, linux.SECCOMP_RET_KILL_THREAD},
		{"unregister_slice_ext", seccomp.KillThread, linux.RSEQ_FLAG_UNREGISTER | rseqFlagSliceExtDefaultOn, linux.SECCOMP_RET_KILL_THREAD},
		{"probe_unregister", seccomp.ReturnError, linux.RSEQ_FLAG_UNREGISTER, linux.SECCOMP_RET_ALLOW},
		{"probe_register", seccomp.ReturnError, 0, linux.SECCOMP_RET_ERRNO},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := stubfilter.ProgramName(test.defaultAction)
			program, ok := GetPrecompiled(name)
			if !ok {
				t.Fatalf("precompiled program %q not found", name)
			}
			instrs, err := program.RenderInstructions(nil)
			if err != nil {
				t.Fatalf("cannot render precompiled program: %v", err)
			}
			prog, err := bpf.Compile(instrs, true)
			if err != nil {
				t.Fatalf("cannot compile program: %v", err)
			}
			data := linux.SeccompData{
				Nr:                 unix.SYS_RSEQ,
				Arch:               seccomp.LINUX_AUDIT_ARCH,
				InstructionPointer: 0x7fffffffe048,
				Args:               [6]uint64{0x7f0000001000, linux.SizeOfRSeq, test.flags, 0x53053053},
			}
			buf := make([]byte, data.SizeBytes())
			got, err := bpf.Exec[bpf.NativeEndian](prog, seccomp.DataAsBPFInput(&data, buf))
			if err != nil {
				t.Fatalf("cannot execute program: %v", err)
			}
			if action := linux.BPFAction(got) & linux.SECCOMP_RET_ACTION_FULL; action != test.want {
				t.Errorf("got action %v, want %v", action, test.want)
			}
		})
	}
}
