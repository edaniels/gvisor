// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build amd64
// +build amd64

package arch

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

func TestRecordPageFault(t *testing.T) {
	tests := []struct {
		name           string
		addr           hostarch.Addr
		platformTrapno uint64
		platformErr    uint64
		at             hostarch.AccessType
		wantErr        uint64
	}{
		{
			name:           "platform present write",
			addr:           0x1000,
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
			at:             hostarch.Write,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
		},
		{
			name:           "platform instruction fetch",
			addr:           0x1000,
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER | linux.X86_PF_INSTR,
			at:             hostarch.Execute,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_INSTR,
		},
		{
			name:    "fallback write",
			addr:    0x1000,
			at:      hostarch.Write,
			wantErr: linux.X86_PF_USER | linux.X86_PF_WRITE,
		},
		{
			name:           "platform kernel address read",
			addr:           hostarch.Addr(linux.TaskSize),
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER,
			at:             hostarch.Read,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_PROT,
		},
		{
			name:           "platform kernel address write",
			addr:           hostarch.Addr(linux.TaskSize),
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER | linux.X86_PF_WRITE,
			at:             hostarch.Write,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			c.RecordPageFault(test.at, test.addr)
			if c.faultTrapno != linux.X86_TRAP_PF || c.faultErr != test.wantErr {
				t.Fatalf("fault metadata = (%d, %#x), want (%d, %#x)", c.faultTrapno, c.faultErr, linux.X86_TRAP_PF, test.wantErr)
			}
			if c.faultAddr != uint64(test.addr) {
				t.Fatalf("fault address = %#x, want %#x", c.faultAddr, uint64(test.addr))
			}
		})
	}
}

func TestInstructionFetchNeedsReadFault(t *testing.T) {
	tests := []struct {
		name           string
		platformTrapno uint64
		platformErr    uint64
		want           bool
	}{
		{name: "not present", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER | linux.X86_PF_INSTR, want: true},
		{name: "present", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER | linux.X86_PF_INSTR | linux.X86_PF_PROT, want: false},
		{name: "not a page fault", platformTrapno: linux.X86_TRAP_GP, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			if got := c.InstructionFetchNeedsReadFault(); got != test.want {
				t.Fatalf("InstructionFetchNeedsReadFault() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRecordTrap(t *testing.T) {
	tests := []struct {
		name           string
		platformTrapno uint64
		platformErr    uint64
		code           int32
		addr           hostarch.Addr
		wantTrapno     uint64
		wantErr        uint64
		wantAddr       uint64
	}{
		{
			name:           "platform page fault with nonstandard code",
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER | linux.X86_PF_PROT,
			code:           4, // SEGV_PKUERR.
			addr:           0x2000,
			wantTrapno:     linux.X86_TRAP_PF,
			wantErr:        linux.X86_PF_USER | linux.X86_PF_PROT,
			wantAddr:       0x2000,
		},
		{
			name:           "platform page fault with ordinary code preserves address",
			platformTrapno: linux.X86_TRAP_PF,
			platformErr:    linux.X86_PF_USER,
			code:           linux.SEGV_MAPERR,
			addr:           0x2000,
			wantTrapno:     linux.X86_TRAP_PF,
			wantErr:        linux.X86_PF_USER,
			wantAddr:       0x1000,
		},
		{
			name:           "platform general protection",
			platformTrapno: linux.X86_TRAP_GP,
			addr:           0x2000,
			wantTrapno:     linux.X86_TRAP_GP,
			wantAddr:       0x1000,
		},
		{
			name:       "fallback protection key fault",
			code:       4, // SEGV_PKUERR.
			addr:       0x2000,
			wantTrapno: linux.X86_TRAP_PF,
			wantErr:    linux.X86_PF_USER | linux.X86_PF_PROT | linux.X86_PF_PK,
			wantAddr:   0x2000,
		},
		{
			name:       "platform unavailable",
			addr:       0x2000,
			wantTrapno: linux.X86_TRAP_GP,
			wantAddr:   0x1000,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.faultTrapno, c.faultErr, c.faultAddr = linux.X86_TRAP_PF, 6, 0x1000
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			c.RecordTrap(test.addr, test.code)
			if c.faultTrapno != test.wantTrapno || c.faultErr != test.wantErr {
				t.Fatalf("fault metadata = (%d, %#x), want (%d, %#x)", c.faultTrapno, c.faultErr, test.wantTrapno, test.wantErr)
			}
			if c.faultAddr != test.wantAddr {
				t.Fatalf("fault address = %#x, want %#x", c.faultAddr, test.wantAddr)
			}
		})
	}
}

func TestRecordBusTrap(t *testing.T) {
	tests := []struct {
		name           string
		platformTrapno uint64
		platformErr    uint64
		code           int32
		wantTrapno     uint64
		wantErr        uint64
		wantAddr       uint64
	}{
		{name: "platform alignment check", platformTrapno: linux.X86_TRAP_AC, code: 1, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x1000},
		{name: "platform stack fault", platformTrapno: linux.X86_TRAP_SS, platformErr: 3, wantTrapno: linux.X86_TRAP_SS, wantErr: 3, wantAddr: 0x1000},
		{name: "platform unavailable", platformErr: 99, code: 1, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x1000},
		{name: "platform direct page fault", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER, code: 2, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
		{name: "NMI fallback", platformTrapno: linux.X86_TRAP_NMI, code: 1, wantAddr: 0x1000},
		{name: "fallback direct page fault", code: 2, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
		{name: "fallback synchronous machine check address", code: 4, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
		{name: "NMI with machine check address", platformTrapno: linux.X86_TRAP_NMI, code: 4, wantAddr: 0x1000},
		{name: "fallback alignment check", code: 1, wantTrapno: linux.X86_TRAP_AC, wantAddr: 0x1000},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var c Context64
			c.faultTrapno, c.faultErr, c.faultAddr = linux.X86_TRAP_PF, 6, 0x1000
			c.SetPlatformTrap(test.platformTrapno, test.platformErr)
			c.RecordBusTrap(0x2000, test.code)
			if c.faultTrapno != test.wantTrapno || c.faultErr != test.wantErr {
				t.Fatalf("fault metadata = (%d, %#x), want (%d, %#x)", c.faultTrapno, c.faultErr, test.wantTrapno, test.wantErr)
			}
			if c.faultAddr != test.wantAddr {
				t.Fatalf("fault address = %#x, want %#x", c.faultAddr, test.wantAddr)
			}
		})
	}
}

func TestFaultMetadataFork(t *testing.T) {
	cpuid.Initialize()
	c := Context64{State: State{
		fpState:     fpu.NewState(),
		faultTrapno: linux.X86_TRAP_PF,
		faultErr:    linux.X86_PF_USER | linux.X86_PF_WRITE,
		faultAddr:   0x1000,
	}}
	got := c.Fork()
	if got.faultTrapno != c.faultTrapno || got.faultErr != c.faultErr || got.faultAddr != c.faultAddr {
		t.Fatalf("forked fault metadata = (%d, %#x, %#x), want (%d, %#x, %#x)", got.faultTrapno, got.faultErr, got.faultAddr, c.faultTrapno, c.faultErr, c.faultAddr)
	}
}

func TestFaultMetadataExec(t *testing.T) {
	old := Context64{State: State{
		faultTrapno:     linux.X86_TRAP_PF,
		faultErr:        linux.X86_PF_USER | linux.X86_PF_WRITE,
		faultAddr:       0x1000,
		platformTrapno:  99,
		platformTrapErr: 100,
	}}
	var got Context64
	got.InheritFaultMetadataFrom(&old)
	if got.faultTrapno != old.faultTrapno || got.faultErr != old.faultErr || got.faultAddr != old.faultAddr {
		t.Fatalf("exec fault metadata = (%d, %#x, %#x), want (%d, %#x, %#x)", got.faultTrapno, got.faultErr, got.faultAddr, old.faultTrapno, old.faultErr, old.faultAddr)
	}
	if got.platformTrapno != 0 || got.platformTrapErr != 0 {
		t.Fatalf("exec platform metadata = (%d, %#x), want (0, 0)", got.platformTrapno, got.platformTrapErr)
	}
}
