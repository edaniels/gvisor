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
	"gvisor.dev/gvisor/pkg/hostarch"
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
		{name: "platform stack fault", platformTrapno: linux.X86_TRAP_SS, platformErr: 3, wantTrapno: linux.X86_TRAP_SS, wantErr: 3, wantAddr: 0x1000},
		{name: "platform direct page fault", platformTrapno: linux.X86_TRAP_PF, platformErr: linux.X86_PF_USER, code: 2, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
		{name: "NMI fallback", platformTrapno: linux.X86_TRAP_NMI, code: 1, wantAddr: 0x1000},
		{name: "fallback direct page fault", code: 2, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
		{name: "fallback synchronous machine check address", code: 4, wantTrapno: linux.X86_TRAP_PF, wantErr: linux.X86_PF_USER, wantAddr: 0x2000},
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
