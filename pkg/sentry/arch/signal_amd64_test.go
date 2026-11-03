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

//go:build amd64
// +build amd64

package arch

import (
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

func TestMain(m *testing.M) {
	cpuid.Initialize()
	os.Exit(m.Run())
}

// fault is the trap number, error code and address that a Context64 records
// for its signal frames.
type fault struct {
	trapno uint64
	err    uint64
	addr   uint64
}

// recordedFault returns the fault that c records for its signal frames.
func recordedFault(c *Context64) fault {
	return fault{trapno: c.faultTrapno, err: c.faultErr, addr: c.faultAddr}
}

// signalInfo returns a SignalInfo for signo with si_code code and si_addr
// addr.
func signalInfo(signo linux.Signal, code int32, addr uint64) *linux.SignalInfo {
	info := &linux.SignalInfo{Signo: int32(signo), Code: code}
	info.SetAddr(addr)
	return info
}

// lastPageFault is the fault that each case records before RecordTrap, so
// that the cases can tell which fields RecordTrap replaces.
var lastPageFault = fault{trapno: linux.X86_TRAP_PF, err: linux.X86_PF_USER | linux.X86_PF_WRITE, addr: 0x1000}

// TestRecordTrapWithoutPlatformTrap checks that a signal that the platform
// reports no trap for records the trap for which Linux raises it.
func TestRecordTrapWithoutPlatformTrap(t *testing.T) {
	for _, tc := range []struct {
		name string
		info *linux.SignalInfo
		want fault
	}{
		{
			name: "general_protection_fault",
			info: signalInfo(linux.SIGSEGV, linux.SI_KERNEL, 0),
			want: fault{trapno: linux.X86_TRAP_GP, addr: lastPageFault.addr},
		},
		{
			name: "invalid_opcode",
			info: signalInfo(linux.SIGILL, 2, 0x2000),
			want: fault{trapno: linux.X86_TRAP_UD, addr: lastPageFault.addr},
		},
		{
			name: "divide_error",
			info: signalInfo(linux.SIGFPE, linux.FPE_INTDIV, 0x2000),
			want: fault{trapno: linux.X86_TRAP_DE, addr: lastPageFault.addr},
		},
		{
			name: "simd_floating_point_exception",
			info: signalInfo(linux.SIGFPE, 3, 0x2000),
			want: fault{trapno: linux.X86_TRAP_XF, addr: lastPageFault.addr},
		},
		{
			name: "breakpoint",
			info: signalInfo(linux.SIGTRAP, linux.SI_KERNEL, 0),
			want: fault{trapno: linux.X86_TRAP_BP, addr: lastPageFault.addr},
		},
		{
			name: "single_step",
			info: signalInfo(linux.SIGTRAP, linux.TRAP_TRACE, 0x2000),
			want: fault{trapno: linux.X86_TRAP_DB, addr: lastPageFault.addr},
		},
		{
			name: "alignment_check",
			info: signalInfo(linux.SIGBUS, linux.BUS_ADRALN, 0),
			want: fault{trapno: linux.X86_TRAP_AC, addr: lastPageFault.addr},
		},
		{
			name: "stack_segment_fault",
			info: signalInfo(linux.SIGBUS, linux.SI_KERNEL, 0),
			want: fault{trapno: linux.X86_TRAP_SS, addr: lastPageFault.addr},
		},
		{
			name: "host_page_fault",
			info: signalInfo(linux.SIGBUS, linux.BUS_ADRERR, 0x3000),
			want: fault{trapno: linux.X86_TRAP_PF, err: linux.X86_PF_USER, addr: 0x3000},
		},
		{
			name: "sent_by_kill",
			info: signalInfo(linux.SIGSEGV, linux.SI_USER, 0),
			want: lastPageFault,
		},
		{
			name: "sent_by_tgkill",
			info: signalInfo(linux.SIGBUS, linux.SI_TKILL, 0),
			want: lastPageFault,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(AMD64)
			c.RecordPageFault(hostarch.Write, 0x1000, false /* present */)
			c.RecordTrap(tc.info)
			if got := recordedFault(c); got != tc.want {
				t.Errorf("RecordTrap(%+v) recorded %+v, want %+v", tc.info, got, tc.want)
			}
		})
	}
}

// TestRecordTrapWithPlatformTrap checks that a signal that the platform
// reports a trap for records that trap, and the signal's address for a page
// fault.
func TestRecordTrapWithPlatformTrap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trapno  uint64
		trapErr uint64
		info    *linux.SignalInfo
		want    fault
	}{
		{
			name:    "general_protection_fault",
			trapno:  linux.X86_TRAP_GP,
			trapErr: 0x29<<3 | 2,
			info:    signalInfo(linux.SIGSEGV, linux.SI_KERNEL, 0),
			want:    fault{trapno: linux.X86_TRAP_GP, err: 0x29<<3 | 2, addr: lastPageFault.addr},
		},
		{
			name:    "divide_error",
			trapno:  linux.X86_TRAP_DE,
			trapErr: 0,
			info:    signalInfo(linux.SIGFPE, linux.FPE_INTDIV, 0x2000),
			want:    fault{trapno: linux.X86_TRAP_DE, addr: lastPageFault.addr},
		},
		{
			name:    "host_page_fault_on_present_page",
			trapno:  linux.X86_TRAP_PF,
			trapErr: linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
			info:    signalInfo(linux.SIGBUS, linux.BUS_ADRERR, 0x3000),
			want:    fault{trapno: linux.X86_TRAP_PF, err: linux.X86_PF_USER | linux.X86_PF_WRITE, addr: 0x3000},
		},
		{
			name:    "host_page_fault_on_kernel_address",
			trapno:  linux.X86_TRAP_PF,
			trapErr: linux.X86_PF_USER | linux.X86_PF_INSTR,
			info:    signalInfo(linux.SIGSEGV, 1, uint64(linux.TaskSize)),
			want:    fault{trapno: linux.X86_TRAP_PF, err: linux.X86_PF_USER | linux.X86_PF_INSTR | linux.X86_PF_PROT, addr: uint64(linux.TaskSize)},
		},
		{
			name:    "sent_by_tgkill",
			trapno:  linux.X86_TRAP_GP,
			trapErr: 0x29<<3 | 2,
			info:    signalInfo(linux.SIGSEGV, linux.SI_TKILL, 0),
			want:    lastPageFault,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(AMD64)
			c.RecordPageFault(hostarch.Write, 0x1000, false /* present */)
			c.SetPlatformTrap(tc.trapno, tc.trapErr)
			c.RecordTrap(tc.info)
			if got := recordedFault(c); got != tc.want {
				t.Errorf("RecordTrap(%+v) recorded %+v, want %+v", tc.info, got, tc.want)
			}
		})
	}
}

// TestRecordTrapWithoutException checks that a signal that the platform
// reports no exception for records nothing.
func TestRecordTrapWithoutException(t *testing.T) {
	c := New(AMD64)
	c.RecordPageFault(hostarch.Write, 0x1000, false /* present */)
	c.SetPlatformNoTrap()
	info := signalInfo(linux.SIGBUS, linux.BUS_ADRERR, 0)
	c.RecordTrap(info)
	if got := recordedFault(c); got != lastPageFault {
		t.Errorf("RecordTrap(%+v) recorded %+v, want %+v", info, got, lastPageFault)
	}
}

// TestRecordPageFaultErrorCode checks the error code that RecordPageFault
// records for each access type, address and presence of the page.
func TestRecordPageFaultErrorCode(t *testing.T) {
	const userAddr = 0x1000
	for _, tc := range []struct {
		name    string
		at      hostarch.AccessType
		addr    hostarch.Addr
		present bool
		want    uint64
	}{
		{
			name: "read",
			at:   hostarch.Read,
			addr: userAddr,
			want: linux.X86_PF_USER,
		},
		{
			name: "write",
			at:   hostarch.Write,
			addr: userAddr,
			want: linux.X86_PF_USER | linux.X86_PF_WRITE,
		},
		{
			name: "instruction_fetch",
			at:   hostarch.Execute,
			addr: userAddr,
			want: linux.X86_PF_USER | linux.X86_PF_INSTR,
		},
		{
			name: "kernel_address",
			at:   hostarch.Read,
			addr: hostarch.Addr(linux.TaskSize),
			want: linux.X86_PF_USER | linux.X86_PF_PROT,
		},
		{
			name:    "write_to_present_page",
			at:      hostarch.Write,
			addr:    userAddr,
			present: true,
			want:    linux.X86_PF_USER | linux.X86_PF_WRITE | linux.X86_PF_PROT,
		},
		{
			name:    "instruction_fetch_from_present_page",
			at:      hostarch.Execute,
			addr:    userAddr,
			present: true,
			want:    linux.X86_PF_USER | linux.X86_PF_INSTR | linux.X86_PF_PROT,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(AMD64)
			// A platform page fault on a present page must not set the bit.
			c.SetPlatformTrap(linux.X86_TRAP_PF, linux.X86_PF_USER|linux.X86_PF_PROT)
			c.RecordPageFault(tc.at, tc.addr, tc.present)
			want := fault{trapno: linux.X86_TRAP_PF, err: tc.want, addr: uint64(tc.addr)}
			if got := recordedFault(c); got != want {
				t.Errorf("RecordPageFault(%+v, %#x, %t) recorded %+v, want %+v", tc.at, tc.addr, tc.present, got, want)
			}
		})
	}
}

// TestRecordUserWriteFault checks that RecordUserWriteFault records a page
// fault with only the user and write bits, also for a kernel address.
func TestRecordUserWriteFault(t *testing.T) {
	c := New(AMD64)
	addr := hostarch.Addr(linux.TaskSize)
	c.RecordUserWriteFault(addr)
	want := fault{trapno: linux.X86_TRAP_PF, err: linux.X86_PF_USER | linux.X86_PF_WRITE, addr: uint64(addr)}
	if got := recordedFault(c); got != want {
		t.Errorf("RecordUserWriteFault(%#x) recorded %+v, want %+v", addr, got, want)
	}
}

// TestFPECode checks the si_code that X87FPECode and SIMDFPECode return for the
// pending unmasked floating point exceptions.
func TestFPECode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cwd     uint16
		swd     uint16
		mxcsr   uint32
		wantX87 int32
		wantSSE int32
	}{
		{
			name:  "none_pending",
			cwd:   0x37f,
			mxcsr: 0x1f80,
		},
		{
			name:  "masked_divide_by_zero",
			cwd:   0x37f,
			swd:   0x4,
			mxcsr: 0x1f80 | 0x4,
		},
		{
			name:    "divide_by_zero",
			cwd:     0x37f &^ 0x4,
			swd:     0x4,
			mxcsr:   (0x1f80 &^ (0x4 << 7)) | 0x4,
			wantX87: linux.FPE_FLTDIV,
			wantSSE: linux.FPE_FLTDIV,
		},
		{
			name:    "invalid_operation_first",
			cwd:     0x37f &^ 0x5,
			swd:     0x5,
			mxcsr:   (0x1f80 &^ (0x5 << 7)) | 0x5,
			wantX87: linux.FPE_FLTINV,
			wantSSE: linux.FPE_FLTINV,
		},
		{
			name:    "overflow",
			cwd:     0x37f &^ 0x8,
			swd:     0x8,
			mxcsr:   (0x1f80 &^ (0x8 << 7)) | 0x8,
			wantX87: linux.FPE_FLTOVF,
			wantSSE: linux.FPE_FLTOVF,
		},
		{
			name:    "underflow",
			cwd:     0x37f &^ 0x10,
			swd:     0x10,
			mxcsr:   (0x1f80 &^ (0x10 << 7)) | 0x10,
			wantX87: linux.FPE_FLTUND,
			wantSSE: linux.FPE_FLTUND,
		},
		{
			name:    "denormal",
			cwd:     0x37f &^ 0x2,
			swd:     0x2,
			mxcsr:   (0x1f80 &^ (0x2 << 7)) | 0x2,
			wantX87: linux.FPE_FLTUND,
			wantSSE: linux.FPE_FLTUND,
		},
		{
			name:    "precision",
			cwd:     0x37f &^ 0x20,
			swd:     0x20,
			mxcsr:   (0x1f80 &^ (0x20 << 7)) | 0x20,
			wantX87: linux.FPE_FLTRES,
			wantSSE: linux.FPE_FLTRES,
		},
		{
			name:    "divide_by_zero_before_overflow",
			cwd:     0x37f &^ 0xc,
			swd:     0xc,
			mxcsr:   (0x1f80 &^ (0xc << 7)) | 0xc,
			wantX87: linux.FPE_FLTDIV,
			wantSSE: linux.FPE_FLTDIV,
		},
		{
			name:    "overflow_before_underflow",
			cwd:     0x37f &^ 0x18,
			swd:     0x18,
			mxcsr:   (0x1f80 &^ (0x18 << 7)) | 0x18,
			wantX87: linux.FPE_FLTOVF,
			wantSSE: linux.FPE_FLTOVF,
		},
		{
			name:    "overflow_before_denormal",
			cwd:     0x37f &^ 0xa,
			swd:     0xa,
			mxcsr:   (0x1f80 &^ (0xa << 7)) | 0xa,
			wantX87: linux.FPE_FLTOVF,
			wantSSE: linux.FPE_FLTOVF,
		},
		{
			name:    "underflow_before_precision",
			cwd:     0x37f &^ 0x30,
			swd:     0x30,
			mxcsr:   (0x1f80 &^ (0x30 << 7)) | 0x30,
			wantX87: linux.FPE_FLTUND,
			wantSSE: linux.FPE_FLTUND,
		},
		{
			name:    "denormal_before_precision",
			cwd:     0x37f &^ 0x22,
			swd:     0x22,
			mxcsr:   (0x1f80 &^ (0x22 << 7)) | 0x22,
			wantX87: linux.FPE_FLTUND,
			wantSSE: linux.FPE_FLTUND,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := make(fpu.State, 512)
			hostarch.ByteOrder.PutUint16(fp[0:2], tc.cwd)
			hostarch.ByteOrder.PutUint16(fp[2:4], tc.swd)
			hostarch.ByteOrder.PutUint32(fp[24:28], tc.mxcsr)
			if got := X87FPECode(fp); got != tc.wantX87 {
				t.Errorf("X87FPECode() = %d, want %d", got, tc.wantX87)
			}
			if got := SIMDFPECode(fp); got != tc.wantSSE {
				t.Errorf("SIMDFPECode() = %d, want %d", got, tc.wantSSE)
			}
		})
	}
}

// TestForkKeepsLastFault checks that a forked context records the same fault
// as its parent.
func TestForkKeepsLastFault(t *testing.T) {
	c := New(AMD64)
	c.RecordPageFault(hostarch.Write, 0x1000, false /* present */)
	if got := recordedFault(c.Fork()); got != lastPageFault {
		t.Errorf("Fork() recorded %+v, want %+v", got, lastPageFault)
	}
}
