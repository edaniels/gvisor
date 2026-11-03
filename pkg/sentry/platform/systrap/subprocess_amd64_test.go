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

package systrap

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
)

// TestReadHostTrapValid checks which signals readHostTrap takes the host's
// trap number and error code for.
func TestReadHostTrapValid(t *testing.T) {
	const userRIP = 0x1000
	for _, tc := range []struct {
		name   string
		signo  linux.Signal
		code   int32
		rip    uint64
		trapno uint64
		want   bool
	}{
		{
			name:   "general_protection_fault",
			signo:  linux.SIGSEGV,
			code:   linux.SI_KERNEL,
			rip:    userRIP,
			trapno: linux.X86_TRAP_GP,
			want:   true,
		},
		{
			name:   "page_fault",
			signo:  linux.SIGSEGV,
			code:   1, // SEGV_MAPERR
			rip:    userRIP,
			trapno: linux.X86_TRAP_PF,
			want:   true,
		},
		{
			name:   "interrupt_with_stale_general_protection_fault",
			signo:  linux.SIGCHLD,
			code:   linux.SI_KERNEL,
			rip:    userRIP,
			trapno: linux.X86_TRAP_GP,
			want:   false,
		},
		{
			name:   "seccomp_syscall",
			signo:  linux.SIGSYS,
			code:   1, // SYS_SECCOMP
			rip:    userRIP,
			trapno: 0,
			want:   false,
		},
		{
			name:   "sent_by_process",
			signo:  linux.SIGSEGV,
			code:   linux.SI_USER,
			rip:    userRIP,
			trapno: linux.X86_TRAP_GP,
			want:   false,
		},
		{
			name:   "vsyscall_page",
			signo:  linux.SIGSEGV,
			code:   linux.SI_KERNEL,
			rip:    linux.VSyscallStartAddr + 0x100,
			trapno: linux.X86_TRAP_GP,
			want:   false,
		},
		{
			name:   "vsyscall_page_fault",
			signo:  linux.SIGSEGV,
			code:   1, // SEGV_MAPERR
			rip:    linux.VSyscallStartAddr + 0x400,
			trapno: linux.X86_TRAP_PF,
			want:   true,
		},
		{
			name:   "vsyscall_page_si_kernel_with_stale_page_fault",
			signo:  linux.SIGSEGV,
			code:   linux.SI_KERNEL,
			rip:    linux.VSyscallStartAddr + 0x100,
			trapno: linux.X86_TRAP_PF,
			want:   false,
		},
		{
			name:   "si_kernel_with_stale_page_fault",
			signo:  linux.SIGSEGV,
			code:   linux.SI_KERNEL,
			rip:    userRIP,
			trapno: linux.X86_TRAP_PF,
			want:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &sysmsg.ThreadContext{SigTrapno: tc.trapno}
			regs := &arch.Registers{}
			regs.Rip = tc.rip
			info := &linux.SignalInfo{Signo: int32(tc.signo), Code: tc.code}
			if got := readHostTrap(ctx, regs, info); got.valid != tc.want {
				t.Errorf("readHostTrap(%+v) valid = %t, want %t", info, got.valid, tc.want)
			}
		})
	}
}
