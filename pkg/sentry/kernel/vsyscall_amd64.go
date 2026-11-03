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

package kernel

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

// vsyscallKernelOutput returns the first output pointer of the vsyscall at
// addr, called with args, that is above TASK_SIZE_MAX, and true if there is
// one. Linux 7.0's emulate_vsyscall() checks the output pointers of
// gettimeofday, time and getcpu in this order with write_ok_or_segv(), whose
// access_ok() accepts a pointer up to TASK_SIZE_MAX whatever the size. Linux
// 6.6 and 6.8 accept any pointer below 1 << 63, and 6.1 also rejects a
// pointer whose output would end past TASK_SIZE_MAX.
func vsyscallKernelOutput(addr hostarch.Addr, args arch.SyscallArguments) (hostarch.Addr, bool) {
	var outputs []hostarch.Addr
	switch (uint64(addr) - linux.VSyscallStartAddr) >> 10 {
	case 0, 2:
		outputs = []hostarch.Addr{args[0].Pointer(), args[1].Pointer()}
	case 1:
		outputs = []hostarch.Addr{args[0].Pointer()}
	}
	for _, out := range outputs {
		if uint64(out) > uint64(linux.TaskSize) {
			return out, true
		}
	}
	return 0, false
}
