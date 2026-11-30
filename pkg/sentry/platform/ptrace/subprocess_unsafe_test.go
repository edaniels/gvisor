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
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

// testRSeqSignature is the abort signature of the rseq area that the test
// registers.
const testRSeqSignature = 0x53053053

// testRSeqBuffer holds the rseq area that the test registers. It is a global
// so that it outlives the thread that registers it.
var testRSeqBuffer [2 * linux.AlignOfRSeq]byte

// registerRSeq registers an rseq area for the current thread, as glibc does for
// every thread in a process that links with cgo. It returns nil if the thread
// already has an area, ENOSYS if the kernel lacks rseq, and EPERM if a seccomp
// filter denies rseq. The kernel itself returns EPERM only to a thread that
// registers its current area again with another signature, which no thread
// does with testRSeqBuffer.
func registerRSeq() error {
	addr := uintptr(unsafe.Pointer(&testRSeqBuffer[0]))
	addr = (addr + linux.AlignOfRSeq - 1) &^ (linux.AlignOfRSeq - 1)
	_, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, addr, linux.SizeOfRSeq, 0, testRSeqSignature, 0, 0)
	switch errno {
	case 0, unix.EBUSY, unix.EINVAL:
		return nil
	default:
		return errno
	}
}

// errStubKeptRSeq is returned by createStubWithRSeq when the stub still has the
// rseq area it inherited.
var errStubKeptRSeq = errors.New("stub kept the rseq area it inherited")

// createStubWithRSeq creates a stub from a thread with a registered rseq area.
// It returns ENOSYS if the kernel lacks rseq, EPERM if rseq is denied, EIO if
// the kernel lacks PTRACE_GET_RSEQ_CONFIGURATION, and errStubKeptRSeq if the
// stub still has an rseq area.
func createStubWithRSeq() (*thread, error) {
	if err := registerRSeq(); err != nil {
		return nil, err
	}
	stub, err := createStub()
	if err != nil {
		return nil, err
	}
	var conf linux.PtraceRSeqConfiguration
	if err := stub.getRSeqConfiguration(&conf); err != nil {
		return nil, err
	}
	if conf.RSeqABIPointer != 0 {
		return nil, errStubKeptRSeq
	}
	return stub, nil
}

// TestStubForkedWithRSeqCreatesThreadsAfterUnmap checks that a stub forked from
// a thread with a registered rseq area drops the area and can create threads
// after it unmaps the address space it inherited.
func TestStubForkedWithRSeqCreatesThreadsAfterUnmap(t *testing.T) {
	if _, err := New(); err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Keep the test on its own thread, so that the stub must create a new
	// thread to serve the goroutine below.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	sp, err := newSubprocess(createStubWithRSeq)
	switch err {
	case nil:
	case unix.ENOSYS:
		t.Skip("kernel lacks rseq")
	case unix.EPERM:
		t.Skip("rseq is denied")
	case unix.EIO:
		t.Skip("kernel lacks PTRACE_GET_RSEQ_CONFIGURATION")
	default:
		t.Fatalf("newSubprocess failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		sp.unmap()
		close(done)
	}()
	<-done
}

// injectFaultingSyscall creates a stub and injects a munmap of the stub's code
// into it, so that the stub faults when the syscall returns. It returns the
// value that the injection panicked with, or an error if the stub cannot be
// created or the injection returns.
//
// The runtime OS thread must be locked, and must stay alive until the process
// exits, since the kernel kills the stub when its tracer exits and the stub's
// exit signal is SIGKILL.
func injectFaultingSyscall() (panicValue any, err error) {
	stub, err := createStub()
	if err != nil {
		return nil, fmt.Errorf("createStub failed: %w", err)
	}
	defer func() {
		panicValue = recover()
	}()
	_, err = stub.syscallIgnoreInterrupt(
		&stub.initRegs,
		unix.SYS_MUNMAP,
		arch.SyscallArgument{Value: stubStart},
		arch.SyscallArgument{Value: stubEnd - stubStart})
	return nil, fmt.Errorf("munmap of the stub code returned %v without a fault", err)
}

// TestStubFaultInInjectedSyscallPanics checks that a stub that faults during an
// injected syscall makes the injection panic instead of resuming the stub into
// the same fault.
func TestStubFaultInInjectedSyscallPanics(t *testing.T) {
	if _, err := New(); err != nil {
		t.Fatalf("New failed: %v", err)
	}

	type result struct {
		panicValue any
		err        error
	}
	results := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		panicValue, err := injectFaultingSyscall()
		results <- result{panicValue, err}
		// Block with the thread locked, so that the stub stays stopped
		// instead of dying and killing the test process.
		select {}
	}()
	select {
	case r := <-results:
		if r.panicValue == nil {
			t.Fatalf("injection did not panic: %v", r.err)
		}
		if msg := fmt.Sprint(r.panicValue); !strings.Contains(msg, "faulted during an injected syscall") {
			t.Errorf("injection panicked with %q, want a stub fault", msg)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("injection did not return or panic within 10s")
	}
}

// TestIsFault checks which signals and signal codes count as faults of a stub
// thread.
func TestIsFault(t *testing.T) {
	const (
		segvMapErr  = 1 // SEGV_MAPERR
		busAdrErr   = 2 // BUS_ADRERR
		busMCEErrAR = 4 // BUS_MCEERR_AR
		illIllOpc   = 1 // ILL_ILLOPC
	)
	for _, test := range []struct {
		name string
		sig  unix.Signal
		code int32
		want bool
	}{
		{"segv_kernel", unix.SIGSEGV, linux.SI_KERNEL, true},
		{"segv_maperr", unix.SIGSEGV, segvMapErr, true},
		{"bus_adrerr", unix.SIGBUS, busAdrErr, true},
		{"bus_mceerr_ar", unix.SIGBUS, busMCEErrAR, true},
		{"ill_illopc", unix.SIGILL, illIllOpc, true},
		{"segv_user", unix.SIGSEGV, linux.SI_USER, false},
		{"segv_queue", unix.SIGSEGV, linux.SI_QUEUE, false},
		{"segv_tkill", unix.SIGSEGV, linux.SI_TKILL, false},
		{"bus_tkill", unix.SIGBUS, linux.SI_TKILL, false},
		{"ill_user", unix.SIGILL, linux.SI_USER, false},
		{"bus_mceerr_ao", unix.SIGBUS, linux.BUS_MCEERR_AO, false},
		{"chld_exited", unix.SIGCHLD, linux.CLD_EXITED, false},
		{"chld_kernel", unix.SIGCHLD, linux.SI_KERNEL, false},
		{"usr1_kernel", unix.SIGUSR1, linux.SI_KERNEL, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isFault(test.sig, test.code); got != test.want {
				t.Errorf("isFault(%v, %d) = %t, want %t", test.sig, test.code, got, test.want)
			}
		})
	}
}
