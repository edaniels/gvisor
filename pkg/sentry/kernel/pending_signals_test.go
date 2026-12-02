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

package kernel

import (
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

func TestAnyFatalPending(t *testing.T) {
	// customHandler is any non-SIG_DFL handler: what a signal looks like once
	// the app has installed its own disposition for it.
	customHandler := linux.SigAction{Handler: 1}

	for _, test := range []struct {
		name       string
		pendingSet uint64
		mask       linux.SignalSet
		actions    map[linux.Signal]linux.SigAction
		want       bool
	}{
		{
			name:       "empty pendingSet",
			pendingSet: 0,
			want:       false,
		},
		{
			name:       "SIGKILL is always fatal",
			pendingSet: uint64(linux.SignalSetOf(linux.SIGKILL)),
			want:       true,
		},
		{
			name:       "default-disposition SIGTERM is fatal",
			pendingSet: uint64(linux.SignalSetOf(linux.SIGTERM)),
			want:       true,
		},
		{
			name:       "SIGTERM with a custom handler is not fatal",
			pendingSet: uint64(linux.SignalSetOf(linux.SIGTERM)),
			actions:    map[linux.Signal]linux.SigAction{linux.SIGTERM: customHandler},
			want:       false,
		},
		{
			name:       "ignored-by-default SIGCHLD is not fatal",
			pendingSet: uint64(linux.SignalSetOf(linux.SIGCHLD)),
			want:       false,
		},
		{
			name:       "core-dump-default SIGQUIT is not fatal (deferred until thaw)",
			pendingSet: uint64(linux.SignalSetOf(linux.SIGQUIT)),
			want:       false,
		},
		{
			name:       "a lower-numbered non-fatal signal doesn't hide a higher-numbered fatal one",
			pendingSet: uint64(linux.MakeSignalSet(linux.SIGUSR1, linux.SIGTERM)), // SIGUSR1(10) < SIGTERM(15)
			actions:    map[linux.Signal]linux.SigAction{linux.SIGUSR1: customHandler},
			want:       true,
		},
		{
			name:       "the only fatal signal is masked (blocked)",
			pendingSet: uint64(linux.SignalSetOf(linux.SIGTERM)),
			mask:       linux.SignalSetOf(linux.SIGTERM),
			want:       false,
		},
		{
			name:       "mask does not affect unrelated bits",
			pendingSet: uint64(linux.MakeSignalSet(linux.SIGUSR1, linux.SIGTERM)),
			mask:       linux.SignalSetOf(linux.SIGUSR1),
			want:       true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := anyFatalPending(test.pendingSet, test.mask, test.actions); got != test.want {
				t.Errorf("anyFatalPending(%#x, %#x, %v) = %v, want %v", test.pendingSet, test.mask, test.actions, got, test.want)
			}
		})
	}
}

// segvMapErr is the si_code of a SIGSEGV for an unmapped address.
const segvMapErr = 1

// queuedSignal is a signal that a test enqueues in a pendingSignals.
type queuedSignal struct {
	sig  linux.Signal
	code int32
}

// enqueueAll returns a pendingSignals holding signals, enqueued in order.
func enqueueAll(t *testing.T, signals []queuedSignal) *pendingSignals {
	var p pendingSignals
	for _, s := range signals {
		if !p.enqueue(&linux.SignalInfo{Signo: int32(s.sig), Code: s.code}, nil) {
			t.Fatalf("enqueue(%v) failed", s.sig)
		}
	}
	return &p
}

func TestDequeueTakesSynchronousSignalsFirst(t *testing.T) {
	for _, test := range []struct {
		name    string
		signals []queuedSignal
		mask    linux.SignalSet
		want    []linux.Signal
	}{
		{
			name:    "lowest-numbered signal first without synchronous signals",
			signals: []queuedSignal{{linux.SIGTERM, linux.SI_USER}, {linux.SIGUSR1, linux.SI_USER}},
			want:    []linux.Signal{linux.SIGUSR1, linux.SIGTERM},
		},
		{
			name:    "sent SIGSEGV before lower-numbered SIGUSR1",
			signals: []queuedSignal{{linux.SIGUSR1, linux.SI_TKILL}, {linux.SIGSEGV, linux.SI_TKILL}},
			want:    []linux.Signal{linux.SIGSEGV, linux.SIGUSR1},
		},
		{
			name:    "SIGSYS before lower-numbered SIGUSR1 and real-time signals",
			signals: []queuedSignal{{linux.FirstRTSignal + 2, linux.SI_QUEUE}, {linux.SIGUSR1, linux.SI_USER}, {linux.SIGSYS, linux.SYS_SECCOMP}},
			want:    []linux.Signal{linux.SIGSYS, linux.SIGUSR1, linux.FirstRTSignal + 2},
		},
		{
			name:    "lowest-numbered synchronous signal first",
			signals: []queuedSignal{{linux.SIGSYS, linux.SI_USER}, {linux.SIGSEGV, linux.SI_USER}},
			want:    []linux.Signal{linux.SIGSEGV, linux.SIGSYS},
		},
		{
			name:    "SIGKILL before synchronous and lower-numbered signals",
			signals: []queuedSignal{{linux.SIGHUP, linux.SI_USER}, {linux.SIGSEGV, linux.SI_KERNEL}, {linux.SIGKILL, linux.SI_KERNEL}},
			want:    []linux.Signal{linux.SIGKILL, linux.SIGSEGV, linux.SIGHUP},
		},
		{
			name:    "masked synchronous signal stays pending",
			signals: []queuedSignal{{linux.SIGUSR1, linux.SI_USER}, {linux.SIGSEGV, linux.SI_USER}},
			mask:    linux.SignalSetOf(linux.SIGSEGV),
			want:    []linux.Signal{linux.SIGUSR1},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := enqueueAll(t, test.signals)
			var got []linux.Signal
			for info := p.dequeue(test.mask); info != nil; info = p.dequeue(test.mask) {
				got = append(got, linux.Signal(info.Signo))
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("dequeue order = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDequeueSynchronousTakesEarliestInstructionSignal(t *testing.T) {
	for _, test := range []struct {
		name    string
		signals []queuedSignal
		mask    linux.SignalSet
		want    linux.Signal
	}{
		{
			name:    "fault SIGSEGV",
			signals: []queuedSignal{{linux.SIGUSR1, linux.SI_TKILL}, {linux.SIGSEGV, segvMapErr}},
			want:    linux.SIGSEGV,
		},
		{
			name:    "earliest enqueued synchronous signal",
			signals: []queuedSignal{{linux.SIGSYS, linux.SYS_USER_DISPATCH}, {linux.SIGSEGV, linux.SI_KERNEL}},
			want:    linux.SIGSYS,
		},
		{
			name:    "sent SIGSEGV does not come before SIGSYS from seccomp",
			signals: []queuedSignal{{linux.SIGSEGV, linux.SI_TKILL}, {linux.SIGSYS, linux.SYS_SECCOMP}},
			want:    linux.SIGSYS,
		},
		{
			name:    "SI_USER is not synchronous",
			signals: []queuedSignal{{linux.SIGSEGV, linux.SI_USER}},
		},
		{
			name:    "positive si_code on an asynchronous signal",
			signals: []queuedSignal{{linux.SIGCHLD, linux.CLD_EXITED}},
		},
		{
			name:    "masked synchronous signal",
			signals: []queuedSignal{{linux.SIGSEGV, segvMapErr}},
			mask:    linux.SignalSetOf(linux.SIGSEGV),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := enqueueAll(t, test.signals)
			var got linux.Signal
			if info := p.dequeueSynchronous(test.mask); info != nil {
				got = linux.Signal(info.Signo)
			}
			if got != test.want {
				t.Errorf("dequeueSynchronous() = %v, want %v", got, test.want)
			}
			if got == 0 && linux.SignalSet(p.pendingSet.Load()) != signalSetOf(test.signals) {
				t.Errorf("pending set = %#x, want every signal still pending", p.pendingSet.Load())
			}
		})
	}
}

// signalSetOf returns the set of the signals' numbers.
func signalSetOf(signals []queuedSignal) linux.SignalSet {
	var set linux.SignalSet
	for _, s := range signals {
		set |= linux.SignalSetOf(s.sig)
	}
	return set
}

func TestDequeueRemovesFromTheQueueThatHoldsTheSignal(t *testing.T) {
	for _, test := range []struct {
		name    string
		info    linux.SignalInfo
		dequeue func(p *pendingSignals) *linux.SignalInfo
	}{
		{
			name:    "dequeue",
			info:    linux.SignalInfo{Signo: int32(linux.SIGINT), Code: linux.SI_USER},
			dequeue: func(p *pendingSignals) *linux.SignalInfo { return p.dequeue(0) },
		},
		{
			name:    "dequeueSynchronous",
			info:    linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: segvMapErr},
			dequeue: func(p *pendingSignals) *linux.SignalInfo { return p.dequeueSynchronous(0) },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// One SignalInfo is queued in two pendingSignals, and delivery
			// from the first changes its signal number, as a tracer that
			// injects another signal does.
			info := test.info
			var first, second pendingSignals
			first.enqueue(&info, nil)
			second.enqueue(&info, nil)
			test.dequeue(&first).Signo = int32(linux.SIGUSR1)

			if test.dequeue(&second) == nil {
				t.Fatalf("the queued signal was not dequeued")
			}
			if again := second.dequeue(0); again != nil {
				t.Errorf("signal %d was dequeued twice", again.Signo)
			}
			if got := second.pendingSet.Load(); got != 0 {
				t.Errorf("pending set = %#x after its only signal was dequeued, want 0", got)
			}
			if !second.enqueue(&linux.SignalInfo{Signo: int32(linux.SIGUSR1)}, nil) {
				t.Errorf("enqueue(SIGUSR1) failed with no SIGUSR1 pending")
			}
		})
	}
}
