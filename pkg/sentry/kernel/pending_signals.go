// Copyright 2018 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/bits"
)

const (
	// stdSignalCap is the maximum number of instances of a given standard
	// signal that may be pending. ("[If] multiple instances of a standard
	// signal are delivered while that signal is currently blocked, then only
	// one instance is queued.") - signal(7)
	stdSignalCap = 1

	// rtSignalCap is the maximum number of instances of a given realtime
	// signal that may be pending.
	//
	// TODO(igudger): In Linux, the minimum signal queue size is
	// RLIMIT_SIGPENDING, which is by default max_threads/2.
	rtSignalCap = 32
)

// pendingSignals holds a collection of pending signals. The zero value of
// pendingSignals is a valid empty collection.
//
// +stateify savable
type pendingSignals struct {
	// signals contains all pending signals.
	//
	// Note that signals is zero-indexed, but signal 1 is the first valid
	// signal, so signals[0] contains signals with signo 1 etc. This offset is
	// usually handled by using Signal.index().
	//
	// signals is protected by the signal mutex for the containing Task or
	// ThreadGroup.
	signals [linux.SignalMaximum]pendingSignalQueue `state:".([]savedPendingSignal)"`

	// Bit i of pendingSet is set iff there is at least one signal with signo
	// i+1 pending.
	//
	// pendingSet is accessed using atomic memory operations, and is protected
	// by the signal mutex (such that reading pendingSet is safe if either the
	// signal mutex is locked or if atomic memory operations are used, while
	// writing pendingSet requires both).
	pendingSet atomicbitops.Uint64 `state:"manual"`

	// nextSeq is the queue position that enqueue gives the next signal.
	//
	// nextSeq is protected by the signal mutex for the containing Task or
	// ThreadGroup.
	nextSeq uint64
}

// synchronousSignals is the set of signals that the execution of an
// instruction can generate, analogous to Linux's SYNCHRONOUS_MASK.
var synchronousSignals = linux.MakeSignalSet(linux.SIGSEGV, linux.SIGBUS, linux.SIGILL, linux.SIGTRAP, linux.SIGFPE, linux.SIGSYS)

// pendingSignalQueue holds a pendingSignalList for a single signal number.
//
// +stateify savable
type pendingSignalQueue struct {
	pendingSignalList
	length int
}

// +stateify savable
type pendingSignal struct {
	// pendingSignalEntry links into a pendingSignalList.
	pendingSignalEntry
	*linux.SignalInfo

	// If timer is not nil, it is the IntervalTimer which sent this signal.
	timer *IntervalTimer

	// seq is the signal's position in the order that signals of every number
	// were enqueued in the containing pendingSignals.
	seq uint64
}

// enqueue enqueues the given signal. enqueue returns true on success and false
// on failure (if the given signal's queue is full).
//
// Preconditions: info represents a valid signal.
func (p *pendingSignals) enqueue(info *linux.SignalInfo, timer *IntervalTimer) bool {
	sig := linux.Signal(info.Signo)
	q := &p.signals[sig.Index()]
	if sig.IsStandard() {
		if q.length >= stdSignalCap {
			return false
		}
	} else if q.length >= rtSignalCap {
		return false
	}
	q.pendingSignalList.PushBack(&pendingSignal{SignalInfo: info, timer: timer, seq: p.nextSeq})
	p.nextSeq++
	q.length++
	p.pendingSet.Store(p.pendingSet.RacyLoad() | uint64(linux.SignalSetOf(sig)))
	return true
}

// dequeue dequeues and returns any pending signal not masked by mask. If no
// unmasked signals are pending, dequeue returns nil.
func (p *pendingSignals) dequeue(mask linux.SignalSet) *linux.SignalInfo {
	// "Real-time signals are delivered in a guaranteed order. Multiple
	// real-time signals of the same type are delivered in the order they were
	// sent. If different real-time signals are sent to a process, they are
	// delivered starting with the lowest-numbered signal. (I.e., low-numbered
	// signals have highest priority.) By contrast, if multiple standard
	// signals are pending for a process, the order in which they are delivered
	// is unspecified. If both standard and real-time signals are pending for a
	// process, POSIX leaves it unspecified which is delivered first. Linux,
	// like many other implementations, gives priority to standard signals in
	// this case." - signal(7)
	//
	// SIGKILL comes first, since Linux acts on SIGKILL when it is sent, so it
	// never waits behind another signal. Like Linux's next_signal(), dequeue
	// then takes synchronous signals before any other.
	set := linux.SignalSet(p.pendingSet.RacyLoad()) &^ mask
	if set&linux.SignalSetOf(linux.SIGKILL) != 0 {
		return p.dequeueSpecific(linux.SIGKILL)
	}
	if set&synchronousSignals != 0 {
		set &= synchronousSignals
	}
	lowestPendingUnblockedBit := bits.TrailingZeros64(uint64(set))
	if lowestPendingUnblockedBit >= linux.SignalMaximum {
		return nil
	}
	return p.dequeueSpecific(linux.Signal(lowestPendingUnblockedBit + 1))
}

// dequeueSynchronous dequeues and returns the earliest enqueued signal not
// masked by mask that the execution of an instruction generated, which is a
// synchronous signal whose si_code is greater than SI_USER. It returns nil if
// there is none. It is analogous to Linux's dequeue_synchronous_signal() as of
// commit 4bd3a0e8e53d, which skips masked signals. Kernels without that commit
// can deliver a masked signal that a task queued to itself.
func (p *pendingSignals) dequeueSynchronous(mask linux.SignalSet) *linux.SignalInfo {
	var (
		first    *pendingSignal
		firstSig linux.Signal
	)
	set := linux.SignalSet(p.pendingSet.RacyLoad()) &^ mask & synchronousSignals
	for set != 0 {
		sig := linux.Signal(bits.TrailingZeros64(uint64(set)) + 1)
		set &^= linux.SignalSetOf(sig)
		// A standard signal has at most one queued entry, as with Linux's
		// legacy_queue().
		ps := p.signals[sig.Index()].Front()
		if ps.Code > linux.SI_USER && (first == nil || ps.seq < first.seq) {
			first = ps
			firstSig = sig
		}
	}
	if first == nil {
		return nil
	}
	p.remove(firstSig, first)
	return first.SignalInfo
}

// anyFatalPending returns whether pendingSet (masked as dequeue(mask)
// would) contains any signal fatal by default: SIGKILL, or a
// SignalActionTerm signal still at SIG_DFL (SignalActionCore is
// deliberately excluded -- see below). Unlike dequeue, this scans every
// pending bit, not just the lowest, so a lower-numbered non-fatal signal
// can't hide a higher-numbered fatal one.
func anyFatalPending(pendingSet uint64, mask linux.SignalSet, actions map[linux.Signal]linux.SigAction) bool {
	set := pendingSet &^ uint64(mask)
	for set != 0 {
		sig := linux.Signal(bits.TrailingZeros64(set) + 1)
		if sig == linux.SIGKILL {
			return true
		}
		if act := actions[sig]; act.Handler == linux.SIG_DFL {
			switch computeAction(sig, act) {
			case SignalActionTerm:
				// Excludes core-dump signals (SIGQUIT etc.), which Linux defers
				// until thaw too.
				return true
			}
		}
		set &= set - 1
	}
	return false
}

func (p *pendingSignals) dequeueSpecific(sig linux.Signal) *linux.SignalInfo {
	ps := p.signals[sig.Index()].pendingSignalList.Front()
	if ps == nil {
		return nil
	}
	p.remove(sig, ps)
	return ps.SignalInfo
}

// remove removes ps from p. sig is the number of the queue that holds ps.
func (p *pendingSignals) remove(sig linux.Signal, ps *pendingSignal) {
	q := &p.signals[sig.Index()]
	q.pendingSignalList.Remove(ps)
	q.length--
	if q.length == 0 {
		p.pendingSet.Store(p.pendingSet.RacyLoad() &^ uint64(linux.SignalSetOf(sig)))
	}
	if ps.timer != nil {
		ps.timer.updateDequeuedSignalLocked(ps.SignalInfo)
	}
}

// discardSpecific causes all pending signals with number sig to be discarded.
func (p *pendingSignals) discardSpecific(sig linux.Signal) {
	q := &p.signals[sig.Index()]
	for ps := q.pendingSignalList.Front(); ps != nil; ps = ps.Next() {
		if ps.timer != nil {
			ps.timer.signalRejectedLocked()
		}
	}
	q.pendingSignalList.Reset()
	q.length = 0
	p.pendingSet.Store(p.pendingSet.RacyLoad() &^ uint64(linux.SignalSetOf(sig)))
}
