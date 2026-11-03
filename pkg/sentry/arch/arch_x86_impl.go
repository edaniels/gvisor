// Copyright 2020 The gVisor Authors.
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

//go:build (amd64 || 386) && !false
// +build amd64 386
// +build !false

package arch

import (
	"context"

	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

// State contains the common architecture bits for X86 (the build tag of this
// file ensures it's only built on x86).
//
// +stateify savable
type State struct {
	// The system registers.
	Regs Registers

	// Our floating point state.
	fpState fpu.State `state:"wait"`

	// faultTrapno and faultErr are the trap number and error code of the
	// last exception that raised a signal, and faultAddr is the address of
	// the last page fault that raised one. SignalSetup copies them to every
	// signal frame.
	faultTrapno uint64
	faultErr    uint64
	faultAddr   uint64

	// platformTrapno and platformTrapErr are the trap number and error code
	// of the exception that raised the signal that the platform reported
	// last. platformTrap says whether the platform reported them.
	platformTrapno  uint64            `state:"nosave"`
	platformTrapErr uint64            `state:"nosave"`
	platformTrap    platformTrapState `state:"nosave"`
}

// platformTrapState says what the platform reported about the exception that
// raised the signal that it reported last.
type platformTrapState uint8

const (
	// platformTrapUnknown means that the platform does not know the exception.
	platformTrapUnknown platformTrapState = iota

	// platformTrapKnown means that the platform reported the exception's trap
	// number and error code.
	platformTrapKnown

	// platformTrapNone means that no exception that the application can see
	// raised the signal.
	platformTrapNone
)

// afterLoad is invoked by stateify.
func (s *State) afterLoad(context.Context) {
	s.afterLoadFPState()
}
