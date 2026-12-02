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
	// last SIGSEGV or SIGBUS exception. SignalSetup copies them to the frame
	// of every SIGSEGV and SIGBUS.
	faultTrapno uint64
	faultErr    uint64

	// faultAddr is CR2 of the last page fault that raised SIGSEGV or SIGBUS.
	faultAddr uint64

	// platformTrapno and platformTrapErr are the trap number and error code
	// of the last exception that the platform observed in the application,
	// or 0 if the platform does not report them.
	platformTrapno  uint64 `state:"nosave"`
	platformTrapErr uint64 `state:"nosave"`
}

// InheritFaultMetadataFrom copies saved signal exception metadata from old
// without copying transient platform metadata.
func (c *Context64) InheritFaultMetadataFrom(old *Context64) {
	c.faultTrapno = old.faultTrapno
	c.faultErr = old.faultErr
	c.faultAddr = old.faultAddr
}

// afterLoad is invoked by stateify.
func (s *State) afterLoad(context.Context) {
	s.afterLoadFPState()
}
