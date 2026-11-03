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

//go:build amd64
// +build amd64

package arch

import (
	"math"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/usermem"
)

// SetPlatformTrap sets the trap number and error code of the exception that
// raised the signal that the platform reported last. RecordTrap records them
// for that signal.
func (c *Context64) SetPlatformTrap(trapno, err uint64) {
	c.platformTrapno, c.platformTrapErr, c.platformTrap = trapno, err, platformTrapKnown
}

// ClearPlatformTrap records that the platform does not know the exception that
// raised the signal that it reported last.
func (c *Context64) ClearPlatformTrap() {
	c.platformTrapno, c.platformTrapErr, c.platformTrap = 0, 0, platformTrapUnknown
}

// SetPlatformNoTrap records that no exception that the application can see
// raised the signal that the platform reported last, so that RecordTrap
// records nothing for it.
func (c *Context64) SetPlatformNoTrap() {
	c.platformTrapno, c.platformTrapErr, c.platformTrap = 0, 0, platformTrapNone
}

// RecordPageFault records a page fault at addr that raised a SIGSEGV or
// SIGBUS, for the frames of every signal until the next exception. The error
// code has the user, write and instruction fetch bits, and the protection bit
// if addr is a kernel address or present is true, as in Linux. present is
// true if the page at addr is present in the application's page tables.
func (c *Context64) RecordPageFault(at hostarch.AccessType, addr hostarch.Addr, present bool) {
	err := uint64(linux.X86_PF_USER)
	if at.Write {
		err |= linux.X86_PF_WRITE
	}
	if at.Execute {
		err |= linux.X86_PF_INSTR
	}
	if present || uint64(addr) >= uint64(linux.TaskSize) {
		err |= linux.X86_PF_PROT
	}
	c.faultTrapno, c.faultErr, c.faultAddr = linux.X86_TRAP_PF, err, uint64(addr)
}

// RecordUserWriteFault records a page fault at addr with error code
// X86_PF_USER | X86_PF_WRITE, which Linux's write_ok_or_segv() records for a
// vsyscall output pointer that is not a user address.
func (c *Context64) RecordUserWriteFault(addr hostarch.Addr) {
	c.faultTrapno, c.faultErr, c.faultAddr = linux.X86_TRAP_PF, linux.X86_PF_USER|linux.X86_PF_WRITE, uint64(addr)
}

// RecordTrap records the exception that raised the synchronous signal
// described by info, other than a page fault that the sentry handled, for the
// frames of every signal until the next exception. It records the trap number
// and error code that the platform reported. If the platform reported none,
// it records the trap for which Linux raises that signal, with error code 0.
// It records nothing for a signal that a process sent, which has si_code 0 or
// less, or that the platform reported no exception for.
func (c *Context64) RecordTrap(info *linux.SignalInfo) {
	if info.Code <= 0 {
		return
	}
	switch c.platformTrap {
	case platformTrapKnown:
		c.recordPlatformTrap(info)
	case platformTrapUnknown:
		c.recordLinuxTrap(info)
	}
}

// recordPlatformTrap records the trap number and error code that the platform
// reported for the signal described by info. For a page fault it keeps only
// the user, write and instruction fetch bits of the error code, and sets the
// protection bit only for a kernel address, since the platform's present bit
// describes the host's page tables.
func (c *Context64) recordPlatformTrap(info *linux.SignalInfo) {
	if c.platformTrapno != linux.X86_TRAP_PF {
		c.faultTrapno, c.faultErr = c.platformTrapno, c.platformTrapErr
		return
	}
	at := hostarch.AccessType{
		Write:   c.platformTrapErr&linux.X86_PF_WRITE != 0,
		Execute: c.platformTrapErr&linux.X86_PF_INSTR != 0,
	}
	c.RecordPageFault(at, hostarch.Addr(info.Addr()), false /* present */)
}

// recordLinuxTrap records the trap for which Linux raises the signal described
// by info, with error code 0.
func (c *Context64) recordLinuxTrap(info *linux.SignalInfo) {
	switch linux.Signal(info.Signo) {
	case linux.SIGILL:
		c.faultTrapno, c.faultErr = linux.X86_TRAP_UD, 0
	case linux.SIGFPE:
		c.faultTrapno, c.faultErr = sigfpeTrap(info.Code), 0
	case linux.SIGTRAP:
		c.faultTrapno, c.faultErr = sigtrapTrap(info.Code), 0
	case linux.SIGBUS:
		c.recordSigbusTrap(info)
	default:
		c.faultTrapno, c.faultErr = linux.X86_TRAP_GP, 0
	}
}

// X87FPECode returns the si_code of the SIGFPE that Linux's math_error()
// raises for an x87 floating point exception, from the unmasked exceptions
// pending in fp. It returns 0 if none is pending, for which Linux raises no
// signal.
func X87FPECode(fp fpu.State) int32 {
	cwd := hostarch.ByteOrder.Uint16(fp[0:2])
	swd := hostarch.ByteOrder.Uint16(fp[2:4])
	return fpeCode(swd &^ cwd)
}

// SIMDFPECode returns the si_code of the SIGFPE that Linux's math_error()
// raises for a SIMD floating point exception, from the unmasked exceptions
// pending in fp. It returns 0 if none is pending, for which Linux raises no
// signal.
func SIMDFPECode(fp fpu.State) int32 {
	mxcsr := hostarch.ByteOrder.Uint32(fp[24:28])
	return fpeCode(uint16(^(mxcsr >> 7) & mxcsr))
}

// fpeCode returns the si_code for the pending unmasked floating point
// exceptions in pending, as Linux's fpu__exception_code() does.
func fpeCode(pending uint16) int32 {
	switch {
	case pending&0x001 != 0:
		return linux.FPE_FLTINV
	case pending&0x004 != 0:
		return linux.FPE_FLTDIV
	case pending&0x008 != 0:
		return linux.FPE_FLTOVF
	case pending&0x012 != 0:
		return linux.FPE_FLTUND
	case pending&0x020 != 0:
		return linux.FPE_FLTRES
	default:
		return 0
	}
}

// sigfpeTrap returns the trap for which Linux raises a SIGFPE with si_code
// code. That is a divide error for FPE_INTDIV, and a SIMD floating point
// exception otherwise.
func sigfpeTrap(code int32) uint64 {
	if code == linux.FPE_INTDIV {
		return linux.X86_TRAP_DE
	}
	return linux.X86_TRAP_XF
}

// sigtrapTrap returns the trap for which Linux raises a SIGTRAP with si_code
// code. That is a breakpoint for SI_KERNEL, and a debug exception otherwise.
func sigtrapTrap(code int32) uint64 {
	if code == linux.SI_KERNEL {
		return linux.X86_TRAP_BP
	}
	return linux.X86_TRAP_DB
}

// recordSigbusTrap records the trap for which Linux raises the SIGBUS
// described by info. That is an alignment check for BUS_ADRALN, a stack
// segment fault for SI_KERNEL, and a page fault at the signal's address
// otherwise.
func (c *Context64) recordSigbusTrap(info *linux.SignalInfo) {
	switch info.Code {
	case linux.BUS_ADRALN:
		c.faultTrapno, c.faultErr = linux.X86_TRAP_AC, 0
	case linux.SI_KERNEL:
		c.faultTrapno, c.faultErr = linux.X86_TRAP_SS, 0
	default:
		c.RecordPageFault(hostarch.NoAccess, hostarch.Addr(info.Addr()), false /* present */)
	}
}

// InheritFault records the last exception that src recorded, for the frames
// of every signal until the next exception.
func (c *Context64) InheritFault(src *Context64) {
	c.faultTrapno, c.faultErr, c.faultAddr = src.faultTrapno, src.faultErr, src.faultAddr
}

// SignalContext64 is equivalent to struct sigcontext, the type passed as the
// second argument to signal handlers set by signal(2).
//
// +marshal
type SignalContext64 struct {
	R8      uint64
	R9      uint64
	R10     uint64
	R11     uint64
	R12     uint64
	R13     uint64
	R14     uint64
	R15     uint64
	Rdi     uint64
	Rsi     uint64
	Rbp     uint64
	Rbx     uint64
	Rdx     uint64
	Rax     uint64
	Rcx     uint64
	Rsp     uint64
	Rip     uint64
	Eflags  uint64
	Cs      uint16
	Gs      uint16 // always 0 on amd64.
	Fs      uint16 // always 0 on amd64.
	Ss      uint16 // only restored if _UC_STRICT_RESTORE_SS (unsupported).
	Err     uint64
	Trapno  uint64
	Oldmask linux.SignalSet
	Cr2     uint64
	// Pointer to a struct _fpstate.
	Fpstate  uint64
	Reserved [8]uint64
}

// Flags for UContext64.Flags.
const (
	_UC_FP_XSTATE         = 1
	_UC_SIGCONTEXT_SS     = 2
	_UC_STRICT_RESTORE_SS = 4
)

// UContext64 is equivalent to ucontext_t on 64-bit x86.
//
// +marshal
type UContext64 struct {
	Flags    uint64
	Link     uint64
	Stack    linux.SignalStack
	MContext SignalContext64
	Sigset   linux.SignalSet
}

// SignalSetup implements Context.SignalSetup. (Compare to Linux's
// arch/x86/kernel/signal.c:__setup_rt_frame().)
func (c *Context64) SignalSetup(st *Stack, act *linux.SigAction, info *linux.SignalInfo, alt *linux.SignalStack, sigset linux.SignalSet, featureSet cpuid.FeatureSet) error {
	// "The 128-byte area beyond the location pointed to by %rsp is considered
	// to be reserved and shall not be modified by signal or interrupt
	// handlers. ... leaf functions may use this area for their entire stack
	// frame, rather than adjusting the stack pointer in the prologue and
	// epilogue." - AMD64 ABI
	//
	// (But this doesn't apply if we're starting at the top of the signal
	// stack, in which case there is no following stack frame.)
	sp := st.Bottom
	if !(alt.IsEnabled() && sp == alt.Top()) {
		sp -= 128
	}

	// Allocate space for floating point state on the stack.
	_, fpAlign := featureSet.ExtendedStateSize()
	fpState := c.fpState.Slice()
	fpSize := len(fpState) + fpu.FP_XSTATE_MAGIC2_SIZE
	fpStart := (sp - hostarch.Addr(fpSize)) & ^hostarch.Addr(fpAlign-1)

	// Construct the UContext64 now since we need its size.
	uc := &UContext64{
		// No _UC_STRICT_RESTORE_SS: we don't allow SS changes.
		Flags: _UC_SIGCONTEXT_SS,
		Stack: *alt,
		MContext: SignalContext64{
			R8:      c.Regs.R8,
			R9:      c.Regs.R9,
			R10:     c.Regs.R10,
			R11:     c.Regs.R11,
			R12:     c.Regs.R12,
			R13:     c.Regs.R13,
			R14:     c.Regs.R14,
			R15:     c.Regs.R15,
			Rdi:     c.Regs.Rdi,
			Rsi:     c.Regs.Rsi,
			Rbp:     c.Regs.Rbp,
			Rbx:     c.Regs.Rbx,
			Rdx:     c.Regs.Rdx,
			Rax:     c.Regs.Rax,
			Rcx:     c.Regs.Rcx,
			Rsp:     c.Regs.Rsp,
			Rip:     c.Regs.Rip,
			Eflags:  c.Regs.Eflags,
			Cs:      uint16(c.Regs.Cs),
			Ss:      uint16(c.Regs.Ss),
			Oldmask: sigset,
			Fpstate: uint64(fpStart),
		},
		Sigset: sigset,
	}
	if featureSet.UseXsave() {
		uc.Flags |= _UC_FP_XSTATE
	}

	// Every frame reports the trap number and error code of the last
	// exception that raised a signal, and the address of the last page fault
	// that raised one, as in Linux.
	uc.MContext.Trapno = c.faultTrapno
	uc.MContext.Err = c.faultErr
	uc.MContext.Cr2 = c.faultAddr

	// "... the value (%rsp+8) is always a multiple of 16 (...) when
	// control is transferred to the function entry point." - AMD64 ABI
	ucSize := uc.SizeBytes()
	// st.Arch.Width() is for the restorer address. sizeof(siginfo) == 128.
	frameSize := int(st.Arch.Width()) + ucSize + 128
	frameStart := (fpStart-hostarch.Addr(frameSize)) & ^hostarch.Addr(15) - 8
	frameEnd := frameStart + hostarch.Addr(frameSize)

	// Prior to proceeding, figure out if the frame will exhaust the range
	// for the signal stack. This is not allowed, and should immediately
	// force signal delivery (reverting to the default handler).
	if act.Flags&linux.SA_ONSTACK != 0 && alt.IsEnabled() && !alt.Contains(frameStart) {
		return unix.EFAULT
	}

	// Set up floating point state on the stack. Compare Linux's
	// arch/x86/kernel/fpu/signal.c:copy_fpstate_to_sigframe().
	if _, err := st.IO.CopyOut(context.Background(), fpStart, fpState[:fpu.FP_SW_FRAME_OFFSET], usermem.IOOpts{}); err != nil {
		return err
	}
	fpsw := fpu.FPSoftwareFrame{
		Magic1:       fpu.FP_XSTATE_MAGIC1,
		ExtendedSize: uint32(fpSize),
		Xfeatures:    fpu.XFEATURE_MASK_FPSSE | featureSet.ValidXCR0Mask(),
		XstateSize:   uint32(fpSize) - fpu.FP_XSTATE_MAGIC2_SIZE,
	}
	st.Bottom = fpStart + 512
	if _, err := fpsw.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	if len(fpState) > 512 {
		if _, err := st.IO.CopyOut(context.Background(), fpStart+512, fpState[512:], usermem.IOOpts{}); err != nil {
			return err
		}
	}
	st.Bottom = fpStart + hostarch.Addr(fpSize)
	if _, err := primitive.CopyUint32Out(st, StackBottomMagic, fpu.FP_XSTATE_MAGIC2); err != nil {
		return err
	}

	// Adjust the code.
	info.FixSignalCodeForUser()

	// Set up the stack frame.
	st.Bottom = frameEnd
	if _, err := info.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	infoAddr := st.Bottom
	if _, err := uc.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	ucAddr := st.Bottom
	if act.Flags&linux.SA_RESTORER != 0 {
		// Push the restorer return address.
		// Note that this doesn't need to be popped.
		if _, err := primitive.CopyUint64Out(st, StackBottomMagic, act.Restorer); err != nil {
			return err
		}
	} else {
		// amd64 requires a restorer.
		return unix.EFAULT
	}

	// Set up registers.
	c.Regs.Rip = act.Handler
	c.Regs.Rsp = uint64(st.Bottom)
	c.Regs.Rdi = uint64(info.Signo)
	c.Regs.Rsi = uint64(infoAddr)
	c.Regs.Rdx = uint64(ucAddr)
	c.Regs.Rax = 0
	c.Regs.Eflags &^= eflagsDF | eflagsRF | eflagsTF
	c.Regs.Ds = userDS
	c.Regs.Es = userDS
	c.Regs.Cs = userCS
	c.Regs.Ss = userDS

	// Clear floating point registers.
	c.fpState.Reset()

	return nil
}

// SignalRestore implements Context.SignalRestore. (Compare to Linux's
// arch/x86/kernel/signal.c:sys_rt_sigreturn().)
func (c *Context64) SignalRestore(st *Stack, rt bool, featureSet cpuid.FeatureSet) (linux.SignalSet, linux.SignalStack, error) {
	// Copy out the stack frame.
	var uc UContext64
	if _, err := uc.CopyIn(st, StackBottomMagic); err != nil {
		return 0, linux.SignalStack{}, err
	}
	var info linux.SignalInfo
	if _, err := info.CopyIn(st, StackBottomMagic); err != nil {
		return 0, linux.SignalStack{}, err
	}

	// Restore registers.
	c.Regs.R8 = uc.MContext.R8
	c.Regs.R9 = uc.MContext.R9
	c.Regs.R10 = uc.MContext.R10
	c.Regs.R11 = uc.MContext.R11
	c.Regs.R12 = uc.MContext.R12
	c.Regs.R13 = uc.MContext.R13
	c.Regs.R14 = uc.MContext.R14
	c.Regs.R15 = uc.MContext.R15
	c.Regs.Rdi = uc.MContext.Rdi
	c.Regs.Rsi = uc.MContext.Rsi
	c.Regs.Rbp = uc.MContext.Rbp
	c.Regs.Rbx = uc.MContext.Rbx
	c.Regs.Rdx = uc.MContext.Rdx
	c.Regs.Rax = uc.MContext.Rax
	c.Regs.Rcx = uc.MContext.Rcx
	c.Regs.Rsp = uc.MContext.Rsp
	c.Regs.Rip = uc.MContext.Rip
	c.Regs.Eflags = (c.Regs.Eflags & ^eflagsRestorable) | (uc.MContext.Eflags & eflagsRestorable)
	c.Regs.Cs = uint64(uc.MContext.Cs) | 3
	// N.B. _UC_STRICT_RESTORE_SS not supported.
	c.Regs.Orig_rax = math.MaxUint64

	// Restore floating point state. Compare Linux's
	// arch/x86/kernel/fpu/signal.c:fpu__restore_sig().
	if uc.MContext.Fpstate == 0 {
		c.fpState.Reset()
	} else {
		fpsw := fpu.FPSoftwareFrame{}
		st.Bottom = hostarch.Addr(uc.MContext.Fpstate + fpu.FP_SW_FRAME_OFFSET)
		if _, err := fpsw.CopyIn(st, StackBottomMagic); err != nil {
			c.fpState.Reset()
			return 0, linux.SignalStack{}, err
		}
		if fpsw.Magic1 != fpu.FP_XSTATE_MAGIC1 ||
			fpsw.XstateSize < fpu.FXSAVE_AREA_SIZE ||
			fpsw.XstateSize > fpsw.ExtendedSize {
			c.fpState.Reset()
			return 0, linux.SignalStack{}, linuxerr.EFAULT
		}

		fpState := c.fpState.Slice()
		fpSize := fpsw.XstateSize
		if int(fpSize) < len(fpState) {
			// The signal frame FPU state is smaller than expected. This can happen after S/R.
			c.fpState.Reset()
			fpState = fpState[:fpSize]
		}

		if _, err := st.IO.CopyIn(context.Background(), hostarch.Addr(uc.MContext.Fpstate), fpState, usermem.IOOpts{}); err != nil {
			c.fpState.Reset()
			return 0, linux.SignalStack{}, err
		}
		if err := c.fpState.SanitizeUser(featureSet); err != nil {
			log.Warningf("fpu.State.SanitizeUser returned error: %v", err)
			c.fpState.Reset()
			return 0, linux.SignalStack{}, linuxerr.EFAULT
		}
	}

	return uc.Sigset, uc.Stack, nil
}
