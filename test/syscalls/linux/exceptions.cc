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

#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/str_cat.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/platform_util.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

ABSL_FLAG(std::string, exec_check_frame, "",
          "If set, raise SIGUSR1 and exit with status 0 if its signal frame "
          "reports this trap number, error code and CR2, given as "
          "trapno,err,cr2 in decimal.");

namespace gvisor {
namespace testing {

#if defined(__x86_64__)
// Default value for the x87 FPU control word. See Intel SDM Vol 1, Ch 8.1.5
// "x87 FPU Control Word".
constexpr uint16_t kX87ControlWordDefault = 0x37f;

// Mask for the divide-by-zero exception.
constexpr uint16_t kX87ControlWordDiv0Mask = 1 << 2;

// Default value for the SSE control register (MXCSR). See Intel SDM Vol 1, Ch
// 11.6.4 "Initialization of SSE/SSE3 Extensions".
constexpr uint32_t kMXCSRDefault = 0x1f80;

// Mask for the divide-by-zero exception.
constexpr uint32_t kMXCSRDiv0Mask = 1 << 9;

// Flag for a pending divide-by-zero exception.
constexpr uint32_t kMXCSRDiv0Flag = 1 << 2;

void inline Halt() { asm("hlt\r\n"); }

void inline SetAlignmentCheck() {
  asm("subq $128, %%rsp\r\n"  // Avoid potential red zone clobber
      "pushf\r\n"
      "pop %%rax\r\n"
      "or $0x40000, %%rax\r\n"
      "push %%rax\r\n"
      "popf\r\n"
      "addq $128, %%rsp\r\n"
      :
      :
      : "ax");
}

void inline ClearAlignmentCheck() {
  asm("subq $128, %%rsp\r\n"  // Avoid potential red zone clobber
      "pushf\r\n"
      "pop %%rax\r\n"
      "mov $0x40000, %%rbx\r\n"
      "not %%rbx\r\n"
      "and %%rbx, %%rax\r\n"
      "push %%rax\r\n"
      "popf\r\n"
      "addq $128, %%rsp\r\n"
      :
      :
      : "ax", "bx");
}

void inline Int3Normal() { asm(".byte 0xcd, 0x03\r\n"); }

void inline Int3Compact() { asm(".byte 0xcc\r\n"); }

void InIOHelper(int width, int value) {
  EXPECT_EXIT(
      {
        switch (width) {
          case 1:
            asm volatile("inb %%dx, %%al" ::"d"(value) : "%eax");
            break;
          case 2:
            asm volatile("inw %%dx, %%ax" ::"d"(value) : "%eax");
            break;
          case 4:
            asm volatile("inl %%dx, %%eax" ::"d"(value) : "%eax");
            break;
          default:
            FAIL() << "invalid input width, only 1, 2 or 4 is allowed";
        }
      },
      ::testing::KilledBySignal(SIGSEGV), "");
}
#elif defined(__aarch64__)
void inline Halt() { asm("hlt #0\r\n"); }
#endif

TEST(ExceptionTest, Halt) {
  // In order to prevent the regular handler from messing with things (and
  // perhaps refaulting until some other signal occurs), we reset the handler to
  // the default action here and ensure that it dies correctly.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, sa));

#if defined(__x86_64__)
  EXPECT_EXIT(Halt(), ::testing::KilledBySignal(SIGSEGV), "");
#elif defined(__aarch64__)
  EXPECT_EXIT(Halt(), ::testing::KilledBySignal(SIGILL), "");
#endif
}

#if defined(__x86_64__)
TEST(ExceptionTest, DivideByZero) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGFPE, sa));

  EXPECT_EXIT(
      {
        uint32_t remainder;
        uint32_t quotient;
        uint32_t divisor = 0;
        uint64_t value = 1;
        asm("divl 0(%2)\r\n"
            : "=d"(remainder), "=a"(quotient)
            : "r"(&divisor), "d"(value >> 32), "a"(value));
        TEST_CHECK(quotient > 0);  // Force dependency.
      },
      ::testing::KilledBySignal(SIGFPE), "");
}

// By default, x87 exceptions are masked and simply return a default value.
TEST(ExceptionTest, X87DivideByZeroMasked) {
  int32_t quotient;
  int32_t value = 1;
  int32_t divisor = 0;
  asm("fildl %[value]\r\n"
      "fidivl %[divisor]\r\n"
      "fistpl %[quotient]\r\n"
      : [quotient] "=m"(quotient)
      : [value] "m"(value), [divisor] "m"(divisor));

  EXPECT_EQ(quotient, INT32_MIN);
}

// When unmasked, division by zero raises SIGFPE.
TEST(ExceptionTest, X87DivideByZeroUnmasked) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGFPE, sa));

  EXPECT_EXIT(
      {
        // Clear the divide by zero exception mask.
        constexpr uint16_t kControlWord =
            kX87ControlWordDefault & ~kX87ControlWordDiv0Mask;

        int32_t quotient;
        int32_t value = 1;
        int32_t divisor = 0;
        asm volatile(
            "fldcw %[cw]\r\n"
            "fildl %[value]\r\n"
            "fidivl %[divisor]\r\n"
            "fistpl %[quotient]\r\n"
            : [quotient] "=m"(quotient)
            :
            [cw] "m"(kControlWord), [value] "m"(value), [divisor] "m"(divisor));
      },
      ::testing::KilledBySignal(SIGFPE), "");
}

// Pending exceptions in the x87 status register are not clobbered by syscalls.
TEST(ExceptionTest, X87StatusClobber) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGFPE, sa));

  EXPECT_EXIT(
      {
        // Clear the divide by zero exception mask.
        constexpr uint16_t kControlWord =
            kX87ControlWordDefault & ~kX87ControlWordDiv0Mask;

        int32_t quotient;
        int32_t value = 1;
        int32_t divisor = 0;
        asm volatile(
            "fildl %[value]\r\n"
            "fidivl %[divisor]\r\n"
            // Exception is masked, so it does not occur here.
            "fistpl %[quotient]\r\n"

            // SYS_getpid placed in rax by constraint.
            "syscall\r\n"

            // Unmask exception. The syscall didn't clobber the pending
            // exception, so now it can be raised.
            //
            // N.B. "a floating-point exception will be generated upon execution
            // of the *next* floating-point instruction".
            "fldcw %[cw]\r\n"
            "fwait\r\n"
            : [quotient] "=m"(quotient)
            : [value] "m"(value), [divisor] "m"(divisor),
              "a"(SYS_getpid), [cw] "m"(kControlWord)
            : "rcx", "r11");
      },
      ::testing::KilledBySignal(SIGFPE), "");
}

// By default, SSE exceptions are masked and simply return a default value.
TEST(ExceptionTest, SSEDivideByZeroMasked) {
  uint32_t status;
  int32_t quotient;
  int32_t value = 1;
  int32_t divisor = 0;
  asm("cvtsi2ssl %[value], %%xmm0\r\n"
      "cvtsi2ssl %[divisor], %%xmm1\r\n"
      "divss %%xmm1, %%xmm0\r\n"
      "cvtss2sil %%xmm0, %[quotient]\r\n"
      : [quotient] "=r"(quotient), [status] "=r"(status)
      : [value] "r"(value), [divisor] "r"(divisor)
      : "xmm0", "xmm1");

  EXPECT_EQ(quotient, INT32_MIN);
}

// When unmasked, division by zero raises SIGFPE.
TEST(ExceptionTest, SSEDivideByZeroUnmasked) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGFPE, sa));

  EXPECT_EXIT(
      {
        // Clear the divide by zero exception mask.
        constexpr uint32_t kMXCSR = kMXCSRDefault & ~kMXCSRDiv0Mask;

        int32_t quotient;
        int32_t value = 1;
        int32_t divisor = 0;
        asm volatile(
            "ldmxcsr %[mxcsr]\r\n"
            "cvtsi2ssl %[value], %%xmm0\r\n"
            "cvtsi2ssl %[divisor], %%xmm1\r\n"
            "divss %%xmm1, %%xmm0\r\n"
            "cvtss2sil %%xmm0, %[quotient]\r\n"
            : [quotient] "=r"(quotient)
            : [mxcsr] "m"(kMXCSR), [value] "r"(value), [divisor] "r"(divisor)
            : "xmm0", "xmm1");
      },
      ::testing::KilledBySignal(SIGFPE), "");
}

// Pending exceptions in the SSE status register are not clobbered by syscalls.
TEST(ExceptionTest, SSEStatusClobber) {
  uint32_t mxcsr;
  int32_t quotient;
  int32_t value = 1;
  int32_t divisor = 0;
  asm("cvtsi2ssl %[value], %%xmm0\r\n"
      "cvtsi2ssl %[divisor], %%xmm1\r\n"
      "divss %%xmm1, %%xmm0\r\n"
      // Exception is masked, so it does not occur here.
      "cvtss2sil %%xmm0, %[quotient]\r\n"

      // SYS_getpid placed in rax by constraint.
      "syscall\r\n"

      // Intel SDM Vol 1, Ch 10.2.3.1 "SIMD Floating-Point Mask and Flag Bits":
      // "If LDMXCSR or FXRSTOR clears a mask bit and sets the corresponding
      // exception flag bit, a SIMD floating-point exception will not be
      // generated as a result of this change. The unmasked exception will be
      // generated only upon the execution of the next SSE/SSE2/SSE3 instruction
      // that detects the unmasked exception condition."
      //
      // Though ambiguous, empirical evidence indicates that this means that
      // exception flags set in the status register will never cause an
      // exception to be raised; only a new exception condition will do so.
      //
      // Thus here we just check for the flag itself rather than trying to raise
      // the exception.
      "stmxcsr %[mxcsr]\r\n"
      : [quotient] "=r"(quotient), [mxcsr] "+m"(mxcsr)
      : [value] "r"(value), [divisor] "r"(divisor), "a"(SYS_getpid)
      : "xmm0", "xmm1", "rcx", "r11");

  EXPECT_TRUE(mxcsr & kMXCSRDiv0Flag);
}

TEST(ExceptionTest, IOAccessFault) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, sa));

  InIOHelper(1, 0x0);
  InIOHelper(2, 0x7);
  InIOHelper(4, 0x6);
  InIOHelper(1, 0xffff);
  InIOHelper(2, 0xffff);
  InIOHelper(4, 0xfffd);
}

TEST(ExceptionTest, Alignment) {
  SetAlignmentCheck();
  ClearAlignmentCheck();
}

TEST(ExceptionTest, AlignmentHalt) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, sa));

  // Reported upstream. We need to ensure that bad flags are cleared even in
  // fault paths. Set the alignment flag and then generate an exception.
  EXPECT_EXIT(
      {
        SetAlignmentCheck();
        Halt();
      },
      ::testing::KilledBySignal(SIGSEGV), "");
}

TEST(ExceptionTest, AlignmentCheck) {
  SKIP_IF(PlatformSupportAlignmentCheck() != PlatformSupport::Allowed);

  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGBUS, sa));

  EXPECT_EXIT(
      {
        char array[16];
        SetAlignmentCheck();
        for (int i = 0; i < 8; i++) {
          // At least 7/8 offsets will be unaligned here.
          uint64_t* ptr = reinterpret_cast<uint64_t*>(&array[i]);
          asm("mov %0, 0(%0)\r\n" : : "r"(ptr) : "ax");
        }
      },
      ::testing::KilledBySignal(SIGBUS), "");
}

// x86 trap numbers and page fault error code bits. See Linux's
// arch/x86/include/asm/trapnr.h and arch/x86/include/asm/trap_pf.h.
constexpr greg_t kTrapDivideError = 0;
constexpr greg_t kTrapDebug = 1;
constexpr greg_t kTrapBreakpoint = 3;
constexpr greg_t kTrapOverflow = 4;
constexpr greg_t kTrapInvalidOpcode = 6;
constexpr greg_t kTrapStackSegment = 12;
constexpr greg_t kTrapGeneralProtection = 13;
constexpr greg_t kTrapPageFault = 14;
constexpr greg_t kTrapX87FloatingPoint = 16;
constexpr greg_t kTrapAlignmentCheck = 17;
constexpr greg_t kTrapSIMDFloatingPoint = 19;
constexpr greg_t kPageFaultProtection = 1 << 0;
constexpr greg_t kPageFaultWrite = 1 << 1;
constexpr greg_t kPageFaultUser = 1 << 2;
constexpr greg_t kPageFaultInstructionFetch = 1 << 4;

// kKernelAddress is a canonical address in the kernel half of the address
// space.
char* const kKernelAddress = reinterpret_cast<char*>(0xffff800000000000);

// kNonCanonicalAddress is an address outside both halves of the address
// space.
constexpr uint64_t kNonCanonicalAddress = 0x8000000000001000;

// kMisalignedVsyscallAddress is an address in the vsyscall page that is not
// the start of a vsyscall.
char* const kMisalignedVsyscallAddress =
    reinterpret_cast<char*>(0xffffffffff600100);

// kSynchronousSignals are the signals that exceptions raise.
constexpr int kSynchronousSignals[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE,
                                       SIGTRAP};

sigjmp_buf fault_jmp;
volatile int fault_signo;
volatile int fault_code;
volatile uintptr_t fault_addr;
volatile greg_t fault_rip;
volatile greg_t fault_trapno;
volatile greg_t fault_err;
volatile greg_t fault_cr2;

void RecordFault(int signo, siginfo_t* info, void* ucontext) {
  const ucontext_t* uc = static_cast<const ucontext_t*>(ucontext);
  fault_signo = signo;
  fault_code = info->si_code;
  fault_addr = reinterpret_cast<uintptr_t>(info->si_addr);
  fault_rip = uc->uc_mcontext.gregs[REG_RIP];
  fault_trapno = uc->uc_mcontext.gregs[REG_TRAPNO];
  fault_err = uc->uc_mcontext.gregs[REG_ERR];
  fault_cr2 = uc->uc_mcontext.gregs[REG_CR2];
  siglongjmp(fault_jmp, 1);
}

// TrapFrame is the trap number, error code and CR2 in a signal frame.
using TrapFrame = std::tuple<greg_t, greg_t, greg_t>;

// ScopedAlternateStack runs signal handlers with SA_ONSTACK on an alternate
// stack until the returned Cleanup is destroyed.
PosixErrorOr<Cleanup> ScopedAlternateStack() {
  static char alternate_stack[1 << 16];
  stack_t ss = {};
  ss.ss_sp = alternate_stack;
  ss.ss_size = sizeof(alternate_stack);
  stack_t old_ss;
  if (sigaltstack(&ss, &old_ss) != 0) {
    return PosixError(errno, "sigaltstack failed");
  }
  return Cleanup([old_ss] { TEST_PCHECK(sigaltstack(&old_ss, nullptr) == 0); });
}

// Calls fn(arg), which must raise signo, and returns the trap number, error
// code and CR2 in the signal frame of the signo handler. fault_code and
// fault_addr are then the signal's si_code and si_addr. The handler runs on an
// alternate stack, so fn may leave RSP unusable.
PosixErrorOr<TrapFrame> FaultFrame(void (*fn)(char*), char* arg, int signo) {
  ASSIGN_OR_RETURN_ERRNO(Cleanup stack_cleanup, ScopedAlternateStack());
  struct sigaction sa = {};
  sa.sa_sigaction = RecordFault;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
  std::vector<Cleanup> cleanups;
  for (int s : kSynchronousSignals) {
    ASSIGN_OR_RETURN_ERRNO(Cleanup cleanup, ScopedSigaction(s, sa));
    cleanups.push_back(std::move(cleanup));
  }
  if (sigsetjmp(fault_jmp, 1) == 0) {
    fn(arg);
    return PosixError(EINVAL, "no fault signal");
  }
  if (fault_signo != signo) {
    return PosixError(
        EINVAL, absl::StrCat("raised signal ", fault_signo, ", want ", signo));
  }
  return TrapFrame(fault_trapno, fault_err, fault_cr2);
}

// Calls fn(arg), which must raise signo, and returns the trap number and the
// error code in the signal frame of the signo handler.
PosixErrorOr<std::pair<greg_t, greg_t>> FaultTrapnoAndErr(void (*fn)(char*),
                                                          char* arg,
                                                          int signo) {
  ASSIGN_OR_RETURN_ERRNO(TrapFrame frame, FaultFrame(fn, arg, signo));
  return std::make_pair(std::get<0>(frame), std::get<1>(frame));
}

// Returns the trap number, error code and CR2 in the signal frame of the
// handler of signo raised by raise(3).
PosixErrorOr<TrapFrame> RaisedFrame(int signo) {
  struct sigaction sa = {};
  sa.sa_sigaction = RecordFault;
  sa.sa_flags = SA_SIGINFO;
  ASSIGN_OR_RETURN_ERRNO(auto cleanup, ScopedSigaction(signo, sa));
  if (sigsetjmp(fault_jmp, 1) == 0) {
    raise(signo);
    return PosixError(EINVAL, "no signal");
  }
  return TrapFrame(fault_trapno, fault_err, fault_cr2);
}

void ReadByte(char* p) { (void)*reinterpret_cast<volatile char*>(p); }

void WriteByte(char* p) { *reinterpret_cast<volatile char*>(p) = 1; }

void CallAddress(char* p) { reinterpret_cast<void (*)()>(p)(); }

// ReadThenWriteByte reads p, which makes its page present in the page tables,
// and then writes it.
void ReadThenWriteByte(char* p) {
  ReadByte(p);
  WriteByte(p);
}

void HaltIgnoringArg(char*) { Halt(); }

// exceptions_test_int_0x29, exceptions_test_int_0x2c and exceptions_test_int_1
// are the addresses of the int instructions in Int0x29IgnoringArg,
// Int0x2cIgnoringArg and Int1IgnoringArg.
extern "C" const char exceptions_test_int_0x29[];
extern "C" const char exceptions_test_int_0x2c[];
extern "C" const char exceptions_test_int_1[];

// Int0x29IgnoringArg executes int $0x29, which Windows uses for __fastfail.
__attribute__((noinline)) void Int0x29IgnoringArg(char*) {
  asm volatile(
      ".globl exceptions_test_int_0x29\r\n"
      "exceptions_test_int_0x29: int $0x29\r\n");
}

// Int0x2cIgnoringArg executes int $0x2c, which Windows uses for assertions.
__attribute__((noinline)) void Int0x2cIgnoringArg(char*) {
  asm volatile(
      ".globl exceptions_test_int_0x2c\r\n"
      "exceptions_test_int_0x2c: int $0x2c\r\n");
}

// Int1IgnoringArg executes int $1, whose gate user mode may not use.
__attribute__((noinline)) void Int1IgnoringArg(char*) {
  asm volatile(
      ".globl exceptions_test_int_1\r\n"
      "exceptions_test_int_1: int $1\r\n");
}

// Int4IgnoringArg executes int $4, which raises an overflow exception.
void Int4IgnoringArg(char*) { asm volatile("int $4"); }

// IcebpIgnoringArg executes icebp, which raises a debug exception.
void IcebpIgnoringArg(char*) { asm volatile(".byte 0xf1"); }

// SingleStepIgnoringArg sets EFLAGS.TF, which raises a debug exception after
// the next instruction.
void SingleStepIgnoringArg(char*) {
  asm volatile(
      "pushfq\r\n"
      "orq $0x100, (%%rsp)\r\n"
      "popfq\r\n"
      "nop\r\n"
      "nop\r\n" ::
          : "memory", "cc");
}

// kBadSelector is a GDT segment selector, with TI and RPL 0, past the end of
// the GDT, whose general protection fault has the selector as its error code.
constexpr greg_t kBadSelector = 0x1230;

// LoadBadGsIgnoringArg loads kBadSelector into GS.
void LoadBadGsIgnoringArg(char*) {
  asm volatile(
      "mov %0, %%ax\r\n"
      "mov %%ax, %%gs\r\n"
      :
      : "i"(kBadSelector)
      : "ax");
}

void ReadNonCanonicalIgnoringArg(char*) {
  (void)*reinterpret_cast<volatile char*>(kNonCanonicalAddress);
}

// PushToNonCanonicalStackIgnoringArg pushes with RSP at kNonCanonicalAddress,
// which raises a stack segment fault.
void PushToNonCanonicalStackIgnoringArg(char*) {
  asm volatile(
      "mov %%rsp, %%rbx\r\n"
      "movabs $0x8000000000001000, %%rsp\r\n"
      "push %%rax\r\n"
      "mov %%rbx, %%rsp\r\n" ::
          : "rbx", "memory");
}

// exceptions_test_push_rax is the address of a push instruction.
extern "C" const char exceptions_test_push_rax[];
asm(".pushsection .text, \"ax\"\r\n"
    ".globl exceptions_test_push_rax\r\n"
    "exceptions_test_push_rax: push %rax\r\n"
    "ud2\r\n"
    ".popsection\r\n");

// ReturnToNonCanonicalStack makes its signal return to exceptions_test_push_rax
// with RSP at kNonCanonicalAddress.
void ReturnToNonCanonicalStack(int, siginfo_t*, void* ucontext) {
  ucontext_t* uc = static_cast<ucontext_t*>(ucontext);
  uc->uc_mcontext.gregs[REG_RIP] =
      reinterpret_cast<greg_t>(exceptions_test_push_rax);
  uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(kNonCanonicalAddress);
}

// SigreturnToNonCanonicalStackIgnoringArg raises SIGUSR1, whose handler must
// be ReturnToNonCanonicalStack, so that the return from the handler enters
// user mode with RSP at kNonCanonicalAddress and the push raises a stack
// segment fault.
void SigreturnToNonCanonicalStackIgnoringArg(char*) { raise(SIGUSR1); }

// ReturnToNonCanonicalRip makes its signal return with RIP at
// kNonCanonicalAddress.
void ReturnToNonCanonicalRip(int, siginfo_t*, void* ucontext) {
  ucontext_t* uc = static_cast<ucontext_t*>(ucontext);
  uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(kNonCanonicalAddress);
}

// SigreturnToNonCanonicalRipIgnoringArg raises SIGUSR2, whose handler must be
// ReturnToNonCanonicalRip, so that the return from the handler enters user
// mode with RIP at kNonCanonicalAddress, which raises a general protection
// fault.
void SigreturnToNonCanonicalRipIgnoringArg(char*) { raise(SIGUSR2); }

void Ud2IgnoringArg(char*) { asm volatile("ud2"); }

void Int3CompactIgnoringArg(char*) { Int3Compact(); }

void Int3NormalIgnoringArg(char*) { Int3Normal(); }

void DivideByZeroIgnoringArg(char*) {
  uint32_t divisor = 0;
  asm volatile(
      "xor %%edx, %%edx\r\n"
      "mov $1, %%eax\r\n"
      "divl %0\r\n"
      :
      : "m"(divisor)
      : "ax", "dx");
}

// SSEDivideByZeroIgnoringArg divides by zero with the SSE divide by zero
// exception unmasked.
void SSEDivideByZeroIgnoringArg(char*) {
  uint32_t mxcsr = kMXCSRDefault & ~kMXCSRDiv0Mask;
  float x = 1;
  float y = 0;
  asm volatile(
      "ldmxcsr %[mxcsr]\r\n"
      "divss %[y], %[x]\r\n"
      : [x] "+x"(x)
      : [mxcsr] "m"(mxcsr), [y] "x"(y));
}

// X87DivideByZeroIgnoringArg divides by zero with the x87 divide by zero
// exception unmasked.
void X87DivideByZeroIgnoringArg(char*) {
  uint16_t control_word = kX87ControlWordDefault & ~kX87ControlWordDiv0Mask;
  int32_t quotient;
  int32_t value = 1;
  int32_t divisor = 0;
  asm volatile(
      "fldcw %[cw]\r\n"
      "fildl %[value]\r\n"
      "fidivl %[divisor]\r\n"
      "fistpl %[quotient]\r\n"
      : [quotient] "=m"(quotient)
      : [cw] "m"(control_word), [value] "m"(value), [divisor] "m"(divisor));
}

// ResetFloatingPoint restores the default x87 and SSE control words and
// clears pending floating point exceptions.
void ResetFloatingPoint() {
  uint32_t mxcsr = kMXCSRDefault;
  asm volatile(
      "fninit\r\n"
      "ldmxcsr %0\r\n"
      :
      : "m"(mxcsr));
}

TEST(ExceptionTest, TrapTrapnoAndErr) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));

  struct Case {
    const char* name;
    void (*fn)(char*);
    int signo;
    greg_t want_trapno;
    bool needs_int3;
    // want_code is the signal's si_code, if the case checks it.
    std::optional<int> want_code;
    // want_no_addr is true if the signal has si_addr 0, as from Linux's
    // force_sig().
    bool want_no_addr;
  };
  const Case cases[] = {
      {"ud2", Ud2IgnoringArg, SIGILL, kTrapInvalidOpcode, false, ILL_ILLOPN,
       false},
      {"int3", Int3CompactIgnoringArg, SIGTRAP, kTrapBreakpoint, true,
       SI_KERNEL, true},
      {"int $3", Int3NormalIgnoringArg, SIGTRAP, kTrapBreakpoint, true,
       SI_KERNEL, true},
      {"icebp", IcebpIgnoringArg, SIGTRAP, kTrapDebug, false, std::nullopt,
       false},
      {"single step", SingleStepIgnoringArg, SIGTRAP, kTrapDebug, false,
       std::nullopt, false},
      {"divide by zero", DivideByZeroIgnoringArg, SIGFPE, kTrapDivideError,
       false, std::nullopt, false},
      {"SSE divide by zero", SSEDivideByZeroIgnoringArg, SIGFPE,
       kTrapSIMDFloatingPoint, false, FPE_FLTDIV, false},
      {"push to non-canonical stack", PushToNonCanonicalStackIgnoringArg,
       SIGBUS, kTrapStackSegment, false, SI_KERNEL, true},
      {"sigreturn to non-canonical stack",
       SigreturnToNonCanonicalStackIgnoringArg, SIGBUS, kTrapStackSegment,
       false, SI_KERNEL, true},
  };
  struct sigaction usr1 = {};
  usr1.sa_sigaction = ReturnToNonCanonicalStack;
  usr1.sa_flags = SA_SIGINFO;
  auto const usr1_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, usr1));
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    if (c.needs_int3 && PlatformSupportInt3() != PlatformSupport::Allowed) {
      continue;
    }
    // A page fault first, so that the frame reports the case's own trap.
    ASSERT_NO_ERRNO(
        FaultFrame(ReadByte, static_cast<char*>(none.ptr()), SIGSEGV));
    EXPECT_EQ(
        ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(c.fn, nullptr, c.signo)),
        std::make_pair(c.want_trapno, greg_t{0}));
    if (c.want_code.has_value()) {
      EXPECT_EQ(fault_code, *c.want_code);
    }
    if (c.want_no_addr) {
      EXPECT_EQ(fault_addr, uintptr_t{0});
    }
    ResetFloatingPoint();
  }
}

TEST(ExceptionTest, X87FloatingPointTrapnoAndErr) {
  // The ptrace platform cannot get the host's trap number, and reports every
  // floating point SIGFPE as a SIMD floating point exception.
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                FaultTrapnoAndErr(X87DivideByZeroIgnoringArg, nullptr, SIGFPE)),
            std::make_pair(kTrapX87FloatingPoint, greg_t{0}));
  EXPECT_EQ(fault_code, FPE_FLTDIV);
  ResetFloatingPoint();
}

// ExitWithAlignmentCheckFrame exits with status 0 if the signal has si_code
// BUS_ADRALN and no address and its frame reports an alignment check with
// error code 0, as from Linux's do_trap(), and with status 1 otherwise. It
// runs with EFLAGS.AC set, so it makes no unaligned accesses.
void ExitWithAlignmentCheckFrame(int, siginfo_t* info, void* ucontext) {
  const ucontext_t* uc = static_cast<const ucontext_t*>(ucontext);
  bool const ok = info->si_code == BUS_ADRALN && info->si_addr == nullptr &&
                  uc->uc_mcontext.gregs[REG_TRAPNO] == kTrapAlignmentCheck &&
                  uc->uc_mcontext.gregs[REG_ERR] == 0;
  syscall(SYS_exit_group, ok ? 0 : 1);
}

TEST(ExceptionTest, AlignmentCheckTrapnoAndErr) {
  SKIP_IF(PlatformSupportAlignmentCheck() != PlatformSupport::Allowed);

  EXPECT_EXIT(
      {
        struct sigaction sa = {};
        sa.sa_sigaction = ExitWithAlignmentCheckFrame;
        sa.sa_flags = SA_SIGINFO;
        TEST_PCHECK(sigaction(SIGBUS, &sa, nullptr) == 0);
        char array[16];
        SetAlignmentCheck();
        for (int i = 0; i < 8; i++) {
          // At least 7/8 offsets will be unaligned here.
          uint64_t* ptr = reinterpret_cast<uint64_t*>(&array[i]);
          asm("mov %0, 0(%0)\r\n" : : "r"(ptr) : "ax");
        }
      },
      ::testing::ExitedWithCode(0), "");
}

TEST(ExceptionTest, SignalWithoutExceptionReportsLastTrap) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  char* const addr = static_cast<char*>(none.ptr());
  TrapFrame const fault =
      ASSERT_NO_ERRNO_AND_VALUE(FaultFrame(WriteByte, addr, SIGSEGV));
  ASSERT_EQ(std::get<0>(fault), kTrapPageFault);
  ASSERT_EQ(std::get<2>(fault), reinterpret_cast<greg_t>(addr));

  // Signals that no exception raised report the last exception, as in Linux,
  // also after a save and restore.
  for (int signo : {SIGUSR1, SIGSEGV, SIGBUS, SIGILL}) {
    SCOPED_TRACE(signo);
    MaybeSave();
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(RaisedFrame(signo)), fault);
  }
}

TEST(ExceptionTest, ExceptionKeepsLastPageFaultAddress) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  char* const addr = static_cast<char*>(none.ptr());
  ASSERT_NO_ERRNO(FaultFrame(WriteByte, addr, SIGSEGV));

  // An exception other than a page fault replaces the trap number and error
  // code, and leaves CR2 at the address of the last page fault.
  ASSERT_NO_ERRNO(FaultFrame(Ud2IgnoringArg, nullptr, SIGILL));
  MaybeSave();
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(RaisedFrame(SIGUSR1)),
            TrapFrame(kTrapInvalidOpcode, 0, reinterpret_cast<greg_t>(addr)));
}

// nested_frame is the signal frame of RecordNestedFaultAndOverwriteFrame.
TrapFrame nested_frame;

// RecordNestedFaultAndOverwriteFrame records its signal frame in nested_frame,
// skips the faulting ud2, and overwrites the frame's trap number, error code
// and CR2, which sigreturn must ignore.
void RecordNestedFaultAndOverwriteFrame(int, siginfo_t*, void* ucontext) {
  ucontext_t* uc = static_cast<ucontext_t*>(ucontext);
  nested_frame =
      TrapFrame(uc->uc_mcontext.gregs[REG_TRAPNO],
                uc->uc_mcontext.gregs[REG_ERR], uc->uc_mcontext.gregs[REG_CR2]);
  uc->uc_mcontext.gregs[REG_RIP] += 2;
  uc->uc_mcontext.gregs[REG_TRAPNO] = 99;
  uc->uc_mcontext.gregs[REG_ERR] = 99;
  uc->uc_mcontext.gregs[REG_CR2] = 99;
}

// Ud2InHandler executes ud2 in a SIGSEGV handler, and returns to fault_jmp.
void Ud2InHandler(int, siginfo_t*, void*) {
  asm volatile("ud2");
  siglongjmp(fault_jmp, 1);
}

TEST(ExceptionTest, SigreturnKeepsLastTrap) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  greg_t const addr = reinterpret_cast<greg_t>(none.ptr());

  struct sigaction segv = {};
  segv.sa_sigaction = Ud2InHandler;
  segv.sa_flags = SA_SIGINFO;
  auto const segv_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, segv));
  struct sigaction ill = {};
  ill.sa_sigaction = RecordNestedFaultAndOverwriteFrame;
  ill.sa_flags = SA_SIGINFO;
  auto const ill_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGILL, ill));
  if (sigsetjmp(fault_jmp, 1) == 0) {
    ReadByte(static_cast<char*>(none.ptr()));
  }

  // The nested ud2 reports its own trap, and keeps CR2 from the page fault.
  EXPECT_EQ(nested_frame, TrapFrame(kTrapInvalidOpcode, 0, addr));
  // sigreturn does not restore the trap number, error code or CR2.
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(RaisedFrame(SIGUSR1)),
            TrapFrame(kTrapInvalidOpcode, 0, addr));
}

TEST(ExceptionTest, ForkedChildReportsLastTrap) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  TrapFrame const fault = ASSERT_NO_ERRNO_AND_VALUE(
      FaultFrame(WriteByte, static_cast<char*>(none.ptr()), SIGSEGV));

  pid_t const child = fork();
  if (child == 0) {
    PosixErrorOr<TrapFrame> frame = RaisedFrame(SIGUSR1);
    TEST_CHECK(frame.ok());
    TEST_CHECK(frame.ValueOrDie() == fault);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

TEST(ExceptionTest, NewThreadReportsCreatorsLastTrap) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  TrapFrame const fault = ASSERT_NO_ERRNO_AND_VALUE(
      FaultFrame(WriteByte, static_cast<char*>(none.ptr()), SIGSEGV));

  PosixErrorOr<TrapFrame> thread_frame = PosixError(EINVAL, "not run");
  ScopedThread([&] { thread_frame = RaisedFrame(SIGUSR1); }).Join();
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(thread_frame), fault);
}

TEST(ExceptionTest, OtherThreadsExceptionLeavesLastTrap) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  TrapFrame const fault = ASSERT_NO_ERRNO_AND_VALUE(
      FaultFrame(WriteByte, static_cast<char*>(none.ptr()), SIGSEGV));

  ScopedThread([] {
    TEST_CHECK(FaultFrame(Ud2IgnoringArg, nullptr, SIGILL).ok());
  }).Join();
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(RaisedFrame(SIGUSR1)), fault);
}

// TrapFrameFlag returns frame as the value of --exec_check_frame.
std::string TrapFrameFlag(const TrapFrame& frame) {
  return absl::StrCat(std::get<0>(frame), ",", std::get<1>(frame), ",",
                      std::get<2>(frame));
}

// CheckRaisedFrame raises SIGUSR1 and returns 0 if its signal frame reports
// the trap number, error code and CR2 in want, which is formatted as
// TrapFrameFlag formats them, and 1 otherwise.
int CheckRaisedFrame(const std::string& want) {
  PosixErrorOr<TrapFrame> frame = RaisedFrame(SIGUSR1);
  if (!frame.ok()) {
    std::cerr << "RaisedFrame(SIGUSR1) failed: " << frame.error() << std::endl;
    return 1;
  }
  std::string const got = TrapFrameFlag(frame.ValueOrDie());
  if (got != want) {
    std::cerr << "frame reports " << got << ", want " << want << std::endl;
    return 1;
  }
  return 0;
}

TEST(ExceptionTest, ExecKeepsLastTrap) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));

  pid_t const child = fork();
  if (child == 0) {
    PosixErrorOr<TrapFrame> fault =
        FaultFrame(ReadByte, static_cast<char*>(none.ptr()), SIGSEGV);
    TEST_CHECK(fault.ok());
    std::string const flag =
        absl::StrCat("--exec_check_frame=", TrapFrameFlag(fault.ValueOrDie()));
    char exe[] = "/proc/self/exe";
    char* const argv[] = {exe, const_cast<char*>(flag.c_str()), nullptr};
    execve(exe, argv, environ);
    TEST_PCHECK_MSG(false, "execve failed");
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

TEST(ExceptionTest, PageFaultTrapnoAndErr) {
  // The ptrace platform cannot get the host's fault error code, and handles
  // every SIGSEGV as a page fault.
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  // A read of a shared memfd mapping past the end of the file raises SIGBUS
  // from a page fault.
  int const memfd = memfd_create("trapno", 0);
  ASSERT_THAT(memfd, SyscallSucceeds());
  FileDescriptor fd(memfd);
  Mapping past_eof = ASSERT_NO_ERRNO_AND_VALUE(
      Mmap(nullptr, kPageSize, PROT_READ, MAP_SHARED, fd.get(), 0));

  struct Case {
    const char* name;
    void (*fn)(char*);
    char* addr;
    int signo;
    greg_t want_err;
  };
  const Case cases[] = {
      {"read", ReadByte, static_cast<char*>(none.ptr()), SIGSEGV,
       kPageFaultUser},
      {"write", WriteByte, static_cast<char*>(none.ptr()), SIGSEGV,
       kPageFaultUser | kPageFaultWrite},
      {"instruction fetch", CallAddress, static_cast<char*>(none.ptr()),
       SIGSEGV, kPageFaultUser | kPageFaultInstructionFetch},
      {"kernel address read", ReadByte, kKernelAddress, SIGSEGV,
       kPageFaultUser | kPageFaultProtection},
      {"kernel address write", WriteByte, kKernelAddress, SIGSEGV,
       kPageFaultUser | kPageFaultWrite | kPageFaultProtection},
      {"read past end of shared file", ReadByte,
       static_cast<char*>(past_eof.ptr()), SIGBUS, kPageFaultUser},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_EQ(
        ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(c.fn, c.addr, c.signo)),
        std::make_pair(kTrapPageFault, c.want_err));
    if (c.signo == SIGBUS) {
      EXPECT_EQ(fault_code, BUS_ADRERR);
    }
  }
}

// kUnpopulatedAnonLength is the length of an anonymous mapping whose pages
// gVisor maps only on access, as Linux does. gVisor maps every page of a
// shorter one when it is created.
constexpr size_t kUnpopulatedAnonLength = 2 * kHugePageSize;

TEST(ExceptionTest, PresentPageFaultTrapnoAndErr) {
  Mapping read_only = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kUnpopulatedAnonLength, PROT_READ, MAP_PRIVATE));
  EXPECT_EQ(
      ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(
          ReadThenWriteByte, static_cast<char*>(read_only.ptr()), SIGSEGV)),
      std::make_pair(kTrapPageFault,
                     kPageFaultUser | kPageFaultWrite | kPageFaultProtection));
}

TEST(ExceptionTest, UntouchedPageFaultTrapnoAndErr) {
  // gVisor maps every page of a short anonymous mapping when it is created,
  // where Linux maps none, and ptrace retries a write fault as a read, which
  // maps the page.
  greg_t const short_write_present =
      IsRunningOnGvisor() ? kPageFaultProtection : 0;
  greg_t const long_write_present =
      GvisorPlatform() == Platform::kPtrace ? kPageFaultProtection : 0;
  struct Case {
    const char* name;
    void (*fn)(char*);
    size_t length;
    greg_t want_err;
  };
  const Case cases[] = {
      {"write to short mapping", WriteByte, kPageSize,
       kPageFaultUser | kPageFaultWrite | short_write_present},
      {"write to long mapping", WriteByte, kUnpopulatedAnonLength,
       kPageFaultUser | kPageFaultWrite | long_write_present},
      // Linux handles an instruction fetch from a page that is not present as
      // a read, which maps the page, so the fetch faults again with the page
      // present.
      {"instruction fetch from short mapping", CallAddress, kPageSize,
       kPageFaultUser | kPageFaultInstructionFetch | kPageFaultProtection},
      {"instruction fetch from long mapping", CallAddress,
       kUnpopulatedAnonLength,
       kPageFaultUser | kPageFaultInstructionFetch | kPageFaultProtection},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    Mapping read_only =
        ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(c.length, PROT_READ, MAP_PRIVATE));
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(
                  c.fn, static_cast<char*>(read_only.ptr()), SIGSEGV)),
              std::make_pair(kTrapPageFault, c.want_err));
  }
}

TEST(ExceptionTest, FetchPastEndOfFileTrapnoAndErr) {
  // A file of one page, mapped over two pages, so that the second page of each
  // mapping is past the end of the file.
  int const memfd = memfd_create("fetch", 0);
  ASSERT_THAT(memfd, SyscallSucceeds());
  FileDescriptor fd(memfd);
  ASSERT_THAT(ftruncate(fd.get(), kPageSize), SyscallSucceeds());

  struct Case {
    const char* name;
    int prot;
    int flags;
    // offset is the offset of the fetch in the mapping.
    size_t offset;
    int want_signo;
    greg_t want_err;
  };
  // Linux handles an instruction fetch from a page that is not present as a
  // read if its vma permits some access. Past the end of the file the read
  // raises SIGBUS with the fetch's error code. Before it the read maps the
  // page, so the fetch faults again with the page present.
  const Case cases[] = {
      {"shared executable past end", PROT_READ | PROT_EXEC, MAP_SHARED,
       kPageSize, SIGBUS, kPageFaultUser | kPageFaultInstructionFetch},
      {"private executable past end", PROT_READ | PROT_EXEC, MAP_PRIVATE,
       kPageSize, SIGBUS, kPageFaultUser | kPageFaultInstructionFetch},
      {"shared readable past end", PROT_READ, MAP_SHARED, kPageSize, SIGBUS,
       kPageFaultUser | kPageFaultInstructionFetch},
      {"private readable past end", PROT_READ, MAP_PRIVATE, kPageSize, SIGBUS,
       kPageFaultUser | kPageFaultInstructionFetch},
      {"shared readable before end", PROT_READ, MAP_SHARED, 0, SIGSEGV,
       kPageFaultUser | kPageFaultInstructionFetch | kPageFaultProtection},
  };
  // Map every case first, so that each fetch faults at its own address.
  std::vector<Mapping> mappings;
  for (const Case& c : cases) {
    mappings.push_back(ASSERT_NO_ERRNO_AND_VALUE(
        Mmap(nullptr, 2 * kPageSize, c.prot, c.flags, fd.get(), 0)));
  }
  for (size_t i = 0; i < mappings.size(); i++) {
    const Case& c = cases[i];
    SCOPED_TRACE(c.name);
    char* const addr = static_cast<char*>(mappings[i].ptr()) + c.offset;
    EXPECT_EQ(
        ASSERT_NO_ERRNO_AND_VALUE(FaultFrame(CallAddress, addr, c.want_signo)),
        TrapFrame(kTrapPageFault, c.want_err, reinterpret_cast<greg_t>(addr)));
    if (c.want_signo == SIGBUS) {
      EXPECT_EQ(fault_code, BUS_ADRERR);
    }
  }
}

// kHoleFilePages is the size in pages of the files that FileWithHole makes.
constexpr int kHoleFilePages = 16;

// FileWithHole returns a file of kHoleFilePages pages whose page 1 is a hole.
PosixErrorOr<TempPath> FileWithHole() {
  ASSIGN_OR_RETURN_ERRNO(TempPath file, TempPath::CreateFile());
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor fd, Open(file.path(), O_WRONLY));
  std::vector<char> const page(kPageSize, 'a');
  for (int i = 0; i < kHoleFilePages; i++) {
    if (i == 1) {
      continue;
    }
    RETURN_ERROR_IF_SYSCALL_FAIL(
        pwrite(fd.get(), page.data(), kPageSize, i * kPageSize));
  }
  return std::move(file);
}

// HoleWriteFaultErr maps path read-only, reads its page 0, and returns the
// error code of a write fault on its page 1.
PosixErrorOr<greg_t> HoleWriteFaultErr(const std::string& path) {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor fd, Open(path, O_RDONLY));
  ASSIGN_OR_RETURN_ERRNO(Mapping m, Mmap(nullptr, kHoleFilePages * kPageSize,
                                         PROT_READ, MAP_PRIVATE, fd.get(), 0));
  char* const p = static_cast<char*>(m.ptr());
  ReadByte(p);
  ASSIGN_OR_RETURN_ERRNO(auto frame,
                         FaultTrapnoAndErr(WriteByte, p + kPageSize, SIGSEGV));
  return frame.second;
}

TEST(ExceptionTest, PageFaultErrIgnoresOtherProcessesReads) {
  // Linux reports whether its page tables map the page, which can depend on
  // whether another process has read the page from the file. gVisor reports
  // whether it has mapped the page for this process.
  SKIP_IF(!IsRunningOnGvisor());
  TempPath const read_file = ASSERT_NO_ERRNO_AND_VALUE(FileWithHole());
  TempPath const unread_file = ASSERT_NO_ERRNO_AND_VALUE(FileWithHole());

  // Another process reads page 1 of read_file through its own file
  // descriptor.
  pid_t const child = fork();
  if (child == 0) {
    int const fd = open(read_file.path().c_str(), O_RDONLY);
    TEST_PCHECK(fd >= 0);
    char c;
    TEST_PCHECK(pread(fd, &c, 1, kPageSize) == 1);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(HoleWriteFaultErr(read_file.path())),
            ASSERT_NO_ERRNO_AND_VALUE(HoleWriteFaultErr(unread_file.path())));
}

TEST(ExceptionTest, GeneralProtectionFaultTrapnoAndErr) {
  // The ptrace platform handles every SIGSEGV as a page fault.
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);

  struct Case {
    const char* name;
    void (*fn)(char*);
    greg_t want_err;
    // int_address is the address of the int instruction, or nullptr if the
    // case is not an int instruction.
    const char* int_address;
  };
  // An int instruction through a gate that user mode may not use has error
  // code (vector << 3) | 2, which marks the vector as an IDT entry, and RIP at
  // the instruction. Linux with FRED from 6.9 until 7.3, and stable kernels
  // without the fix, report it with error code 0 and RIP past the instruction
  // instead, from fred_intx(), and systrap reports the host's values.
  const Case cases[] = {
      {"hlt", HaltIgnoringArg, 0, nullptr},
      {"non-canonical read", ReadNonCanonicalIgnoringArg, 0, nullptr},
      {"sigreturn to non-canonical rip", SigreturnToNonCanonicalRipIgnoringArg,
       0, nullptr},
      {"mov to gs", LoadBadGsIgnoringArg, kBadSelector, nullptr},
      {"int $1", Int1IgnoringArg, (1 << 3) | 2, exceptions_test_int_1},
      {"int $0x29", Int0x29IgnoringArg, (0x29 << 3) | 2,
       exceptions_test_int_0x29},
      {"int $0x2c", Int0x2cIgnoringArg, (0x2c << 3) | 2,
       exceptions_test_int_0x2c},
  };
  struct sigaction usr2 = {};
  usr2.sa_sigaction = ReturnToNonCanonicalRip;
  usr2.sa_flags = SA_SIGINFO;
  auto const usr2_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR2, usr2));
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    std::pair<greg_t, greg_t> const got =
        ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(c.fn, nullptr, SIGSEGV));
    greg_t const rip = fault_rip;
    if (c.int_address == nullptr) {
      EXPECT_EQ(got, std::make_pair(kTrapGeneralProtection, c.want_err));
    } else {
      greg_t const int_rip = reinterpret_cast<greg_t>(c.int_address);
      EXPECT_THAT(std::make_tuple(got.first, got.second, rip),
                  ::testing::AnyOf(
                      ::testing::Eq(std::make_tuple(kTrapGeneralProtection,
                                                    c.want_err, int_rip)),
                      ::testing::Eq(std::make_tuple(kTrapGeneralProtection,
                                                    greg_t{0}, int_rip + 2))));
    }
    // Linux raises it with force_sig(), which gives it no address.
    EXPECT_EQ(fault_code, SI_KERNEL);
    EXPECT_EQ(fault_addr, uintptr_t{0});
  }
}

TEST(ExceptionTest, OverflowTrapnoAndErr) {
  // The ptrace platform handles every SIGSEGV as a page fault.
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                FaultTrapnoAndErr(Int4IgnoringArg, nullptr, SIGSEGV)),
            std::make_pair(kTrapOverflow, greg_t{0}));
  EXPECT_EQ(fault_code, SI_KERNEL);
  EXPECT_EQ(fault_addr, uintptr_t{0});
}

TEST(ExceptionTest, MisalignedVsyscallTrapnoAndErr) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  TrapFrame const fault = ASSERT_NO_ERRNO_AND_VALUE(
      FaultFrame(ReadByte, static_cast<char*>(none.ptr()), SIGSEGV));

  TrapFrame const frame = ASSERT_NO_ERRNO_AND_VALUE(
      FaultFrame(CallAddress, kMisalignedVsyscallAddress, SIGSEGV));
  if (ASSERT_NO_ERRNO_AND_VALUE(IsVsyscallEnabled())) {
    // Linux kernels that emulate the vsyscall page, and gVisor, raise SIGSEGV
    // with SI_KERNEL from emulate_vsyscall() and keep the last trap.
    EXPECT_EQ(fault_code, SI_KERNEL);
    EXPECT_EQ(fault_addr, uintptr_t{0});
    EXPECT_EQ(frame, fault);
    return;
  }
  // Without the vsyscall page, the call is an instruction fetch page fault on a
  // kernel address.
  EXPECT_EQ(fault_code, SEGV_MAPERR);
  EXPECT_EQ(frame,
            TrapFrame(kTrapPageFault,
                      kPageFaultUser | kPageFaultInstructionFetch |
                          kPageFaultProtection,
                      reinterpret_cast<greg_t>(kMisalignedVsyscallAddress)));
}

// kVsyscallGettimeofday, kVsyscallTime and kVsyscallGetcpu are the vsyscalls.
constexpr uintptr_t kVsyscallGettimeofday = 0xffffffffff600000;
constexpr uintptr_t kVsyscallTime = 0xffffffffff600400;
constexpr uintptr_t kVsyscallGetcpu = 0xffffffffff600800;

void VsyscallGettimeofdayTv(char* p) {
  reinterpret_cast<long (*)(char*, char*)>(kVsyscallGettimeofday)(p, nullptr);
}

void VsyscallGettimeofdayTz(char* p) {
  reinterpret_cast<long (*)(char*, char*)>(kVsyscallGettimeofday)(nullptr, p);
}

void VsyscallTime(char* p) {
  reinterpret_cast<long (*)(char*)>(kVsyscallTime)(p);
}

void VsyscallGetcpuCpu(char* p) {
  reinterpret_cast<long (*)(char*, char*, char*)>(kVsyscallGetcpu)(p, nullptr,
                                                                   nullptr);
}

void VsyscallGetcpuNode(char* p) {
  reinterpret_cast<long (*)(char*, char*, char*)>(kVsyscallGetcpu)(nullptr, p,
                                                                   nullptr);
}

TEST(ExceptionTest, VsyscallKernelOutputTrapnoAndErr) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsVsyscallEnabled()));

  struct Case {
    const char* name;
    void (*fn)(char*);
  };
  const Case cases[] = {
      {"gettimeofday tv", VsyscallGettimeofdayTv},
      {"gettimeofday tz", VsyscallGettimeofdayTz},
      {"time", VsyscallTime},
      {"getcpu cpu", VsyscallGetcpuCpu},
      {"getcpu node", VsyscallGetcpuNode},
  };
  // emulate_vsyscall() raises SIGSEGV for an output pointer that is not a user
  // address from write_ok_or_segv(), which records a write page fault there.
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ASSERT_NO_ERRNO(FaultFrame(Ud2IgnoringArg, nullptr, SIGILL));
    EXPECT_EQ(
        ASSERT_NO_ERRNO_AND_VALUE(FaultFrame(c.fn, kKernelAddress, SIGSEGV)),
        TrapFrame(kTrapPageFault, kPageFaultUser | kPageFaultWrite,
                  reinterpret_cast<greg_t>(kKernelAddress)));
    EXPECT_EQ(fault_code, SEGV_MAPERR);
    EXPECT_EQ(fault_addr, reinterpret_cast<uintptr_t>(kKernelAddress));
  }
}

// kTaskSizeMaxes are Linux's TASK_SIZE_MAX with 4-level and 5-level paging.
constexpr uintptr_t kTaskSizeMaxes[] = {0x7ffffffff000, 0xfffffffffff000};

// Calls the time vsyscall with output pointer p, which must raise SIGSEGV, and
// returns the signal's si_code.
PosixErrorOr<int> VsyscallTimeSigsegvCode(uintptr_t p) {
  PosixErrorOr<TrapFrame> const frame =
      FaultFrame(VsyscallTime, reinterpret_cast<char*>(p), SIGSEGV);
  if (!frame.ok()) {
    return frame.error();
  }
  int const code = fault_code;
  return code;
}

TEST(ExceptionTest, VsyscallOutputAboveTaskSizeMax) {
  // gVisor rejects a vsyscall output pointer above the host's TASK_SIZE_MAX,
  // as Linux 7.0 does. Linux 6.6 and 6.8 accept any pointer below 1 << 63, and
  // 6.1 also rejects a pointer whose output would end past TASK_SIZE_MAX.
  SKIP_IF(!IsRunningOnGvisor());

  // 1 << 56 is above TASK_SIZE_MAX with both 4-level and 5-level paging.
  char* const above = reinterpret_cast<char*>(uintptr_t{1} << 56);
  ASSERT_NO_ERRNO(FaultFrame(Ud2IgnoringArg, nullptr, SIGILL));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(FaultFrame(VsyscallTime, above, SIGSEGV)),
            TrapFrame(kTrapPageFault, kPageFaultUser | kPageFaultWrite,
                      reinterpret_cast<greg_t>(above)));
  EXPECT_EQ(fault_code, SEGV_MAPERR);
  EXPECT_EQ(fault_addr, reinterpret_cast<uintptr_t>(above));

  // The time vsyscall accepts a pointer at the host's TASK_SIZE_MAX, and the
  // write to it fails with EFAULT, for which emulate_vsyscall() raises SIGSEGV
  // with SI_KERNEL. It rejects a pointer one byte above with SEGV_MAPERR. The
  // other entry of kTaskSizeMaxes gives the same si_code for both pointers.
  int boundaries = 0;
  for (uintptr_t const task_size_max : kTaskSizeMaxes) {
    SCOPED_TRACE(absl::StrCat("TASK_SIZE_MAX ", absl::Hex(task_size_max)));
    int const at =
        ASSERT_NO_ERRNO_AND_VALUE(VsyscallTimeSigsegvCode(task_size_max));
    int const above_by_one =
        ASSERT_NO_ERRNO_AND_VALUE(VsyscallTimeSigsegvCode(task_size_max + 1));
    if (at == SI_KERNEL && above_by_one == SEGV_MAPERR) {
      boundaries++;
    } else {
      EXPECT_EQ(at, above_by_one);
    }
  }
  EXPECT_EQ(boundaries, 1);
}

TEST(ExceptionTest, Int3Normal) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGTRAP, sa));

  EXPECT_EXIT(Int3Normal(), ::testing::KilledBySignal(SIGTRAP), "");
}

TEST(ExceptionTest, Int3Compact) {
  // See above.
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGTRAP, sa));

  EXPECT_EXIT(Int3Compact(), ::testing::KilledBySignal(SIGTRAP), "");
}
#endif

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);
#if defined(__x86_64__)
  std::string const want = absl::GetFlag(FLAGS_exec_check_frame);
  if (!want.empty()) {
    return gvisor::testing::CheckRaisedFrame(want);
  }
#endif
  return gvisor::testing::RunAllTests();
}
