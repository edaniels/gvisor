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
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/attributes.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/platform_util.h"
#include "test/util/posix_error.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"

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
void ExitIfSiKernelHandler(int sig, siginfo_t* info, void* ctx) {
  _exit(info->si_code == SI_KERNEL ? 0 : 1);
}

// A general protection fault is not a page fault and reports SI_KERNEL.
TEST(ExceptionTest, HaltIsSiKernel) {
  struct sigaction sa = {};
  sa.sa_sigaction = ExitIfSiKernelHandler;
  sa.sa_flags = SA_SIGINFO;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, sa));

  EXPECT_EXIT(Halt(), ::testing::ExitedWithCode(0), "");
}

// So does an access to a non-canonical address.
TEST(ExceptionTest, NonCanonicalAccessIsSiKernel) {
  struct sigaction sa = {};
  sa.sa_sigaction = ExitIfSiKernelHandler;
  sa.sa_flags = SA_SIGINFO;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, sa));

  constexpr uintptr_t kNonCanonicalAddress = 0x8000000000000000;
  EXPECT_EXIT(*reinterpret_cast<volatile char*>(kNonCanonicalAddress) = 1,
              ::testing::ExitedWithCode(0), "");
}
#endif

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
constexpr greg_t kTrapGeneralProtection = 13;
constexpr greg_t kTrapPageFault = 14;
constexpr greg_t kTrapAlignmentCheck = 17;
constexpr greg_t kPageFaultProtection = 1 << 0;
constexpr greg_t kPageFaultWrite = 1 << 1;
constexpr greg_t kPageFaultUser = 1 << 2;
constexpr greg_t kPageFaultInstructionFetch = 1 << 4;

// kKernelAddress is a canonical address in the kernel half of the address
// space.
char* const kKernelAddress = reinterpret_cast<char*>(0xffff800000000000);

sigjmp_buf fault_jmp;
volatile int fault_signo;
volatile greg_t fault_trapno;
volatile greg_t fault_err;
volatile greg_t fault_cr2;

void RecordFault(int signo, siginfo_t*, void* ucontext) {
  const ucontext_t* uc = static_cast<const ucontext_t*>(ucontext);
  fault_signo = signo;
  fault_trapno = uc->uc_mcontext.gregs[REG_TRAPNO];
  fault_err = uc->uc_mcontext.gregs[REG_ERR];
  fault_cr2 = uc->uc_mcontext.gregs[REG_CR2];
  if (signo == SIGBUS) {
    ClearAlignmentCheck();
  }
  siglongjmp(fault_jmp, 1);
}

// Calls fn(arg), which must raise signo, and returns the trap number and the
// error code in the signal frame of the signo handler. Both SIGSEGV and
// SIGBUS are caught so an unexpected signal does not kill the test process.
//
// The ptrace platform cannot get the host's fault error code, and does not
// tell page faults from general protection faults, so callers skip on it.
PosixErrorOr<std::pair<greg_t, greg_t>> FaultTrapnoAndErr(void (*fn)(char*),
                                                          char* arg,
                                                          int signo) {
  struct sigaction sa = {};
  sa.sa_sigaction = RecordFault;
  sa.sa_flags = SA_SIGINFO;
  ASSIGN_OR_RETURN_ERRNO(auto cleanup_segv, ScopedSigaction(SIGSEGV, sa));
  ASSIGN_OR_RETURN_ERRNO(auto cleanup_bus, ScopedSigaction(SIGBUS, sa));
  if (sigsetjmp(fault_jmp, 1) == 0) {
    fn(arg);
    return PosixError(EINVAL, "no fault signal");
  }
  if (fault_signo != signo) {
    return PosixError(EINVAL, "wrong fault signal");
  }
  return std::make_pair(fault_trapno, fault_err);
}

void ReadByte(char* p) { (void)*reinterpret_cast<volatile char*>(p); }

void WriteByte(char* p) { *reinterpret_cast<volatile char*>(p) = 1; }

void AlignmentCheckIgnoringArg(char*) {
  char array[16];
  SetAlignmentCheck();
  uint64_t* ptr = reinterpret_cast<uint64_t*>(&array[1]);
  asm volatile("mov %0, 0(%0)\r\n" : : "r"(ptr) : "ax");
  ClearAlignmentCheck();
}

ABSL_ATTRIBUTE_NO_SANITIZE_CFI
#if defined(__clang__) && !defined(__apple_build_version__) && \
    __clang_major__ >= 16
__attribute__((no_sanitize("kcfi")))
#endif
void CallAddress(char* p) {
  reinterpret_cast<void (*)()>(p)();
}

void HaltIgnoringArg(char*) { Halt(); }

// Int0x29IgnoringArg executes int $0x29, which Windows uses for __fastfail.
void Int0x29IgnoringArg(char*) { asm volatile("int $0x29"); }

// Int0x2cIgnoringArg executes int $0x2c, which Windows uses for assertions.
void Int0x2cIgnoringArg(char*) { asm volatile("int $0x2c"); }

TEST(ExceptionTest, PageFaultTrapnoAndErr) {
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  // A read of a shared memfd mapping past the end of the file raises SIGBUS
  // from a page fault.
  int const memfd = memfd_create("trapno", 0);
  ASSERT_THAT(memfd, SyscallSucceeds());
  FileDescriptor fd(memfd);
  Mapping past_eof = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
      nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));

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
      {"write past end of shared file", WriteByte,
       static_cast<char*>(past_eof.ptr()), SIGBUS,
       kPageFaultUser | kPageFaultWrite},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_EQ(
        ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(c.fn, c.addr, c.signo)),
        std::make_pair(kTrapPageFault, c.want_err));
    EXPECT_EQ(fault_signo, c.signo);
  }
}

TEST(ExceptionTest, InstructionFetchReadFirstTrapnoAndErr) {
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);
  int const memfd = memfd_create("read-first", 0);
  ASSERT_THAT(memfd, SyscallSucceeds());
  FileDescriptor fd(memfd);
  ASSERT_THAT(ftruncate(fd.get(), kPageSize), SyscallSucceeds());
  Mapping file = ASSERT_NO_ERRNO_AND_VALUE(
      Mmap(nullptr, 2 * kPageSize, PROT_READ, MAP_SHARED, fd.get(), 0));

  struct Case {
    const char* name;
    char* addr;
    int signo;
    greg_t want_err;
  };
  const Case cases[] = {
      {"present non-executable page", static_cast<char*>(file.ptr()), SIGSEGV,
       kPageFaultUser | kPageFaultInstructionFetch | kPageFaultProtection},
      {"past end of file", static_cast<char*>(file.ptr()) + kPageSize, SIGBUS,
       kPageFaultUser | kPageFaultInstructionFetch},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                  FaultTrapnoAndErr(CallAddress, c.addr, c.signo)),
              std::make_pair(kTrapPageFault, c.want_err));
    EXPECT_EQ(fault_signo, c.signo);
    EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(c.addr));
  }
}

TEST(ExceptionTest, PresentPageFaultTrapnoAndErr) {
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);
  Mapping read_only =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_READ, MAP_PRIVATE));
  char* const addr = static_cast<char*>(read_only.ptr());
  ReadByte(addr);

  EXPECT_EQ(
      ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(WriteByte, addr, SIGSEGV)),
      std::make_pair(kTrapPageFault, greg_t{kPageFaultUser | kPageFaultWrite |
                                            kPageFaultProtection}));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(addr));
}

greg_t ExpectedWriteFaultErr() {
  if (GvisorPlatform() == Platform::kPtrace) {
    return kPageFaultUser;
  }
  return kPageFaultUser | kPageFaultWrite;
}

TEST(ExceptionTest, AlignmentCheckTrapnoAndErrAfterHandledWriteFault) {
  SKIP_IF(PlatformSupportAlignmentCheck() != PlatformSupport::Allowed);

  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(
                WriteByte, static_cast<char*>(none.ptr()), SIGSEGV)),
            std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(none.ptr()));

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                FaultTrapnoAndErr(AlignmentCheckIgnoringArg, nullptr, SIGBUS)),
            std::make_pair(kTrapAlignmentCheck, greg_t{0}));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(none.ptr()));
}

TEST(ExceptionTest, AlignmentCheckCr2AfterSuccessfulReadFault) {
  SKIP_IF(PlatformSupportAlignmentCheck() != PlatformSupport::Allowed);

  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(
                WriteByte, static_cast<char*>(none.ptr()), SIGSEGV)),
            std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(none.ptr()));

  Mapping demand = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  ASSERT_THAT(madvise(demand.ptr(), kPageSize, MADV_DONTNEED),
              SyscallSucceeds());
  ReadByte(static_cast<char*>(demand.ptr()));

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                FaultTrapnoAndErr(AlignmentCheckIgnoringArg, nullptr, SIGBUS)),
            std::make_pair(kTrapAlignmentCheck, greg_t{0}));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(none.ptr()));
}

TEST(ExceptionTest, GeneralProtectionFaultCr2AfterHandledWriteFault) {
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(
                WriteByte, static_cast<char*>(none.ptr()), SIGSEGV)),
            std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(none.ptr()));

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                FaultTrapnoAndErr(HaltIgnoringArg, nullptr, SIGSEGV)),
            std::make_pair(kTrapGeneralProtection, greg_t{0}));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(none.ptr()));
}

TEST(ExceptionTest, FaultTrapnoAndErrRejectsUnexpectedSignal) {
  EXPECT_THAT(FaultTrapnoAndErr(HaltIgnoringArg, nullptr, SIGBUS),
              PosixErrorIs(EINVAL, ::testing::_));
}

void RaiseSegv(char*) { kill(getpid(), SIGSEGV); }

int CheckInheritedFault(void* arg) {
  char* const addr = static_cast<char*>(arg);
  auto got = FaultTrapnoAndErr(RaiseSegv, nullptr, SIGSEGV);
  if (!got.ok()) {
    return 1;
  }
  const auto want = std::make_pair(kTrapPageFault, ExpectedWriteFaultErr());
  if (got.ValueOrDie() != want || fault_signo != SIGSEGV ||
      fault_cr2 != reinterpret_cast<greg_t>(addr)) {
    return 1;
  }
  return 0;
}

TEST(ExceptionTest, ForkInheritsFaultMetadata) {
  // Context64.Fork covers the direct inheritance logic for runsc.
  SKIP_IF(IsRunningOnRunsc());
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  char* const addr = static_cast<char*>(none.ptr());
  EXPECT_EQ(
      ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(WriteByte, addr, SIGSEGV)),
      std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(addr));

  pid_t const child = fork();
  if (child == 0) {
    _exit(CheckInheritedFault(addr));
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status = 0;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

TEST(ExceptionTest, CloneInheritsFaultMetadata) {
  Mapping none =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  char* const addr = static_cast<char*>(none.ptr());
  Mapping stack = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(4 * kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_STACK));
  memset(stack.ptr(), 0, stack.len());
  EXPECT_EQ(
      ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(WriteByte, addr, SIGSEGV)),
      std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()));
  EXPECT_EQ(fault_cr2, reinterpret_cast<greg_t>(addr));
  pid_t const child =
      clone(CheckInheritedFault, stack.endptr(), CLONE_VM | SIGCHLD, addr);
  ASSERT_THAT(child, SyscallSucceeds());
  int status = 0;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

// HostUsesFRED returns whether the host runner reports active FRED use.
bool HostUsesFRED() {
  const char* active = getenv("GVISOR_HOST_FRED");
  return active != nullptr && strcmp(active, "1") == 0;
}

TEST(ExceptionTest, GeneralProtectionFaultTrapnoAndErr) {
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);

  struct Case {
    const char* name;
    void (*fn)(char*);
    greg_t want_err;
  };
  // An int instruction through a gate that user mode may not use has error
  // code (vector << 3) | 2 on IDT hosts. FRED can report error code 0 instead.
  const Case cases[] = {
      {"hlt", HaltIgnoringArg, 0},
      {"int $0x29", Int0x29IgnoringArg, (0x29 << 3) | 2},
      {"int $0x2c", Int0x2cIgnoringArg, (0x2c << 3) | 2},
  };
  const std::string platform = GvisorPlatform();
  const bool zero_allowed = HostUsesFRED() && (platform == Platform::kNative ||
                                               platform == Platform::kSystrap);
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const auto got =
        ASSERT_NO_ERRNO_AND_VALUE(FaultTrapnoAndErr(c.fn, nullptr, SIGSEGV));
    if (zero_allowed) {
      EXPECT_THAT(got,
                  ::testing::AnyOf(::testing::Eq(std::make_pair(
                                       kTrapGeneralProtection, c.want_err)),
                                   ::testing::Eq(std::make_pair(
                                       kTrapGeneralProtection, greg_t{0}))));
    } else {
      EXPECT_EQ(got, std::make_pair(kTrapGeneralProtection, c.want_err));
    }
  }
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

constexpr uintptr_t kExecFaultAddress = 0x700000000000;

TEST(ExceptionTest, ExecPreservesFaultMetadata) {
  if (getenv("EXCEPTION_METADATA_EXEC_CHILD") != nullptr) {
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(
                  FaultTrapnoAndErr(RaiseSegv, nullptr, SIGSEGV)),
              std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()));
    EXPECT_EQ(fault_cr2, greg_t{kExecFaultAddress});
    return;
  }

  // The child execs so the parent test runner continues with later tests.
  pid_t const child = fork();
  if (child == 0) {
    auto mapping_result =
        Mmap(reinterpret_cast<void*>(kExecFaultAddress), kPageSize, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (!mapping_result.ok()) {
      _exit(1);
    }
    Mapping none = std::move(mapping_result).ValueOrDie();
    char* const addr = static_cast<char*>(none.ptr());
    auto got = FaultTrapnoAndErr(WriteByte, addr, SIGSEGV);
    if (!got.ok() ||
        got.ValueOrDie() !=
            std::make_pair(kTrapPageFault, ExpectedWriteFaultErr()) ||
        fault_cr2 != greg_t{kExecFaultAddress}) {
      _exit(2);
    }
    if (setenv("EXCEPTION_METADATA_EXEC_CHILD", "1", 1) != 0 ||
        unsetenv("TEST_PREMATURE_EXIT_FILE") != 0) {
      _exit(3);
    }
    char* const argv[] = {
        const_cast<char*>("/proc/self/exe"),
        const_cast<char*>(
            "--gtest_filter=ExceptionTest.ExecPreservesFaultMetadata"),
        nullptr,
    };
    execve(argv[0], argv, environ);
    _exit(4);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status = 0;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}
#endif

}  // namespace testing
}  // namespace gvisor
