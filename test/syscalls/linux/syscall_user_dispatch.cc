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

#include <errno.h>
#include <linux/audit.h>
#include <linux/bpf_common.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/ucontext.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON 1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

#ifndef PR_SYS_DISPATCH_INCLUSIVE_ON
#define PR_SYS_DISPATCH_INCLUSIVE_ON 2
#endif

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000
#endif

// RawSyscall makes syscall nr from a single known instruction, whose return
// address is RawSyscallReturn.
extern "C" long RawSyscall(long nr);
extern "C" char RawSyscallReturn[];
asm(".pushsection .text\n"
    ".globl RawSyscall\n"
    "RawSyscall:\n"
    "  mov %rdi, %rax\n"
    "  syscall\n"
    ".globl RawSyscallReturn\n"
    "RawSyscallReturn:\n"
    "  ret\n"
    ".popsection\n");

// CanceledRestartLanding returns kCanceledRestartResult to RawSyscall's
// caller. The UD2 detects a restart that rewinds the landing pad.
extern "C" long CanceledRestartLanding();
asm(".pushsection .text\n"
    "  ud2\n"
    ".globl CanceledRestartLanding\n"
    "CanceledRestartLanding:\n"
    "  mov $0x5ec, %eax\n"
    "  ret\n"
    ".popsection\n");

// SignalReturnRestorer is a signal restorer that calls rt_sigreturn from a
// single known instruction, whose return address is SignalReturnRestorerReturn.
extern "C" void SignalReturnRestorer();
extern "C" char SignalReturnRestorerReturn[];
asm(".pushsection .text\n"
    ".globl SignalReturnRestorer\n"
    "SignalReturnRestorer:\n"
    "  mov $15, %eax\n"
    "  syscall\n"
    ".globl SignalReturnRestorerReturn\n"
    "SignalReturnRestorerReturn:\n"
    "  hlt\n"
    ".popsection\n");

// FaultingLoad returns the word at addr, which it reads with the single
// instruction at FaultingLoad that ends at FaultingLoadEnd.
extern "C" long FaultingLoad(const void* addr);
extern "C" char FaultingLoadEnd[];
asm(".pushsection .text\n"
    ".globl FaultingLoad\n"
    "FaultingLoad:\n"
    "  mov (%rdi), %rax\n"
    ".globl FaultingLoadEnd\n"
    "FaultingLoadEnd:\n"
    "  ret\n"
    ".popsection\n");

namespace gvisor {
namespace testing {

namespace {

constexpr long kCanceledRestartResult = 0x5ec;

volatile char selector = SYSCALL_DISPATCH_FILTER_ALLOW;

int SetDispatch(unsigned long mode, unsigned long offset, unsigned long len,
                const volatile char* sel) {
  return prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len, sel);
}

// Fields of the last SIGSYS, recorded by RecordSigsys.
volatile int sigsys_count;
siginfo_t sigsys_info;
greg_t sigsys_rax;
greg_t sigsys_rip;

void RecordSigsys(int, siginfo_t* info, void* uc) {
  sigsys_info = *info;
  sigsys_rax = static_cast<ucontext_t*>(uc)->uc_mcontext.gregs[REG_RAX];
  sigsys_rip = static_cast<ucontext_t*>(uc)->uc_mcontext.gregs[REG_RIP];
  sigsys_count = sigsys_count + 1;
  // Allow syscalls again, so that the return through rt_sigreturn is not
  // dispatched as well.
  selector = SYSCALL_DISPATCH_FILTER_ALLOW;
}

// TrapOnEntry kills the process with SIGILL from an instruction that makes no
// syscall, so a test that expects the kernel's own kill signal fails if the
// handler runs.
void TrapOnEntry(int) { __builtin_trap(); }

// InstallTrapOnEntry installs TrapOnEntry as the handler for sig and returns
// what sigaction returns.
int InstallTrapOnEntry(int sig) {
  struct sigaction sa = {};
  sa.sa_handler = TrapOnEntry;
  return sigaction(sig, &sa, nullptr);
}

void InstallRecordSigsys() {
  struct sigaction sa = {};
  sa.sa_sigaction = RecordSigsys;
  sa.sa_flags = SA_SIGINFO;
  TEST_PCHECK(sigaction(SIGSYS, &sa, nullptr) == 0);
}

// ModeSupported returns whether the kernel accepts mode. Linux added
// PR_SYS_DISPATCH_ON in 5.11 and PR_SYS_DISPATCH_INCLUSIVE_ON in 6.17, and the
// kernel.syscall_user_dispatch sysctl can refuse both with EPERM.
bool ModeSupported(unsigned long mode) {
  PosixErrorOr<int> const status = InForkedProcess([mode] {
    int const ret = SetDispatch(
        mode, reinterpret_cast<uintptr_t>(RawSyscallReturn), 1, &selector);
    _exit(ret == 0 ? 0 : 1);
  });
  return status.ok() && status.ValueOrDie() == 0;
}

// KillsWithForceExitSig returns whether a selector that cannot be read or holds
// neither allow nor block kills the whole process, which Linux does with
// force_exit_sig() since 5.16. Older kernels end only the calling thread.
bool KillsWithForceExitSig() {
  if (IsRunningOnGvisor()) {
    return true;
  }
  PosixErrorOr<KernelVersion> const version = GetKernelVersion();
  if (!version.ok()) {
    return false;
  }
  return version.ValueOrDie().major > 5 ||
         (version.ValueOrDie().major == 5 && version.ValueOrDie().minor >= 16);
}

// kSiblingSeconds is how long a sibling thread runs before it exits the
// process with kSiblingSurvivedStatus, so that a kill that ends only the
// thread making the dispatched syscall fails the test instead of hanging it.
constexpr time_t kSiblingSeconds = 30;
constexpr int kSiblingSurvivedStatus = 42;

// MonotonicSeconds returns the whole seconds of CLOCK_MONOTONIC.
time_t MonotonicSeconds() {
  struct timespec now;
  TEST_PCHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
  return now.tv_sec;
}

// SpinThenExit spins in user space for kSiblingSeconds and then exits the
// process with kSiblingSurvivedStatus.
void* SpinThenExit(void*) {
  time_t const deadline = MonotonicSeconds() + kSiblingSeconds;
  while (MonotonicSeconds() < deadline) {
  }
  _exit(kSiblingSurvivedStatus);
}

// InstallTrapOnEntryThenExit installs TrapOnEntry for SIGSYS over and over for
// kSiblingSeconds and then exits the process with kSiblingSurvivedStatus.
void* InstallTrapOnEntryThenExit(void*) {
  time_t const deadline = MonotonicSeconds() + kSiblingSeconds;
  while (MonotonicSeconds() < deadline) {
    InstallTrapOnEntry(SIGSYS);
  }
  _exit(kSiblingSurvivedStatus);
}

// SyscallUserDispatchTest skips natively on kernels without syscall user
// dispatch. Each test that may turn dispatch on does so in a child process,
// since dispatch with a blocking selector diverts every syscall the test
// framework makes.
class SyscallUserDispatchTest : public ::testing::Test {
 protected:
  void SetUp() override {
    SKIP_IF(!IsRunningOnGvisor() && !ModeSupported(PR_SYS_DISPATCH_ON));
  }
};

// InvalidArguments is a prctl(PR_SET_SYSCALL_USER_DISPATCH) call that fails
// with EINVAL.
struct InvalidArguments {
  const char* name;
  unsigned long mode;
  unsigned long offset;
  unsigned long len;
  const volatile char* sel;
};

TEST_F(SyscallUserDispatchTest, InvalidArgumentsFailWithEinval) {
  InvalidArguments const cases[] = {
      {"off with an offset", PR_SYS_DISPATCH_OFF, 1, 0, nullptr},
      {"off with a length", PR_SYS_DISPATCH_OFF, 0, 1, nullptr},
      {"off with a selector", PR_SYS_DISPATCH_OFF, 0, 0, &selector},
      {"on with a wrapping range", PR_SYS_DISPATCH_ON, 0x1000, ~0ul, &selector},
      {"inclusive with an empty range", PR_SYS_DISPATCH_INCLUSIVE_ON, 0x1000, 0,
       &selector},
      {"inclusive with a wrapping range", PR_SYS_DISPATCH_INCLUSIVE_ON, 0x1000,
       ~0ul, &selector},
      {"unknown mode", 3, 0, 0, nullptr},
  };
  for (InvalidArguments const& c : cases) {
    EXPECT_THAT(InForkedProcess([&c] {
                  TEST_CHECK_ERRNO(SetDispatch(c.mode, c.offset, c.len, c.sel),
                                   EINVAL);
                }),
                IsPosixErrorOkAndHolds(0))
        << c.name;
  }
}

TEST_F(SyscallUserDispatchTest, OffSucceeds) {
  EXPECT_THAT(SetDispatch(PR_SYS_DISPATCH_OFF, 0, 0, nullptr),
              SyscallSucceeds());
}

TEST_F(SyscallUserDispatchTest, OnWithZeroOffsetAcceptsAnyLength) {
  EXPECT_THAT(
      InForkedProcess([] {
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, ~0ul, &selector) == 0);
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(SyscallUserDispatchTest, KernelSelectorIsAFault) {
  EXPECT_THAT(InForkedProcess([] {
                TEST_CHECK_ERRNO(
                    SetDispatch(PR_SYS_DISPATCH_ON, 0, 0,
                                reinterpret_cast<char*>(0xffff800000000000ul)),
                    EFAULT);
              }),
              IsPosixErrorOkAndHolds(0));
}

// Dispatch runs before seccomp, so a syscall that seccomp fails with EPERM is
// dispatched instead.
TEST_F(SyscallUserDispatchTest, DispatchRunsBeforeSeccomp) {
  EXPECT_THAT(
      InForkedProcess([] {
        InstallRecordSigsys();
        struct sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                     offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {sizeof(filter) / sizeof(filter[0]), filter};
        TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        TEST_PCHECK(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) ==
                    0);
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        long const ret = RawSyscall(SYS_getpid);
        TEST_CHECK(sigsys_count == 1);
        TEST_CHECK(sigsys_info.si_code == SYS_USER_DISPATCH);
        TEST_CHECK(sigsys_rax == SYS_getpid);
        TEST_CHECK(ret == SYS_getpid);
      }),
      IsPosixErrorOkAndHolds(0));
}

// Dispatch runs before ptrace and skips the syscall, so a tracer that resumes
// with PTRACE_SYSCALL sees no syscall-enter or syscall-exit stop for a
// dispatched syscall, only the signal-delivery-stop of its SIGSYS.
TEST_F(SyscallUserDispatchTest, TracerSeesNoSyscallStops) {
  pid_t const child = fork();
  if (child == 0) {
    TEST_PCHECK(ptrace(PTRACE_TRACEME, 0, 0, 0) == 0);
    TEST_PCHECK(raise(SIGSTOP) == 0);
    InstallRecordSigsys();
    TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    long const ret = RawSyscall(SYS_getppid);
    TEST_CHECK(sigsys_count == 1);
    TEST_CHECK(ret == SYS_getppid);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP)
      << "status " << status;
  ASSERT_THAT(ptrace(PTRACE_SETOPTIONS, child, 0,
                     PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL),
              SyscallSucceeds());
  int getppid_stops = 0;
  int sigsys_stops = 0;
  int inject_signal = 0;
  // The child makes only a few syscalls, so a bound on the stops fails a child
  // that never exits.
  for (int stops = 0; stops < 1000; stops++) {
    ASSERT_THAT(ptrace(PTRACE_SYSCALL, child, 0, inject_signal),
                SyscallSucceeds());
    ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
    if (!WIFSTOPPED(status)) {
      break;
    }
    inject_signal = 0;
    if (WSTOPSIG(status) == (SIGTRAP | 0x80)) {
      struct user_regs_struct regs;
      ASSERT_THAT(ptrace(PTRACE_GETREGS, child, 0, &regs), SyscallSucceeds());
      if (regs.orig_rax == SYS_getppid) {
        getppid_stops++;
      }
      continue;
    }
    if (WSTOPSIG(status) == SIGSYS) {
      siginfo_t info = {};
      ASSERT_THAT(ptrace(PTRACE_GETSIGINFO, child, 0, &info),
                  SyscallSucceeds());
      EXPECT_EQ(info.si_code, SYS_USER_DISPATCH);
      EXPECT_EQ(info.si_syscall, SYS_getppid);
      sigsys_stops++;
    }
    inject_signal = WSTOPSIG(status);
  }
  if (WIFSTOPPED(status)) {
    ASSERT_THAT(kill(child, SIGKILL), SyscallSucceeds());
    ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  }
  EXPECT_EQ(getppid_stops, 0);
  EXPECT_EQ(sigsys_stops, 1);
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status " << status;
}

TEST_F(SyscallUserDispatchTest, AllowSelectorRunsTheSyscall) {
  EXPECT_THAT(
      InForkedProcess([] {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
        TEST_CHECK(RawSyscall(SYS_getpid) == getpid());
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(SyscallUserDispatchTest, BlockSelectorSendsSigsys) {
  EXPECT_THAT(
      InForkedProcess([] {
        InstallRecordSigsys();
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        long const ret = RawSyscall(SYS_getpid);
        TEST_CHECK(sigsys_count == 1);
        TEST_CHECK(sigsys_info.si_signo == SIGSYS);
        TEST_CHECK(sigsys_info.si_code == SYS_USER_DISPATCH);
        TEST_CHECK(sigsys_info.si_errno == 0);
        TEST_CHECK(sigsys_info.si_call_addr == RawSyscallReturn);
        TEST_CHECK(sigsys_info.si_syscall == SYS_getpid);
        TEST_CHECK(sigsys_info.si_arch == AUDIT_ARCH_X86_64);
        // The syscall did not run, and RAX holds its number again.
        TEST_CHECK(sigsys_rax == SYS_getpid);
        TEST_CHECK(ret == SYS_getpid);
      }),
      IsPosixErrorOkAndHolds(0));
}

// RestartErrorCase is a dispatched syscall whose number is also one of Linux's
// internal restart errors, and the frame that its SIGSYS handler gets.
struct RestartErrorCase {
  const char* name;
  long nr;
  int sa_flags;
  // handler_rax is RAX in the handler's frame.
  long handler_rax;
  // handler_rip_offset is the handler frame's RIP minus RawSyscallReturn,
  // which is -2 when the frame resumes at the syscall instruction.
  long handler_rip_offset;
  // ret is what RawSyscall returns after the handler.
  long ret;
};

// Signal delivery treats the number in RAX after a dispatched syscall as the
// syscall's return value, as Linux's handle_signal() does after
// syscall_rollback(). A restart error becomes EINTR or makes the handler's
// frame resume at the syscall instruction. The handler allows syscalls again,
// so a syscall made again runs and fails with ENOSYS.
TEST_F(SyscallUserDispatchTest, RestartErrorNumberIsASyscallReturn) {
  RestartErrorCase const cases[] = {
      {"ERESTARTSYS", -512, 0, -EINTR, 0, -EINTR},
      {"ERESTARTSYS with SA_RESTART", -512, SA_RESTART, -512, -2, -ENOSYS},
      {"ERESTARTNOINTR", -513, 0, -513, -2, -ENOSYS},
      {"ERESTARTNOHAND", -514, 0, -EINTR, 0, -EINTR},
      {"ENOIOCTLCMD", -515, 0, -515, 0, -515},
      {"ERESTART_RESTARTBLOCK", -516, 0, -EINTR, 0, -EINTR},
  };
  for (RestartErrorCase const& c : cases) {
    EXPECT_THAT(
        InForkedProcess([&c] {
          struct sigaction sa = {};
          sa.sa_sigaction = RecordSigsys;
          sa.sa_flags = SA_SIGINFO | c.sa_flags;
          TEST_PCHECK(sigaction(SIGSYS, &sa, nullptr) == 0);
          TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
          selector = SYSCALL_DISPATCH_FILTER_BLOCK;
          long const ret = RawSyscall(c.nr);
          TEST_CHECK(sigsys_count == 1);
          TEST_CHECK(sigsys_info.si_syscall == c.nr);
          TEST_CHECK(sigsys_info.si_call_addr == RawSyscallReturn);
          TEST_CHECK(sigsys_rax == c.handler_rax);
          TEST_CHECK(sigsys_rip - reinterpret_cast<greg_t>(RawSyscallReturn) ==
                     c.handler_rip_offset);
          TEST_CHECK(ret == c.ret);
        }),
        IsPosixErrorOkAndHolds(0))
        << c.name;
  }
}

// SigsysDelivery is how a tracer resumes from the dispatch SIGSYS delivery
// stop after setting orig_rax to -1.
enum class SigsysDelivery {
  kSuppress,
  kReinject,
};

struct RestartCancellationCase {
  const char* name;
  SigsysDelivery delivery;
  uint64_t orig_rax;
};

class RestartCancellationTest
    : public ::testing::TestWithParam<RestartCancellationCase> {};

// Setting orig_rax to -1 at a dispatch SIGSYS delivery stop cancels restart.
// Suppression resumes at the tracer's RIP. Reinjection gives the handler the
// original RAX and post-syscall RIP.
TEST_P(RestartCancellationTest, OrigRaxMinusOneCancelsRestart) {
  RestartCancellationCase const c = GetParam();
  SKIP_IF(!IsRunningOnGvisor() && !ModeSupported(PR_SYS_DISPATCH_ON));
  constexpr long kRestartNumber = -513;
  constexpr unsigned int kTimeoutSeconds = 10;

  pid_t const child = fork();
  if (child == 0) {
    TEST_PCHECK(ptrace(PTRACE_TRACEME, 0, 0, 0) == 0);
    // The alarm bounds every blocking wait below if resumed execution goes
    // astray.
    alarm(kTimeoutSeconds);
    TEST_PCHECK(kill(getpid(), SIGSTOP) == 0);
    InstallRecordSigsys();
    TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    long const ret = RawSyscall(kRestartNumber);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    switch (c.delivery) {
      case SigsysDelivery::kSuppress:
        TEST_CHECK(sigsys_count == 0);
        TEST_CHECK(ret == kCanceledRestartResult);
        break;
      case SigsysDelivery::kReinject:
        TEST_CHECK(sigsys_count == 1);
        TEST_CHECK(sigsys_rax == kRestartNumber);
        TEST_CHECK(sigsys_rip == reinterpret_cast<greg_t>(RawSyscallReturn));
        TEST_CHECK(ret == kRestartNumber);
        break;
    }
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  auto child_cleanup = Cleanup([child] {
    kill(child, SIGKILL);
    RetryEINTR(waitpid)(child, nullptr, 0);
  });
  int status;
  ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  if (!WIFSTOPPED(status)) {
    child_cleanup.Release();
  }
  ASSERT_TRUE(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP)
      << "status " << status;
  ASSERT_THAT(ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_EXITKILL),
              SyscallSucceeds());
  ASSERT_THAT(ptrace(PTRACE_CONT, child, 0, 0), SyscallSucceeds());
  ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  if (!WIFSTOPPED(status)) {
    child_cleanup.Release();
  }
  ASSERT_TRUE(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSYS)
      << "status " << status;

  struct user_regs_struct regs = {};
  ASSERT_THAT(ptrace(PTRACE_GETREGS, child, 0, &regs), SyscallSucceeds());
  ASSERT_EQ(static_cast<long>(regs.orig_rax), kRestartNumber);
  ASSERT_EQ(static_cast<long>(regs.rax), kRestartNumber);
  ASSERT_EQ(regs.rip, reinterpret_cast<uintptr_t>(RawSyscallReturn));
  regs.orig_rax = c.orig_rax;
  int inject_signal = 0;
  switch (c.delivery) {
    case SigsysDelivery::kSuppress:
      regs.rip = reinterpret_cast<uintptr_t>(CanceledRestartLanding);
      break;
    case SigsysDelivery::kReinject:
      inject_signal = SIGSYS;
      break;
  }
  ASSERT_THAT(ptrace(PTRACE_SETREGS, child, 0, &regs), SyscallSucceeds());
  ASSERT_THAT(ptrace(PTRACE_CONT, child, 0, inject_signal), SyscallSucceeds());
  ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  if (WIFSTOPPED(status)) {
    ADD_FAILURE() << "unexpected stop, status " << status;
    ASSERT_THAT(kill(child, SIGKILL), SyscallSucceeds());
    ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  }
  child_cleanup.Release();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status " << status;
}

RestartCancellationCase const kRestartCancellationCases[] = {
    {"SuppressSigsysAndChangeRip", SigsysDelivery::kSuppress, ~uint64_t{0}},
    {"ReinjectSigsys", SigsysDelivery::kReinject, ~uint64_t{0}},
    {"SuppressSigsysAndChangeRipLow32", SigsysDelivery::kSuppress,
     0x00000000ffffffff},
    {"ReinjectSigsysLow32", SigsysDelivery::kReinject, 0x00000000ffffffff},
};

INSTANTIATE_TEST_SUITE_P(
    Cases, RestartCancellationTest,
    ::testing::ValuesIn(kRestartCancellationCases),
    [](::testing::TestParamInfo<RestartCancellationCase> const& info) {
      return std::string(info.param.name);
    });

TEST_F(SyscallUserDispatchTest, ExemptRangeRunsTheSyscall) {
  EXPECT_THAT(
      InForkedProcess([] {
        InstallRecordSigsys();
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON,
                                reinterpret_cast<uintptr_t>(RawSyscallReturn),
                                1, &selector) == 0);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        long const ret = RawSyscall(SYS_getpid);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        TEST_CHECK(sigsys_count == 0);
        TEST_CHECK(ret == getpid());
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(SyscallUserDispatchTest, InclusiveRangeDispatchesOnlyInsideIt) {
  SKIP_IF(!IsRunningOnGvisor() && !ModeSupported(PR_SYS_DISPATCH_INCLUSIVE_ON));
  EXPECT_THAT(
      InForkedProcess([] {
        InstallRecordSigsys();
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_INCLUSIVE_ON,
                                reinterpret_cast<uintptr_t>(RawSyscallReturn),
                                1, &selector) == 0);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        // getpid from libc returns outside the range, so it runs.
        pid_t const pid = getpid();
        TEST_CHECK(sigsys_count == 0);
        long const ret = RawSyscall(SYS_getpid);
        TEST_CHECK(sigsys_count == 1);
        TEST_CHECK(ret == SYS_getpid);
        TEST_CHECK(pid > 0);
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(SyscallUserDispatchTest, OffStopsDispatch) {
  EXPECT_THAT(
      InForkedProcess([] {
        InstallRecordSigsys();
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_OFF, 0, 0, nullptr) == 0);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        long const ret = RawSyscall(SYS_getpid);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        TEST_CHECK(sigsys_count == 0);
        TEST_CHECK(ret == getpid());
      }),
      IsPosixErrorOkAndHolds(0));
}

// A syscall from the exempt range runs without reading the selector, so it
// runs even when the selector is unmapped. The child then exits with
// exit_group from the exempt range, whose status is the syscall number that
// RawSyscall leaves in its first argument.
TEST_F(SyscallUserDispatchTest, ExemptSyscallDoesNotReadTheSelector) {
  int const status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    void* const page = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(page != MAP_FAILED);
    TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON,
                            reinterpret_cast<uintptr_t>(RawSyscallReturn), 1,
                            static_cast<char*>(page)) == 0);
    // munmap itself runs, since the selector is still readable.
    munmap(page, kPageSize);
    RawSyscall(SYS_getpid);
    RawSyscall(SYS_exit_group);
  }));
  EXPECT_TRUE(WIFEXITED(status) &&
              WEXITSTATUS(status) == (SYS_exit_group & 0xff))
      << "status " << status;
}

// SIGSYS from dispatch is forced, so a blocked SIGSYS is unblocked with its
// default action and kills the process.
TEST_F(SyscallUserDispatchTest, BlockedSigsysKills) {
  int const status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    InstallRecordSigsys();
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGSYS);
    TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);
    TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    RawSyscall(SYS_getpid);
  }));
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS)
      << "status " << status;
}

// new_thread_go and new_thread_done hand the selector back and forth between
// the two threads of NewThreadStartsWithoutDispatch.
std::atomic<bool> new_thread_go;
std::atomic<bool> new_thread_done;

// The creating thread turns dispatch on with an allowing selector and spins
// without making syscalls while the new thread blocks the selector around its
// own syscall. A new thread that inherited the configuration would get SIGSYS
// from RawSyscall.
TEST_F(SyscallUserDispatchTest, NewThreadStartsWithoutDispatch) {
  EXPECT_THAT(
      InForkedProcess([] {
        InstallRecordSigsys();
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
        pthread_t thread;
        TEST_PCHECK(pthread_create(
                        &thread, nullptr,
                        [](void*) -> void* {
                          while (!new_thread_go) {
                          }
                          selector = SYSCALL_DISPATCH_FILTER_BLOCK;
                          long const ret = RawSyscall(SYS_getpid);
                          selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                          new_thread_done = true;
                          return reinterpret_cast<void*>(ret);
                        },
                        nullptr) == 0);
        new_thread_go = true;
        while (!new_thread_done) {
        }
        void* ret;
        TEST_PCHECK(pthread_join(thread, &ret) == 0);
        TEST_CHECK(sigsys_count == 0);
        TEST_CHECK(reinterpret_cast<long>(ret) == getpid());
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(SyscallUserDispatchTest, NullSelectorBlocksEverySyscall) {
  int const status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, nullptr) == 0);
    RawSyscall(SYS_getpid);
  }));
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS)
      << "status " << status;
}

// FatalSelector is how a selector makes the kernel kill the process.
enum class FatalSelector {
  // The selector holds neither allow nor block.
  kInvalidValue,
  // The selector's page is unmapped.
  kUnreadable,
};

// FatalSelectorCase is a selector that kills the process with signal at the
// next dispatched syscall.
struct FatalSelectorCase {
  const char* name;
  FatalSelector selector;
  int signal;
};

// A fatal selector kills every thread of the process with a signal that a
// handler cannot catch, as Linux's force_exit_sig() does. A sibling thread
// spins in user space throughout, so a kill that ends only the calling thread
// leaves the process running until the sibling exits it.
TEST_F(SyscallUserDispatchTest, FatalSelectorKillsEveryThread) {
  SKIP_IF(!KillsWithForceExitSig());
  FatalSelectorCase const cases[] = {
      {"invalid selector", FatalSelector::kInvalidValue, SIGSYS},
      {"unreadable selector", FatalSelector::kUnreadable, SIGSEGV},
  };
  for (FatalSelectorCase const& c : cases) {
    int const status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&c] {
      // The kill bypasses the handler, which would end the process with
      // SIGILL.
      TEST_PCHECK(InstallTrapOnEntry(c.signal) == 0);
      void* const page = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      TEST_PCHECK(page != MAP_FAILED);
      volatile char* const sel = static_cast<char*>(page);
      pthread_t thread;
      TEST_PCHECK(pthread_create(&thread, nullptr, SpinThenExit, nullptr) == 0);
      TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, sel) == 0);
      switch (c.selector) {
        case FatalSelector::kInvalidValue:
          *sel = 2;
          break;
        case FatalSelector::kUnreadable:
          // munmap itself runs, since the selector is still readable.
          munmap(page, kPageSize);
          break;
      }
      RawSyscall(SYS_getpid);
    }));
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == c.signal)
        << c.name << " status " << status;
  }
}

// A sibling thread that keeps installing a SIGSYS handler cannot keep an
// invalid selector from killing the process with SIGSYS, since Linux kills it
// with force_exit_sig(). The handler is installed before the sibling starts,
// so a kill that reaches it ends the process with SIGILL.
TEST_F(SyscallUserDispatchTest, InvalidSelectorKillIgnoresConcurrentSigaction) {
  SKIP_IF(!KillsWithForceExitSig());
  for (int i = 0; i < 20; i++) {
    int const status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
      TEST_PCHECK(InstallTrapOnEntry(SIGSYS) == 0);
      pthread_t thread;
      TEST_PCHECK(pthread_create(&thread, nullptr, InstallTrapOnEntryThenExit,
                                 nullptr) == 0);
      TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
      selector = 2;
      RawSyscall(SYS_getpid);
    }));
    ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS)
        << "status " << status;
  }
}

TEST_F(SyscallUserDispatchTest, ForkedChildDoesNotInherit) {
  EXPECT_THAT(
      InForkedProcess([] {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, &selector) == 0);
        pid_t const child = fork();
        if (child == 0) {
          // Dispatch inherited across fork kills the child here.
          selector = SYSCALL_DISPATCH_FILTER_BLOCK;
          RawSyscall(SYS_getpid);
          selector = SYSCALL_DISPATCH_FILTER_ALLOW;
          _exit(0);
        }
        TEST_PCHECK(child > 0);
        int status;
        TEST_PCHECK(waitpid(child, &status, 0) == child);
        TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(SyscallUserDispatchTest, ExecveTurnsDispatchOff) {
  int const status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    // The selector page does not exist in the new image, so dispatch that
    // survives execve kills the new image with SIGSEGV at its first syscall.
    void* const page = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(page != MAP_FAILED);
    TEST_PCHECK(
        SetDispatch(PR_SYS_DISPATCH_ON, 0, 0, static_cast<char*>(page)) == 0);
    char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
    execv(argv[0], argv);
    _exit(3);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status " << status;
}

static_assert(SYS_rt_sigreturn == 15,
              "SignalReturnRestorer calls the wrong syscall");

// KernelSigaction is the x86-64 struct sigaction that rt_sigaction(2) takes.
struct KernelSigaction {
  void (*handler)(int, siginfo_t*, void*);
  unsigned long flags;
  void (*restorer)();
  uint64_t mask;
};

// InstallWithRestorer installs handler for sig with SignalReturnRestorer as
// its restorer, which glibc's sigaction(3) does not allow.
void InstallWithRestorer(int sig, void (*handler)(int, siginfo_t*, void*)) {
  KernelSigaction const sa = {handler, SA_SIGINFO | SA_RESTORER,
                              SignalReturnRestorer, 0};
  TEST_PCHECK(syscall(SYS_rt_sigaction, sig, &sa, nullptr, sizeof(sa.mask)) ==
              0);
}

// kEmulatedResult is what the handlers return from every instruction that they
// emulate.
constexpr greg_t kEmulatedResult = 0x5ec;

// Counts kept by EmulateSigsys and EmulateFault.
std::atomic<int> emulated_count;
std::atomic<int> misplaced_frame_count;

// fault_address is the inaccessible address that FaultingLoad reads.
void* fault_address;

// EmulateSigsys emulates a syscall that seccomp or dispatch skipped by
// returning kEmulatedResult from it. It counts and leaves alone frames whose
// RIP is not the syscall's return address.
void EmulateSigsys(int, siginfo_t* info, void* uc) {
  greg_t* const gregs = static_cast<ucontext_t*>(uc)->uc_mcontext.gregs;
  if (reinterpret_cast<void*>(gregs[REG_RIP]) != info->si_call_addr) {
    misplaced_frame_count++;
    return;
  }
  gregs[REG_RAX] = kEmulatedResult;
  emulated_count++;
}

// EmulateFault emulates the load at FaultingLoad by returning kEmulatedResult
// from it. It counts and leaves alone frames whose RIP is not that load or
// whose fault address is not fault_address.
void EmulateFault(int, siginfo_t* info, void* uc) {
  greg_t* const gregs = static_cast<ucontext_t*>(uc)->uc_mcontext.gregs;
  if (gregs[REG_RIP] != reinterpret_cast<greg_t>(FaultingLoad) ||
      info->si_addr != fault_address) {
    misplaced_frame_count++;
    return;
  }
  gregs[REG_RIP] = reinterpret_cast<greg_t>(FaultingLoadEnd);
  gregs[REG_RAX] = kEmulatedResult;
  emulated_count++;
}

void IgnoreSiginfo(int, siginfo_t*, void*) {}

// SynchronousSource is what makes the instruction that generates a synchronous
// signal.
enum class SynchronousSource {
  // A load from fault_address raises SIGSEGV.
  kFault,
  // A seccomp filter traps getppid with SIGSYS.
  kSeccomp,
  // Syscall user dispatch blocks getppid with SIGSYS.
  kDispatch,
};

// RunSynchronousInstruction runs the instruction that source makes and returns
// its result. The syscalls use getppid, which the failure path of TEST_CHECK
// does not make.
long RunSynchronousInstruction(SynchronousSource source) {
  if (source == SynchronousSource::kFault) {
    return FaultingLoad(fault_address);
  }
  return RawSyscall(SYS_getppid);
}

// TrapGetppidWithSeccomp installs a seccomp filter on the calling thread that
// traps getppid with SIGSYS.
void TrapGetppidWithSeccomp() {
  struct sock_filter filter[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {sizeof(filter) / sizeof(filter[0]), filter};
  TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
  TEST_PCHECK(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == 0);
}

// The interrupter sends interrupt_signal to target_tid, or to the whole
// process if interrupt_process is set, once each time completed_instructions
// changes, until interrupter_stop is set. completed_instructions is -1 until
// the target is ready.
int interrupt_signal;
bool interrupt_process;
std::atomic<pid_t> target_tid;
std::atomic<int> completed_instructions;
std::atomic<bool> interrupter_stop;

void* Interrupt(void*) {
  pid_t const pid = getpid();
  int signaled_after = -1;
  while (!interrupter_stop) {
    int const completed = completed_instructions;
    if (completed == signaled_after) {
      continue;
    }
    signaled_after = completed;
    if (interrupt_process) {
      syscall(SYS_kill, pid, interrupt_signal);
    } else {
      syscall(SYS_tgkill, pid, target_tid.load(), interrupt_signal);
    }
  }
  return nullptr;
}

// SynchronousSignalCase is a synchronous signal that is generated while
// another thread sends a signal to the generating thread.
struct SynchronousSignalCase {
  const char* name;
  SynchronousSource source;
  int interrupt_signal;
  bool interrupt_process;
  // instructions is how many times the case runs the instruction. The fault
  // case runs it fewer times, since gVisor dumps the task's state to its
  // debug log at every unhandled fault.
  int instructions;
};

class SynchronousSignalTest
    : public ::testing::TestWithParam<SynchronousSignalCase> {};

// A synchronous signal that an instruction generates is delivered before the
// other pending signals, as Linux's get_signal() does, so its handler's frame
// holds the registers of that instruction. A signal that kill() or tgkill()
// sends is not synchronous even when its number is. The handlers return
// through SignalReturnRestorer, the only address exempt from dispatch, so the
// thread under test makes no syscall that is not dispatched. The interrupter
// sends one signal as each instruction begins, so that the thread under test
// keeps making progress on hosts with few CPUs.
TEST_P(SynchronousSignalTest, HandlerFrameHoldsTheInstruction) {
  SynchronousSignalCase const c = GetParam();
  SKIP_IF(c.source == SynchronousSource::kDispatch && !IsRunningOnGvisor() &&
          !ModeSupported(PR_SYS_DISPATCH_ON));
  EXPECT_THAT(
      InForkedProcess([c] {
        interrupt_signal = c.interrupt_signal;
        interrupt_process = c.interrupt_process;
        target_tid = syscall(SYS_gettid);
        completed_instructions = -1;
        InstallWithRestorer(c.interrupt_signal, IgnoreSiginfo);
        if (c.source == SynchronousSource::kFault) {
          fault_address = mmap(nullptr, kPageSize, PROT_NONE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
          TEST_PCHECK(fault_address != MAP_FAILED);
          InstallWithRestorer(SIGSEGV, EmulateFault);
        } else {
          InstallWithRestorer(SIGSYS, EmulateSigsys);
        }
        // The interrupter starts with the signal blocked, so that a signal
        // sent to the whole process reaches only this thread.
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, c.interrupt_signal);
        TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);
        pthread_t thread;
        TEST_PCHECK(pthread_create(&thread, nullptr, Interrupt, nullptr) == 0);
        TEST_PCHECK(sigprocmask(SIG_UNBLOCK, &set, nullptr) == 0);
        switch (c.source) {
          case SynchronousSource::kFault:
            break;
          case SynchronousSource::kSeccomp:
            TrapGetppidWithSeccomp();
            break;
          case SynchronousSource::kDispatch:
            TEST_PCHECK(SetDispatch(PR_SYS_DISPATCH_ON,
                                    reinterpret_cast<uintptr_t>(
                                        SignalReturnRestorerReturn),
                                    1, &selector) == 0);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
            break;
        }
        int lost = 0;
        for (int i = 0; i < c.instructions; i++) {
          completed_instructions = i;
          if (RunSynchronousInstruction(c.source) != kEmulatedResult) {
            lost++;
          }
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        interrupter_stop = true;
        TEST_PCHECK(pthread_join(thread, nullptr) == 0);
        TEST_CHECK(lost == 0);
        TEST_CHECK(misplaced_frame_count == 0);
      }),
      IsPosixErrorOkAndHolds(0));
}

SynchronousSignalCase const kSynchronousSignalCases[] = {
    {"FaultSigsegvWithSigusr1Pending", SynchronousSource::kFault, SIGUSR1,
     false, 200},
    {"SeccompSigsysWithSigusr1Pending", SynchronousSource::kSeccomp, SIGUSR1,
     false, 2000},
    {"SeccompSigsysWithTgkillSigsegvPending", SynchronousSource::kSeccomp,
     SIGSEGV, false, 2000},
    {"DispatchSigsysWithSigusr1Pending", SynchronousSource::kDispatch, SIGUSR1,
     false, 2000},
    {"DispatchSigsysWithTgkillSigsegvPending", SynchronousSource::kDispatch,
     SIGSEGV, false, 2000},
    {"DispatchSigsysWithKillSigsegvPending", SynchronousSource::kDispatch,
     SIGSEGV, true, 2000},
};

INSTANTIATE_TEST_SUITE_P(
    Cases, SynchronousSignalTest, ::testing::ValuesIn(kSynchronousSignalCases),
    [](::testing::TestParamInfo<SynchronousSignalCase> const& info) {
      return std::string(info.param.name);
    });

// delivered_signals records the signals that RecordDelivery handled, in
// order, and delivered_count counts them.
volatile int delivered_signals[8];
volatile int delivered_count;

void RecordDelivery(int sig, siginfo_t*, void*) {
  if (delivered_count < 8) {
    delivered_signals[delivered_count] = sig;
  }
  delivered_count = delivered_count + 1;
}

// InstallRecordDelivery installs RecordDelivery for sig with every signal
// blocked while it runs, so that handlers never nest.
void InstallRecordDelivery(int sig) {
  struct sigaction sa = {};
  sa.sa_sigaction = RecordDelivery;
  sa.sa_flags = SA_SIGINFO;
  sigfillset(&sa.sa_mask);
  TEST_PCHECK(sigaction(sig, &sa, nullptr) == 0);
}

// QueueToSelf queues sig to the calling thread with si_code code, which
// rt_tgsigqueueinfo allows only for the calling thread itself.
void QueueToSelf(int sig, int code) {
  siginfo_t info = {};
  info.si_signo = sig;
  info.si_code = code;
  TEST_PCHECK(syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid), sig,
                      &info) == 0);
}

// SignalSetOf returns the set of the given signals.
sigset_t SignalSetOf(std::initializer_list<int> signals) {
  sigset_t set;
  sigemptyset(&set);
  for (int sig : signals) {
    sigaddset(&set, sig);
  }
  return set;
}

// QueuedPairCase is two synchronous signals that a thread queues to itself
// while both are blocked, then unblocks.
struct QueuedPairCase {
  const char* name;
  int first;
  int first_code;
  int second;
  int second_code;
  bool save_between;
  int want_first;
};

class EarliestQueuedSignalTest
    : public ::testing::TestWithParam<QueuedPairCase> {};

// The earliest queued signal with an si_code above SI_USER among SIGSEGV,
// SIGBUS, SIGILL, SIGTRAP, SIGFPE and SIGSYS is delivered first, as Linux's
// dequeue_synchronous_signal() does, also across a save and restore.
TEST_P(EarliestQueuedSignalTest, DeliveredFirst) {
  QueuedPairCase const c = GetParam();
  EXPECT_THAT(InForkedProcess([c] {
                InstallRecordDelivery(c.first);
                InstallRecordDelivery(c.second);
                sigset_t const set = SignalSetOf({c.first, c.second});
                TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);
                QueueToSelf(c.first, c.first_code);
                if (c.save_between) {
                  MaybeSave();
                }
                QueueToSelf(c.second, c.second_code);
                MaybeSave();
                TEST_PCHECK(sigprocmask(SIG_UNBLOCK, &set, nullptr) == 0);
                TEST_CHECK(delivered_count == 2);
                TEST_CHECK(delivered_signals[0] == c.want_first);
              }),
              IsPosixErrorOkAndHolds(0));
}

QueuedPairCase const kQueuedPairCases[] = {
    {"SigsysThenSigill", SIGSYS, SYS_USER_DISPATCH, SIGILL, ILL_ILLOPC, false,
     SIGSYS},
    {"SigillThenSigsys", SIGILL, ILL_ILLOPC, SIGSYS, SYS_USER_DISPATCH, false,
     SIGILL},
    {"SigsysSaveSigill", SIGSYS, SYS_USER_DISPATCH, SIGILL, ILL_ILLOPC, true,
     SIGSYS},
    {"SigfpeSaveSigbus", SIGFPE, FPE_INTDIV, SIGBUS, BUS_ADRERR, true, SIGFPE},
    {"TgkillSigillThenSigsys", SIGILL, SI_TKILL, SIGSYS, SYS_USER_DISPATCH,
     false, SIGSYS},
};

INSTANTIATE_TEST_SUITE_P(
    Cases, EarliestQueuedSignalTest, ::testing::ValuesIn(kQueuedPairCases),
    [](::testing::TestParamInfo<QueuedPairCase> const& info) {
      return std::string(info.param.name);
    });

// A blocked synchronous signal stays pending while an unblocked one is
// delivered, as in Linux with commit 4bd3a0e8e53d. Kernels without that commit
// deliver the blocked one, so this runs only on gVisor.
TEST(SynchronousSignalOrderTest, BlockedSynchronousSignalStaysPending) {
  SKIP_IF(!IsRunningOnGvisor());
  EXPECT_THAT(InForkedProcess([] {
                InstallRecordDelivery(SIGSEGV);
                InstallRecordDelivery(SIGBUS);
                sigset_t const segv = SignalSetOf({SIGSEGV});
                TEST_PCHECK(sigprocmask(SIG_BLOCK, &segv, nullptr) == 0);
                QueueToSelf(SIGSEGV, SEGV_MAPERR);
                QueueToSelf(SIGBUS, BUS_ADRERR);
                TEST_CHECK(delivered_count == 1);
                TEST_CHECK(delivered_signals[0] == SIGBUS);
                sigset_t pending;
                TEST_PCHECK(sigpending(&pending) == 0);
                TEST_CHECK(sigismember(&pending, SIGSEGV) == 1);
              }),
              IsPosixErrorOkAndHolds(0));
}

class WaitOrderTest : public ::testing::TestWithParam<bool> {};

// sigtimedwait and signalfd return SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE and
// SIGSYS before other signals, as Linux's next_signal() does, and the
// thread's own pending signals before its process's. The parameter selects
// signalfd.
TEST_P(WaitOrderTest, SynchronousNumbersFirst) {
  bool const use_signalfd = GetParam();
  EXPECT_THAT(InForkedProcess([use_signalfd] {
                sigset_t const set =
                    SignalSetOf({SIGUSR1, SIGUSR2, SIGSEGV, SIGSYS, SIGRTMIN});
                TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);
                pid_t const pid = getpid();
                pid_t const tid = syscall(SYS_gettid);
                // The thread gets SIGRTMIN, SIGUSR1 and SIGSEGV, and the
                // process gets SIGUSR2 and SIGSYS.
                TEST_PCHECK(syscall(SYS_tgkill, pid, tid, SIGRTMIN) == 0);
                TEST_PCHECK(syscall(SYS_tgkill, pid, tid, SIGUSR1) == 0);
                TEST_PCHECK(syscall(SYS_tgkill, pid, tid, SIGSEGV) == 0);
                TEST_PCHECK(kill(pid, SIGUSR2) == 0);
                TEST_PCHECK(kill(pid, SIGSYS) == 0);
                int fd = -1;
                if (use_signalfd) {
                  fd = signalfd(-1, &set, SFD_NONBLOCK);
                  TEST_PCHECK(fd >= 0);
                }
                int const want[] = {SIGSEGV, SIGUSR1, SIGRTMIN, SIGSYS,
                                    SIGUSR2};
                for (int const sig : want) {
                  int got;
                  if (use_signalfd) {
                    struct signalfd_siginfo info;
                    TEST_PCHECK(read(fd, &info, sizeof(info)) == sizeof(info));
                    got = info.ssi_signo;
                  } else {
                    struct timespec const zero = {};
                    got = sigtimedwait(&set, nullptr, &zero);
                  }
                  TEST_CHECK(got == sig);
                }
              }),
              IsPosixErrorOkAndHolds(0));
}

INSTANTIATE_TEST_SUITE_P(Waits, WaitOrderTest, ::testing::Bool(),
                         [](::testing::TestParamInfo<bool> const& info) {
                           return std::string(info.param ? "Signalfd"
                                                         : "Sigtimedwait");
                         });

}  // namespace

}  // namespace testing
}  // namespace gvisor
