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

// Tests to verify that the behavior of linux and gvisor matches when
// 'sysret' returns to bad (aka non-canonical) %rip or %rsp.

#include <linux/elf.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/ucontext.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr uint64_t kNonCanonicalRip = 0xCCCC000000000000;
constexpr uint64_t kNonCanonicalRsp = 0xFE00000000000000;

#if defined(__x86_64__)
struct SigbusMetadata {
  greg_t trapno;
  greg_t err;
};

int sigbus_metadata_write_fd = -1;
constexpr size_t kSigbusStackSize = 64 * 1024;
char sigbus_stack[kSigbusStackSize];

void RecordSigbusMetadata(int, siginfo_t*, void* ucontext) {
  const ucontext_t* uc = static_cast<const ucontext_t*>(ucontext);
  const SigbusMetadata metadata = {
      .trapno = uc->uc_mcontext.gregs[REG_TRAPNO],
      .err = uc->uc_mcontext.gregs[REG_ERR],
  };
  write(sigbus_metadata_write_fd, &metadata, sizeof(metadata));

  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  sigaction(SIGBUS, &sa, nullptr);
  raise(SIGBUS);
  _exit(1);
}
#endif

class SysretTest : public ::testing::Test {
 protected:
  struct user_regs_struct regs_;
  struct iovec iov;
  pid_t child_;
  int sigbus_metadata_read_fd_ = -1;

  void SetUp() override {
#if defined(__x86_64__)
    int metadata_pipe[2];
    ASSERT_THAT(pipe(metadata_pipe), SyscallSucceeds());
    sigbus_metadata_read_fd_ = metadata_pipe[0];
    sigbus_metadata_write_fd = metadata_pipe[1];
#endif
    pid_t pid = fork();

    // Child.
    if (pid == 0) {
#if defined(__x86_64__)
      TEST_PCHECK(close(sigbus_metadata_read_fd_) == 0);
      stack_t stack = {};
      stack.ss_sp = sigbus_stack;
      stack.ss_size = sizeof(sigbus_stack);
      TEST_PCHECK(sigaltstack(&stack, nullptr) == 0);
      struct sigaction sa = {};
      sa.sa_sigaction = RecordSigbusMetadata;
      sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
      TEST_PCHECK(sigaction(SIGBUS, &sa, nullptr) == 0);
#endif
      TEST_PCHECK(ptrace(PTRACE_TRACEME, 0, 0, 0) == 0);
      MaybeSave();
      TEST_PCHECK(raise(SIGSTOP) == 0);
      MaybeSave();
      _exit(0);
    }

    // Parent.
#if defined(__x86_64__)
    ASSERT_THAT(close(sigbus_metadata_write_fd), SyscallSucceeds());
#endif
    int status;
    memset(&iov, 0, sizeof(iov));
    ASSERT_THAT(pid, SyscallSucceeds());  // Might still be < 0.
    ASSERT_THAT(waitpid(pid, &status, 0), SyscallSucceedsWithValue(pid));
    EXPECT_TRUE(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);

    iov.iov_base = &regs_;
    iov.iov_len = sizeof(regs_);
    ASSERT_THAT(ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov),
                SyscallSucceeds());

    child_ = pid;
  }

  void TearDown() override {
    if (sigbus_metadata_read_fd_ >= 0) {
      close(sigbus_metadata_read_fd_);
    }
  }

  void Detach() {
    ASSERT_THAT(ptrace(PTRACE_DETACH, child_, 0, 0), SyscallSucceeds());
  }

  void SetRip(uint64_t newrip) {
#if defined(__x86_64__)
    regs_.rip = newrip;
#elif defined(__aarch64__) || defined(__riscv)
    regs_.pc = newrip;
#else
#error "Unknown architecture"
#endif
    ASSERT_THAT(ptrace(PTRACE_SETREGSET, child_, NT_PRSTATUS, &iov),
                SyscallSucceeds());
  }

  void SetRsp(uint64_t newrsp) {
#if defined(__x86_64__)
    regs_.rsp = newrsp;
#elif defined(__aarch64__) || defined(__riscv)
    regs_.sp = newrsp;
#else
#error "Unknown architecture"
#endif
    ASSERT_THAT(ptrace(PTRACE_SETREGSET, child_, NT_PRSTATUS, &iov),
                SyscallSucceeds());
  }

  // Wait waits for the child pid and returns the exit status.
  int Wait() {
    int status;
    while (true) {
      int rval = wait4(child_, &status, 0, NULL);
      if (rval < 0) {
        return rval;
      }
      if (rval == child_) {
        return status;
      }
    }
  }
};

TEST_F(SysretTest, JustDetach) {
  Detach();
  int status = Wait();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status = " << status;
}

TEST_F(SysretTest, BadRip) {
  SetRip(kNonCanonicalRip);
  Detach();
  int status = Wait();
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV)
      << "status = " << status;
}

TEST_F(SysretTest, BadRsp) {
  SetRsp(kNonCanonicalRsp);
  Detach();
  int status = Wait();
#if defined(__x86_64__)
  ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGBUS)
      << "status = " << status;
  SigbusMetadata metadata = {};
  ASSERT_THAT(read(sigbus_metadata_read_fd_, &metadata, sizeof(metadata)),
              SyscallSucceedsWithValue(sizeof(metadata)));
  greg_t want_trapno = 12;  // #SS.
  if (GvisorPlatform() == Platform::kPtrace) {
    want_trapno = 17;  // #AC is the ptrace fallback without trap metadata.
  }
  EXPECT_EQ(metadata.trapno, want_trapno);
  EXPECT_EQ(metadata.err, 0);
#elif defined(__aarch64__) || defined(__riscv)
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV)
      << "status = " << status;
#else
#error "Unknown architecture"
#endif
}
}  // namespace

}  // namespace testing
}  // namespace gvisor
