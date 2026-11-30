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

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/types.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/time_util.h"
#include "test/util/timer_util.h"

namespace gvisor {
namespace testing {

namespace {

// Amount of time we wait for threads doing futex_wait to start running before
// doing futex_wake.
constexpr auto kWaiterStartupDelay = absl::Seconds(3);

// Default timeout for waiters in tests where we expect a futex_wake to be
// ineffective.
constexpr auto kIneffectiveWakeTimeout = absl::Seconds(6);

static_assert(kWaiterStartupDelay < kIneffectiveWakeTimeout,
              "futex_wait will time out before futex_wake is called");

int futex_wait(bool priv, std::atomic<int>* uaddr, int val,
               absl::Duration timeout = absl::InfiniteDuration()) {
  int op = FUTEX_WAIT;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }

  if (timeout == absl::InfiniteDuration()) {
    return RetryEINTR(syscall)(SYS_futex, uaddr, op, val, nullptr);
  }

  // FUTEX_WAIT doesn't adjust the timeout if it returns EINTR, so we have to do
  // so.
  while (true) {
    auto const timeout_ts = absl::ToTimespec(timeout);
    MonotonicTimer timer;
    timer.Start();
    int const ret = syscall(SYS_futex, uaddr, op, val, &timeout_ts);
    if (ret != -1 || errno != EINTR) {
      return ret;
    }
    timeout = std::max(timeout - timer.Duration(), absl::ZeroDuration());
  }
}

int futex_wait_bitset(bool priv, std::atomic<int>* uaddr, int val, int bitset,
                      absl::Time deadline = absl::InfiniteFuture()) {
  int op = FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }

  auto const deadline_ts = absl::ToTimespec(deadline);
  return RetryEINTR(syscall)(
      SYS_futex, uaddr, op, val,
      deadline == absl::InfiniteFuture() ? nullptr : &deadline_ts, nullptr,
      bitset);
}

int futex_wake(bool priv, std::atomic<int>* uaddr, int count) {
  int op = FUTEX_WAKE;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  return syscall(SYS_futex, uaddr, op, count);
}

int futex_wake_bitset(bool priv, std::atomic<int>* uaddr, int count,
                      int bitset) {
  int op = FUTEX_WAKE_BITSET;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  return syscall(SYS_futex, uaddr, op, count, nullptr, nullptr, bitset);
}

int futex_wake_op(bool priv, std::atomic<int>* uaddr1, std::atomic<int>* uaddr2,
                  int nwake1, int nwake2, uint32_t sub_op) {
  int op = FUTEX_WAKE_OP;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  return syscall(SYS_futex, uaddr1, op, nwake1, nwake2, uaddr2, sub_op);
}

// Retries until a waiter is woken, so sub_op must not change *uaddr2.
int futex_wake_op_until_woken(bool priv, std::atomic<int>* uaddr1,
                              std::atomic<int>* uaddr2, uint32_t sub_op) {
  absl::Time const deadline = absl::Now() + kIneffectiveWakeTimeout;
  int ret;
  do {
    ret = futex_wake_op(priv, uaddr1, uaddr2, 0, 1, sub_op);
    if (ret != 0) {
      return ret;
    }
    absl::SleepFor(absl::Milliseconds(10));
  } while (absl::Now() < deadline);
  return ret;
}

int futex_lock_pi(bool priv, std::atomic<int>* uaddr) {
  int op = FUTEX_LOCK_PI;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  int zero = 0;
  if (uaddr->compare_exchange_strong(zero, gettid())) {
    return 0;
  }
  return RetryEINTR(syscall)(SYS_futex, uaddr, op, nullptr, nullptr);
}

int futex_trylock_pi(bool priv, std::atomic<int>* uaddr) {
  int op = FUTEX_TRYLOCK_PI;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  int zero = 0;
  if (uaddr->compare_exchange_strong(zero, gettid())) {
    return 0;
  }
  return RetryEINTR(syscall)(SYS_futex, uaddr, op, nullptr, nullptr);
}

int futex_unlock_pi(bool priv, std::atomic<int>* uaddr) {
  int op = FUTEX_UNLOCK_PI;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  int tid = gettid();
  if (uaddr->compare_exchange_strong(tid, 0)) {
    return 0;
  }
  return RetryEINTR(syscall)(SYS_futex, uaddr, op, nullptr, nullptr);
}

// Fixture for futex tests parameterized by whether to use private or shared
// futexes.
class PrivateAndSharedFutexTest : public ::testing::TestWithParam<bool> {
 protected:
  bool IsPrivate() const { return GetParam(); }
  int PrivateFlag() const { return IsPrivate() ? FUTEX_PRIVATE_FLAG : 0; }
};

// FUTEX_WAIT with 0 timeout does not block.
TEST_P(PrivateAndSharedFutexTest, Wait_ZeroTimeout) {
  struct timespec timeout = {};

  // Don't use the futex_wait helper because it adjusts timeout.
  int a = 1;
  EXPECT_THAT(syscall(SYS_futex, &a, FUTEX_WAIT | PrivateFlag(), a, &timeout),
              SyscallFailsWithErrno(ETIMEDOUT));
}

TEST_P(PrivateAndSharedFutexTest, Wait_Timeout) {
  std::atomic<int> a(1);

  MonotonicTimer timer;
  timer.Start();
  constexpr absl::Duration kTimeout = absl::Seconds(1);
  EXPECT_THAT(futex_wait(IsPrivate(), &a, a, kTimeout),
              SyscallFailsWithErrno(ETIMEDOUT));
  EXPECT_GE(timer.Duration(), kTimeout);
}

TEST_P(PrivateAndSharedFutexTest, Wait_BitsetTimeout) {
  std::atomic<int> a(1);

  MonotonicTimer timer;
  timer.Start();
  constexpr absl::Duration kTimeout = absl::Seconds(1);
  EXPECT_THAT(
      futex_wait_bitset(IsPrivate(), &a, a, 0xffffffff, absl::Now() + kTimeout),
      SyscallFailsWithErrno(ETIMEDOUT));
  EXPECT_GE(timer.Duration(), kTimeout);
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_NegativeTimeout) {
  std::atomic<int> a(1);

  MonotonicTimer timer;
  timer.Start();
  EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, a, 0xffffffff,
                                absl::Now() - absl::Seconds(1)),
              SyscallFailsWithErrno(ETIMEDOUT));
}

TEST_P(PrivateAndSharedFutexTest, Wait_WrongVal) {
  std::atomic<int> a(1);
  EXPECT_THAT(futex_wait(IsPrivate(), &a, a + 1),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(PrivateAndSharedFutexTest, Wait_ZeroBitset) {
  std::atomic<int> a(1);
  EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, a, 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST_P(PrivateAndSharedFutexTest, Wake1) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  // Prevent save/restore from interrupting futex_wait, which will cause it to
  // return EAGAIN instead of the expected result if futex_wait is restarted
  // after we change the value of a below.
  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue),
                SyscallSucceedsWithValue(0));
  });
  absl::SleepFor(kWaiterStartupDelay);

  // Change a so that if futex_wake happens before futex_wait, the latter
  // returns EAGAIN instead of hanging the test.
  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, 1), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, Wake0) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  // Prevent save/restore from interrupting futex_wait, which will cause it to
  // return EAGAIN instead of the expected result if futex_wait is restarted
  // after we change the value of a below.
  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue),
                SyscallSucceedsWithValue(0));
  });
  absl::SleepFor(kWaiterStartupDelay);

  // Change a so that if futex_wake happens before futex_wait, the latter
  // returns EAGAIN instead of hanging the test.
  a.fetch_add(1);
  // The Linux kernel wakes one waiter even if val is 0 or negative.
  EXPECT_THAT(futex_wake(IsPrivate(), &a, 0), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WakeAll) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  constexpr int kThreads = 5;
  std::vector<std::unique_ptr<ScopedThread>> threads;
  threads.reserve(kThreads);
  for (int i = 0; i < kThreads; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&] {
      EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue),
                  SyscallSucceeds());
    }));
  }
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, kThreads),
              SyscallSucceedsWithValue(kThreads));
}

TEST_P(PrivateAndSharedFutexTest, WakeSome) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  constexpr int kThreads = 5;
  constexpr int kWokenThreads = 3;
  static_assert(kWokenThreads < kThreads,
                "can't wake more threads than are created");
  std::vector<std::unique_ptr<ScopedThread>> threads;
  threads.reserve(kThreads);
  std::vector<int> rets;
  rets.reserve(kThreads);
  std::vector<int> errs;
  errs.reserve(kThreads);
  for (int i = 0; i < kThreads; i++) {
    rets.push_back(-1);
    errs.push_back(0);
  }
  for (int i = 0; i < kThreads; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&, i] {
      rets[i] =
          futex_wait(IsPrivate(), &a, kInitialValue, kIneffectiveWakeTimeout);
      errs[i] = errno;
    }));
  }
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, kWokenThreads),
              SyscallSucceedsWithValue(kWokenThreads));

  int woken = 0;
  int timedout = 0;
  for (int i = 0; i < kThreads; i++) {
    threads[i]->Join();
    if (rets[i] == 0) {
      woken++;
    } else if (errs[i] == ETIMEDOUT) {
      timedout++;
    } else {
      ADD_FAILURE() << " thread " << i << ": returned " << rets[i] << ", errno "
                    << errs[i];
    }
  }
  EXPECT_EQ(woken, kWokenThreads);
  EXPECT_EQ(timedout, kThreads - kWokenThreads);
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_Wake) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, kInitialValue, 0b01001000),
                SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, 1), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, Wait_WakeBitset) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue), SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake_bitset(IsPrivate(), &a, 1, 0b01001000),
              SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_WakeBitsetMatch) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  constexpr int kBitset = 0b01001000;

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, kInitialValue, kBitset),
                SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake_bitset(IsPrivate(), &a, 1, kBitset),
              SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_WakeBitsetNoMatch) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  constexpr int kWaitBitset = 0b01000001;
  constexpr int kWakeBitset = 0b00101000;
  static_assert((kWaitBitset & kWakeBitset) == 0,
                "futex_wake_bitset will wake waiter");

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, kInitialValue, kWaitBitset,
                                  absl::Now() + kIneffectiveWakeTimeout),
                SyscallFailsWithErrno(ETIMEDOUT));
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake_bitset(IsPrivate(), &a, 1, kWakeBitset),
              SyscallSucceedsWithValue(0));
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondSuccess) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);
  std::atomic<int> b(kInitialValue);

  DisableSave ds;
  ScopedThread thread_a([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue), SyscallSucceeds());
  });
  ScopedThread thread_b([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &b, kInitialValue), SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  b.fetch_add(1);
  // This futex_wake_op should:
  // - Wake 1 waiter on a unconditionally.
  // - Wake 1 waiter on b if b == kInitialValue + 1, which it is.
  // - Do "b += 1".
  EXPECT_THAT(futex_wake_op(IsPrivate(), &a, &b, 1, 1,
                            FUTEX_OP(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ,
                                     (kInitialValue + 1))),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(b, kInitialValue + 2);
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondFailure) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);
  std::atomic<int> b(kInitialValue);

  DisableSave ds;
  ScopedThread thread_a([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue), SyscallSucceeds());
  });
  ScopedThread thread_b([&] {
    EXPECT_THAT(
        futex_wait(IsPrivate(), &b, kInitialValue, kIneffectiveWakeTimeout),
        SyscallFailsWithErrno(ETIMEDOUT));
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  b.fetch_add(1);
  // This futex_wake_op should:
  // - Wake 1 waiter on a unconditionally.
  // - Wake 1 waiter on b if b == kInitialValue - 1, which it isn't.
  // - Do "b += 1".
  EXPECT_THAT(futex_wake_op(IsPrivate(), &a, &b, 1, 1,
                            FUTEX_OP(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ,
                                     (kInitialValue - 1))),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(b, kInitialValue + 2);
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondNegativeCmparg) {
  constexpr int kValue = -1;
  std::atomic<int> a(0);
  std::atomic<int> b(kValue);

  DisableSave ds;
  ScopedThread thread_b([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &b, kValue, kIneffectiveWakeTimeout),
                SyscallSucceeds());
  });

  EXPECT_THAT(
      futex_wake_op_until_woken(IsPrivate(), &a, &b,
                                FUTEX_OP(FUTEX_OP_ADD, 0, FUTEX_OP_CMP_EQ, -1)),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(b, kValue);
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondSignedCompare) {
  constexpr int kValue = static_cast<int>(0x80000001);
  std::atomic<int> a(0);
  std::atomic<int> b(kValue);

  DisableSave ds;
  ScopedThread thread_b([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &b, kValue, kIneffectiveWakeTimeout),
                SyscallSucceeds());
  });

  EXPECT_THAT(
      futex_wake_op_until_woken(
          IsPrivate(), &a, &b,
          FUTEX_OP(FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, 31, FUTEX_OP_CMP_LT, 0)),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(b, kValue);
}

TEST_P(PrivateAndSharedFutexTest, NoWakeInterprocessPrivateAnon) {
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  pid_t const child_pid = fork();
  if (child_pid == 0) {
    TEST_PCHECK(futex_wait(IsPrivate(), ptr, kInitialValue,
                           kIneffectiveWakeTimeout) == -1 &&
                errno == ETIMEDOUT);
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  absl::SleepFor(kWaiterStartupDelay);

  EXPECT_THAT(futex_wake(IsPrivate(), ptr, 1), SyscallSucceedsWithValue(0));

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << " status " << status;
}

TEST_P(PrivateAndSharedFutexTest, WakeAfterCOWBreak) {
  // Use a futex on a non-stack mapping so we can be sure that the child process
  // below isn't the one that breaks copy-on-write.
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), ptr, kInitialValue), SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  pid_t const child_pid = fork();
  if (child_pid == 0) {
    // Wait to be killed by the parent.
    while (true) pause();
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  auto cleanup_child = Cleanup([&] {
    EXPECT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds());
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
                SyscallSucceedsWithValue(child_pid));
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
        << " status " << status;
  });

  // In addition to preventing a late futex_wait from sleeping, this breaks
  // copy-on-write on the mapped page.
  ptr->fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), ptr, 1), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WakeWrongKind) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(
        futex_wait(IsPrivate(), &a, kInitialValue, kIneffectiveWakeTimeout),
        SyscallFailsWithErrno(ETIMEDOUT));
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  // The value of priv passed to futex_wake is the opposite of that passed to
  // the futex_waiter; we expect this not to wake the waiter.
  EXPECT_THAT(futex_wake(!IsPrivate(), &a, 1), SyscallSucceedsWithValue(0));
}

INSTANTIATE_TEST_SUITE_P(SharedPrivate, PrivateAndSharedFutexTest,
                         ::testing::Bool());

// Passing null as the address only works for private futexes.

TEST(PrivateFutexTest, WakeOp0Set) {
  std::atomic<int> a(1);

  int futex_op = FUTEX_OP(FUTEX_OP_SET, 2, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 2);
}

TEST(PrivateFutexTest, WakeOp0Add) {
  std::atomic<int> a(1);
  int futex_op = FUTEX_OP(FUTEX_OP_ADD, 1, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 2);
}

TEST(PrivateFutexTest, WakeOp0Or) {
  std::atomic<int> a(0b01);
  int futex_op = FUTEX_OP(FUTEX_OP_OR, 0b10, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0b11);
}

TEST(PrivateFutexTest, WakeOp0Andn) {
  std::atomic<int> a(0b11);
  int futex_op = FUTEX_OP(FUTEX_OP_ANDN, 0b10, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0b01);
}

TEST(PrivateFutexTest, WakeOp0Xor) {
  std::atomic<int> a(0b1010);
  int futex_op = FUTEX_OP(FUTEX_OP_XOR, 0b1100, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0b0110);
}

TEST(PrivateFutexTest, WakeOpNegativeOparg) {
  std::atomic<int> a(1);
  int futex_op = FUTEX_OP(FUTEX_OP_ADD, -1, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0);
}

TEST(PrivateFutexTest, WakeOpShiftMasked) {
  std::atomic<int> a(0);
  int futex_op = FUTEX_OP(FUTEX_OP_SET | FUTEX_OP_OPARG_SHIFT, 33, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 2);
}

TEST(SharedFutexTest, WakeInterprocessSharedAnon) {
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  pid_t const child_pid = fork();
  if (child_pid == 0) {
    TEST_PCHECK(futex_wait(false, ptr, kInitialValue) == 0);
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  auto kill_child = Cleanup(
      [&] { EXPECT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds()); });
  absl::SleepFor(kWaiterStartupDelay);

  ptr->fetch_add(1);
  // This is an ASSERT so that if it fails, we immediately abort the test (and
  // kill the subprocess).
  ASSERT_THAT(futex_wake(false, ptr, 1), SyscallSucceedsWithValue(1));

  kill_child.Release();
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << " status " << status;
}

TEST(SharedFutexTest, WakeInterprocessFile) {
  auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  ASSERT_THAT(truncate(file.path().c_str(), kPageSize), SyscallSucceeds());
  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
      nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  pid_t const child_pid = fork();
  if (child_pid == 0) {
    TEST_PCHECK(futex_wait(false, ptr, kInitialValue) == 0);
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  auto kill_child = Cleanup(
      [&] { EXPECT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds()); });
  absl::SleepFor(kWaiterStartupDelay);

  ptr->fetch_add(1);
  // This is an ASSERT so that if it fails, we immediately abort the test (and
  // kill the subprocess).
  ASSERT_THAT(futex_wake(false, ptr, 1), SyscallSucceedsWithValue(1));

  kill_child.Release();
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << " status " << status;
}

// WaitUntilSleeping waits until the thread whose TID tid holds is sleeping, or
// until 5 seconds pass, and returns true if it saw the thread sleeping. tid is
// 0 until the thread publishes its TID, after which the thread may sleep only
// in the call under test.
bool WaitUntilSleeping(const std::atomic<pid_t>& tid) {
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  while (absl::Now() < deadline) {
    const pid_t t = tid.load();
    if (t != 0) {
      auto contents = GetContents(absl::StrCat("/proc/self/task/", t, "/stat"));
      if (contents.ok()) {
        const std::string& stat = contents.ValueOrDie();
        const size_t end = stat.rfind(')');
        if (end != std::string::npos && end + 2 < stat.size() &&
            stat[end + 2] == 'S') {
          return true;
        }
      }
    }
    sched_yield();
  }
  return false;
}

// CopyPrivatePage writes to the page of a private mapping so that it is copied
// on write, then sets its protection to prot.
PosixError CopyPrivatePage(const Mapping& mapping, int prot) {
  if (mprotect(mapping.ptr(), kPageSize, PROT_READ | PROT_WRITE) != 0) {
    return PosixError(errno, "mprotect");
  }
  static_cast<std::atomic<int>*>(mapping.ptr())->store(0);
  if (mprotect(mapping.ptr(), kPageSize, prot) != 0) {
    return PosixError(errno, "mprotect");
  }
  return NoError();
}

// A shared futex in a read-only MAP_PRIVATE file mapping is keyed by its file
// page until the page is copied on write, so a wake through either a private
// or a MAP_SHARED mapping of the page reaches a waiter in the other. A wake
// through a writable private mapping copies the page first, so it reaches no
// waiter in the MAP_SHARED mapping.
TEST(SharedFutexTest, PrivateFileMappingKey) {
  struct PrivateFileMappingCase {
    const char* name;
    // If wait_through_private is true, the waiter waits through the private
    // mapping and the waker wakes through the shared one. If it is false, the
    // two are swapped.
    bool wait_through_private;
    int private_prot;
    // copied_before_wait copies the private page on write before the wait
    // starts, and dropped_before_wait then discards the copy with
    // MADV_DONTNEED. copied_after_wait copies the page while the waiter
    // sleeps.
    bool copied_before_wait;
    bool dropped_before_wait;
    bool copied_after_wait;
    // want_woken is the number of waiters the wake wakes.
    int want_woken;
  };
  for (const PrivateFileMappingCase& tc : std::vector<PrivateFileMappingCase>{
           {"wake through read-only private", false, PROT_READ, false, false,
            false, 1},
           {"wait through read-only private", true, PROT_READ, false, false,
            false, 1},
           {"wait through read-only private copied after wait", true, PROT_READ,
            false, false, true, 1},
           {"wake through writable private", false, PROT_READ | PROT_WRITE,
            false, false, false, 0},
           {"wake through read-only private copied and dropped", false,
            PROT_READ, true, true, false, 1},
       }) {
    SCOPED_TRACE(tc.name);
    auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
        GetAbsoluteTestTmpdir(), std::string(kPageSize, '\0'), 0644));
    auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
    auto const shared = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
        nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));
    auto const priv = ASSERT_NO_ERRNO_AND_VALUE(
        Mmap(nullptr, kPageSize, tc.private_prot, MAP_PRIVATE, fd.get(), 0));
    if (tc.copied_before_wait) {
      ASSERT_NO_ERRNO(CopyPrivatePage(priv, tc.private_prot));
    }
    if (tc.dropped_before_wait) {
      ASSERT_THAT(madvise(priv.ptr(), kPageSize, MADV_DONTNEED),
                  SyscallSucceeds());
    }
    auto* const shared_word = static_cast<std::atomic<int>*>(shared.ptr());
    auto* const private_word = static_cast<std::atomic<int>*>(priv.ptr());
    auto* const wait_word =
        tc.wait_through_private ? private_word : shared_word;
    auto* const wake_word =
        tc.wait_through_private ? shared_word : private_word;

    DisableSave ds;
    std::atomic<pid_t> waiter_tid(0);
    // Bound the wait so that the test fails instead of hanging if no wake
    // reaches the waiter.
    ScopedThread waiter([&] {
      waiter_tid.store(gettid());
      EXPECT_THAT(futex_wait(false, wait_word, 0, 2 * kIneffectiveWakeTimeout),
                  SyscallSucceedsWithValue(0));
    });
    // Wake only once the waiter is queued, so that a wake that misses it
    // shows a wrong key rather than an early wake.
    EXPECT_TRUE(WaitUntilSleeping(waiter_tid));
    if (tc.copied_after_wait) {
      EXPECT_NO_ERRNO(CopyPrivatePage(priv, tc.private_prot));
    }
    int const woken = futex_wake(false, wake_word, 1);
    EXPECT_EQ(woken, tc.want_woken);
    // Release a waiter that the wake missed through the mapping it waits in.
    if (woken != 1) {
      EXPECT_THAT(futex_wake(false, wait_word, 1), SyscallSucceedsWithValue(1));
    }
  }
}

// FileMappingFaultSetup is how FileMappingFaults prepares its page
// before the wake.
enum FileMappingFaultSetup {
  // kCopiedReadOnly copies the page on write and makes it read-only.
  kCopiedReadOnly,
  // kWokenThenReadOnly wakes the futex through the writable mapping, which
  // copies a private page, and makes it read-only.
  kWokenThenReadOnly,
  // kReadOnly makes the page read-only.
  kReadOnly,
  // kTruncated reads the page and truncates the file to zero length.
  kTruncated,
};

// A shared futex in a file mapping fails with EFAULT where Linux's
// get_futex_key() finds a read-only anonymous page or cannot fault the page in.
// A wake through a writable private mapping copies the page on write, and so
// does MAP_POPULATE, even of a mapping that extends past the end of its file,
// so it is anonymous once the mapping becomes read-only. A page beyond the end
// of its file cannot be faulted in, even after it was read.
TEST(SharedFutexTest, FileMappingFaults) {
  struct FileMappingFaultCase {
    const char* name;
    int prot;
    int flags;
    FileMappingFaultSetup setup;
    // If past_end_of_memfd is true, the mapping covers a memfd of one page and
    // the page after it, instead of a file of one page.
    bool past_end_of_memfd = false;
  };
  for (const FileMappingFaultCase& tc : std::vector<FileMappingFaultCase>{
           {"read-only private copied", PROT_READ, MAP_PRIVATE,
            kCopiedReadOnly},
           {"writable private woken then read-only", PROT_READ | PROT_WRITE,
            MAP_PRIVATE, kWokenThenReadOnly},
           {"writable private populated then read-only", PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_POPULATE, kReadOnly},
           {"writable private memfd populated past its end then read-only",
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_POPULATE, kReadOnly,
            true},
           {"read-only private truncated", PROT_READ, MAP_PRIVATE, kTruncated},
           {"writable shared truncated", PROT_READ | PROT_WRITE, MAP_SHARED,
            kTruncated},
       }) {
    SCOPED_TRACE(tc.name);
    auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
        GetAbsoluteTestTmpdir(), std::string(kPageSize, '\0'), 0644));
    FileDescriptor fd;
    size_t mapping_len = kPageSize;
    if (tc.past_end_of_memfd) {
      int const memfd = syscall(SYS_memfd_create, "futex_test", 0);
      ASSERT_THAT(memfd, SyscallSucceeds());
      fd = FileDescriptor(memfd);
      ASSERT_THAT(ftruncate(fd.get(), kPageSize), SyscallSucceeds());
      mapping_len = 2 * kPageSize;
    } else {
      fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
    }
    auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
        Mmap(nullptr, mapping_len, tc.prot, tc.flags, fd.get(), 0));
    auto* const word = static_cast<std::atomic<int>*>(mapping.ptr());
    switch (tc.setup) {
      case kCopiedReadOnly:
        ASSERT_NO_ERRNO(CopyPrivatePage(mapping, PROT_READ));
        break;
      case kWokenThenReadOnly:
        ASSERT_THAT(futex_wake(false, word, 1), SyscallSucceedsWithValue(0));
        ASSERT_THAT(mprotect(mapping.ptr(), kPageSize, PROT_READ),
                    SyscallSucceeds());
        break;
      case kReadOnly:
        ASSERT_THAT(mprotect(mapping.ptr(), kPageSize, PROT_READ),
                    SyscallSucceeds());
        break;
      case kTruncated:
        ASSERT_EQ(word->load(), 0);
        ASSERT_THAT(ftruncate(fd.get(), 0), SyscallSucceeds());
        break;
    }
    EXPECT_THAT(futex_wake(false, word, 1), SyscallFailsWithErrno(EFAULT));
  }
}

// A shared futex operation that writes the futex word fails with EFAULT in a
// mapping that does not allow writes, since Linux's get_futex_key() needs write
// access for it. That holds even where the operation would not write the word,
// such as FUTEX_LOCK_PI once FUTEX_WAITERS is set, FUTEX_UNLOCK_PI whose first
// waiter is an ordinary one and FUTEX_WAKE_OP with an invalid operation, so a
// read-only alias of a file page cannot join its PI queue.
TEST(SharedFutexTest, WriteOpOnReadOnlyMappingFails) {
  // kSetWakeOp stores 0 in the futex. kInvalidWakeOp has an operation type
  // that FUTEX_WAKE_OP rejects with ENOSYS once it has looked up both futexes.
  constexpr int kSetWakeOp = FUTEX_OP(FUTEX_OP_SET, 0, FUTEX_OP_CMP_EQ, 0);
  constexpr int kInvalidWakeOp = FUTEX_OP(5, 0, FUTEX_OP_CMP_EQ, 0);
  struct WriteOpCase {
    const char* name;
    int flags;
    int op;
    // ordinary_waiter queues a FUTEX_WAIT waiter on the futex through the
    // writable mapping before the operation.
    bool ordinary_waiter;
    // wake_op is the operation that FUTEX_WAKE_OP applies to the futex.
    int wake_op;
  };
  for (const WriteOpCase& tc : std::vector<WriteOpCase>{
           {"lock private", MAP_PRIVATE, FUTEX_LOCK_PI, false, 0},
           {"lock shared", MAP_SHARED, FUTEX_LOCK_PI, false, 0},
           {"trylock private", MAP_PRIVATE, FUTEX_TRYLOCK_PI, false, 0},
           {"trylock shared", MAP_SHARED, FUTEX_TRYLOCK_PI, false, 0},
           {"unlock private", MAP_PRIVATE, FUTEX_UNLOCK_PI, false, 0},
           {"unlock shared", MAP_SHARED, FUTEX_UNLOCK_PI, false, 0},
           {"unlock private with ordinary waiter", MAP_PRIVATE, FUTEX_UNLOCK_PI,
            true, 0},
           {"unlock shared with ordinary waiter", MAP_SHARED, FUTEX_UNLOCK_PI,
            true, 0},
           {"wake op private", MAP_PRIVATE, FUTEX_WAKE_OP, false, kSetWakeOp},
           {"wake op shared", MAP_SHARED, FUTEX_WAKE_OP, false, kSetWakeOp},
           {"invalid wake op private", MAP_PRIVATE, FUTEX_WAKE_OP, false,
            kInvalidWakeOp},
           {"invalid wake op shared", MAP_SHARED, FUTEX_WAKE_OP, false,
            kInvalidWakeOp},
       }) {
    SCOPED_TRACE(tc.name);
    auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
        GetAbsoluteTestTmpdir(), std::string(kPageSize, '\0'), 0644));
    auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
    auto const writable = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
        nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));
    auto const read_only = ASSERT_NO_ERRNO_AND_VALUE(
        Mmap(nullptr, kPageSize, PROT_READ, tc.flags, fd.get(), 0));
    auto* const word = static_cast<std::atomic<int>*>(writable.ptr());
    auto* const read_only_word =
        static_cast<std::atomic<int>*>(read_only.ptr());
    const pid_t owner = gettid();

    DisableSave ds;
    // Each operation runs in its own thread, so that the futex word can name
    // this thread as another owner or the new thread as the caller.
    ScopedThread([&] {
      int const value =
          tc.op == FUTEX_UNLOCK_PI ? gettid() : owner | FUTEX_WAITERS;
      word->store(value);
      std::atomic<pid_t> waiter_tid(0);
      std::unique_ptr<ScopedThread> waiter;
      if (tc.ordinary_waiter) {
        waiter = std::make_unique<ScopedThread>([&] {
          waiter_tid.store(gettid());
          EXPECT_THAT(futex_wait(false, word, value, kIneffectiveWakeTimeout),
                      SyscallSucceedsWithValue(0));
        });
        ASSERT_TRUE(WaitUntilSleeping(waiter_tid));
      }
      int ret = 0;
      switch (tc.op) {
        case FUTEX_LOCK_PI: {
          // Bound the wait so that a lock that queues the caller times out
          // instead of hanging.
          struct timespec const deadline =
              absl::ToTimespec(absl::Now() + absl::Seconds(1));
          ret = syscall(SYS_futex, read_only_word, FUTEX_LOCK_PI, 0, &deadline);
          break;
        }
        case FUTEX_TRYLOCK_PI:
          ret =
              syscall(SYS_futex, read_only_word, FUTEX_TRYLOCK_PI, 0, nullptr);
          break;
        case FUTEX_UNLOCK_PI:
          ret = syscall(SYS_futex, read_only_word, FUTEX_UNLOCK_PI, 0, nullptr);
          break;
        case FUTEX_WAKE_OP: {
          std::atomic<int> other(0);
          ret = syscall(SYS_futex, &other, FUTEX_WAKE_OP, 0, 0, read_only_word,
                        tc.wake_op);
          break;
        }
      }
      EXPECT_THAT(ret, SyscallFailsWithErrno(EFAULT));
      EXPECT_EQ(word->load(), value);
      if (waiter) {
        EXPECT_THAT(futex_wake(false, word, 1), SyscallSucceedsWithValue(1));
      }
    }).Join();
  }
}

// FUTEX_UNLOCK_PI checks that the caller owns the futex before it checks the
// alignment of the address or looks up its key, as Linux does, so a caller that
// does not own the futex gets EPERM where its owner would get EINVAL or EFAULT.
TEST_P(PrivateAndSharedFutexTest, UnlockPIChecksOwnerFirst) {
  struct UnlockOrderCase {
    const char* name;
    // If misaligned is true, the futex word starts one byte past a 4-byte
    // boundary in writable memory. If it is false, the word is in a read-only
    // private anonymous page, which holds 0.
    bool misaligned;
    // owner stores the caller's TID in a misaligned futex word.
    bool owner;
    int want_errno;
  };
  for (const UnlockOrderCase& tc : std::vector<UnlockOrderCase>{
           {"misaligned not owner", true, false, EPERM},
           {"misaligned owner", true, true, EINVAL},
           {"read-only not owner", false, false, EPERM},
       }) {
    SCOPED_TRACE(tc.name);
    alignas(4) char buf[8] = {};
    auto const read_only =
        ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_READ, MAP_PRIVATE));
    char* const word =
        tc.misaligned ? buf + 1 : static_cast<char*>(read_only.ptr());
    if (tc.owner) {
      pid_t const tid = gettid();
      memcpy(word, &tid, sizeof(tid));
    }
    EXPECT_THAT(
        syscall(SYS_futex, word, FUTEX_UNLOCK_PI | PrivateFlag(), 0, nullptr),
        SyscallFailsWithErrno(tc.want_errno));
  }
}

// A shared futex in anonymous memory that does not allow writes fails with
// EFAULT, since Linux's get_futex_key() refuses a read-only anonymous page and
// the zero page. A mapping of /dev/zero opened read-only is anonymous memory,
// even with MAP_SHARED, so two such mappings share no futex.
TEST(SharedFutexTest, ReadOnlyAnonymousMemoryFaults) {
  struct ReadOnlyAnonymousCase {
    const char* name;
    // If dev_zero is true, the page maps /dev/zero opened read-only. If it is
    // false, the page is a private anonymous mapping.
    bool dev_zero;
    int flags;
    // written writes to the page before it is made read-only.
    bool written;
  };
  for (const ReadOnlyAnonymousCase& tc : std::vector<ReadOnlyAnonymousCase>{
           {"untouched private anonymous", false, MAP_PRIVATE, false},
           {"written private anonymous", false, MAP_PRIVATE, true},
           {"untouched private /dev/zero", true, MAP_PRIVATE, false},
           {"written private /dev/zero", true, MAP_PRIVATE, true},
           {"shared /dev/zero", true, MAP_SHARED, false},
       }) {
    SCOPED_TRACE(tc.name);
    Mapping mapping;
    if (tc.dev_zero) {
      auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/zero", O_RDONLY));
      mapping = ASSERT_NO_ERRNO_AND_VALUE(
          Mmap(nullptr, kPageSize, PROT_READ, tc.flags, fd.get(), 0));
    } else {
      mapping =
          ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_READ, tc.flags));
    }
    if (tc.written) {
      ASSERT_NO_ERRNO(CopyPrivatePage(mapping, PROT_READ));
    }
    auto* const word = static_cast<std::atomic<int>*>(mapping.ptr());
    std::atomic<int> other(0);

    EXPECT_THAT(futex_wake(false, word, 1), SyscallFailsWithErrno(EFAULT));
    // Bound the wait so that a wait that queues the caller times out instead
    // of hanging.
    EXPECT_THAT(futex_wait(false, word, 0, absl::Milliseconds(100)),
                SyscallFailsWithErrno(EFAULT));
    EXPECT_THAT(syscall(SYS_futex, &other, FUTEX_CMP_REQUEUE, 0, 1, word, 0),
                SyscallFailsWithErrno(EFAULT));
  }
}

// A shared futex in the vDSO fails with EFAULT, since its pages belong to no
// file.
TEST(SharedFutexTest, VdsoFails) {
  auto* const vdso =
      reinterpret_cast<std::atomic<int>*>(getauxval(AT_SYSINFO_EHDR));
  ASSERT_NE(vdso, nullptr);
  EXPECT_THAT(futex_wake(false, vdso, 1), SyscallFailsWithErrno(EFAULT));
}

// A shared futex in a kcov buffer fails with EFAULT, since its pages belong to
// no file. The test is skipped where /sys/kernel/debug/kcov cannot be opened,
// which natively needs CONFIG_KCOV and debugfs and on gVisor needs a coverage
// build.
TEST(SharedFutexTest, KcovFails) {
  int const fd = open("/sys/kernel/debug/kcov", O_RDWR);
  SKIP_IF(fd < 0 && (errno == ENOENT || errno == EACCES || errno == EPERM));
  ASSERT_THAT(fd, SyscallSucceeds());
  FileDescriptor const kcov(fd);
  // KCOV_INIT_TRACE takes the buffer size in 8-byte entries.
  constexpr unsigned long kKcovInitTrace = 0x80086301;
  ASSERT_THAT(ioctl(kcov.get(), kKcovInitTrace, kPageSize / sizeof(uint64_t)),
              SyscallSucceeds());
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
      nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, kcov.get(), 0));
  EXPECT_THAT(
      futex_wake(false, static_cast<std::atomic<int>*>(mapping.ptr()), 1),
      SyscallFailsWithErrno(EFAULT));
}

TEST_P(PrivateAndSharedFutexTest, PIBasic) {
  std::atomic<int> a(0);

  ASSERT_THAT(futex_lock_pi(IsPrivate(), &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), gettid());
  EXPECT_THAT(futex_lock_pi(IsPrivate(), &a), SyscallFailsWithErrno(EDEADLK));

  ASSERT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), 0);
  EXPECT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallFailsWithErrno(EPERM));
}

TEST_P(PrivateAndSharedFutexTest, PIConcurrency) {
  DisableSave ds;  // Too many syscalls.

  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  std::unique_ptr<ScopedThread> threads[100];
  for (size_t i = 0; i < std::size(threads); ++i) {
    threads[i] = std::make_unique<ScopedThread>([is_priv, &a] {
      for (size_t j = 0; j < 10; ++j) {
        ASSERT_THAT(futex_lock_pi(is_priv, &a), SyscallSucceeds());
        EXPECT_EQ(a.load() & FUTEX_TID_MASK, gettid());
        SleepSafe(absl::Milliseconds(5));
        ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
      }
    });
  }
}

TEST_P(PrivateAndSharedFutexTest, PIWaiters) {
  DisableSave ds;

  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  ASSERT_THAT(futex_lock_pi(is_priv, &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), gettid());

  ScopedThread th([is_priv, &a] {
    // The mask from a previous ordinary wait must not select a PI waiter.
    EXPECT_THAT(futex_wait_bitset(is_priv, &a, 0, 1),
                SyscallFailsWithErrno(EAGAIN));
    ASSERT_THAT(futex_lock_pi(is_priv, &a), SyscallSucceeds());
    EXPECT_EQ(a.load() & FUTEX_TID_MASK, gettid());
    ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
  });

  const int contended = gettid() | FUTEX_WAITERS;
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  while (a.load() != contended && absl::Now() < deadline) {
    sched_yield();
  }
  EXPECT_EQ(a.load(), contended);
  // Requeue to the same address so that even an erroneous requeue leaves
  // the waiter available for the subsequent handoff.
  EXPECT_THAT(syscall(SYS_futex, &a, FUTEX_REQUEUE | PrivateFlag(), 0, 1, &a),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(futex_wake_bitset(is_priv, &a, 1, 2),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(futex_wake(is_priv, &a, 1), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
}

TEST_P(PrivateAndSharedFutexTest, PITryLock) {
  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  ASSERT_THAT(futex_trylock_pi(IsPrivate(), &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), gettid());

  EXPECT_THAT(futex_trylock_pi(is_priv, &a), SyscallFailsWithErrno(EDEADLK));
  ScopedThread th([is_priv, &a] {
    EXPECT_THAT(futex_trylock_pi(is_priv, &a), SyscallFailsWithErrno(EAGAIN));
  });
  th.Join();

  ASSERT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallSucceeds());
}

TEST_P(PrivateAndSharedFutexTest, PIWithOrdinaryWaiter) {
  DisableSave ds;

  const int owner = gettid();
  const bool priv = IsPrivate();
  const int flags = PrivateFlag();
  std::atomic<int> word(owner);
  std::atomic<pid_t> waiter_tid(0);
  ScopedThread waiter([&] {
    // This thread used a PI lock before its ordinary wait. It must not
    // become the owner of word just because its wait is first in the queue.
    std::atomic<int> other(0);
    ASSERT_THAT(syscall(SYS_futex, &other, FUTEX_LOCK_PI | flags, 0, nullptr),
                SyscallSucceeds());
    ASSERT_THAT(futex_unlock_pi(priv, &other), SyscallSucceeds());
    waiter_tid.store(gettid());
    EXPECT_THAT(futex_wait(priv, &word, owner, absl::Seconds(10)),
                SyscallSucceedsWithValue(0));
  });

  // An ordinary wait does not set FUTEX_WAITERS. After publishing its TID,
  // the thread can only sleep in FUTEX_WAIT.
  EXPECT_TRUE(WaitUntilSleeping(waiter_tid));
  EXPECT_THAT(syscall(SYS_futex, &word, FUTEX_REQUEUE | flags, 0, 1, &word),
              SyscallSucceeds());
  ScopedThread([&] {
    EXPECT_THAT(futex_trylock_pi(priv, &word), SyscallFailsWithErrno(EINVAL));
  }).Join();
  EXPECT_THAT(syscall(SYS_futex, &word, FUTEX_UNLOCK_PI | flags),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_EQ(word.load(), owner);
  EXPECT_THAT(futex_wake(priv, &word, 1), SyscallSucceedsWithValue(1));
  EXPECT_THAT(futex_unlock_pi(priv, &word), SyscallSucceeds());
}

TEST_P(PrivateAndSharedFutexTest, PITryLockConcurrency) {
  DisableSave ds;  // Too many syscalls.

  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  std::unique_ptr<ScopedThread> threads[10];
  for (size_t i = 0; i < std::size(threads); ++i) {
    threads[i] = std::make_unique<ScopedThread>([is_priv, &a] {
      for (size_t j = 0; j < 10;) {
        if (futex_trylock_pi(is_priv, &a) == 0) {
          ++j;
          EXPECT_EQ(a.load() & FUTEX_TID_MASK, gettid());
          SleepSafe(absl::Milliseconds(5));
          ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
        }
      }
    });
  }
}

// Robust mutex tests are disabled on Android because Bionic (Android's libc)
// doesn't support robust pthread mutexes.
#ifndef __ANDROID__

int get_robust_list(int pid, struct robust_list_head** head_ptr,
                    size_t* len_ptr) {
  return syscall(__NR_get_robust_list, pid, head_ptr, len_ptr);
}

int set_robust_list(struct robust_list_head* head, size_t len) {
  return syscall(__NR_set_robust_list, head, len);
}

TEST(RobustFutexTest, BasicSetGet) {
  struct robust_list_head hd = {};
  struct robust_list_head* hd_ptr = &hd;

  // Set!
  EXPECT_THAT(set_robust_list(hd_ptr, sizeof(hd)), SyscallSucceedsWithValue(0));

  // Get!
  struct robust_list_head* new_hd_ptr = hd_ptr;
  size_t len;
  EXPECT_THAT(get_robust_list(0, &new_hd_ptr, &len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(new_hd_ptr, hd_ptr);
  EXPECT_EQ(len, sizeof(hd));
}

TEST(RobustFutexTest, GetFromOtherTid) {
  // Get the current tid and list head.
  pid_t tid = gettid();
  struct robust_list_head* hd_ptr = {};
  size_t len;
  EXPECT_THAT(get_robust_list(0, &hd_ptr, &len), SyscallSucceedsWithValue(0));

  // Create a new thread.
  ScopedThread t([&] {
    // Current tid list head should be different from parent tid.
    struct robust_list_head* got_hd_ptr = {};
    EXPECT_THAT(get_robust_list(0, &got_hd_ptr, &len),
                SyscallSucceedsWithValue(0));
    EXPECT_NE(hd_ptr, got_hd_ptr);

    // Get the parent list head by passing its tid.
    EXPECT_THAT(get_robust_list(tid, &got_hd_ptr, &len),
                SyscallSucceedsWithValue(0));
    EXPECT_EQ(hd_ptr, got_hd_ptr);
  });

  // Wait for thread.
  t.Join();
}

TEST(RobustFutexTest, InvalidSize) {
  struct robust_list_head* hd = {};
  EXPECT_THAT(set_robust_list(hd, sizeof(*hd) + 1),
              SyscallFailsWithErrno(EINVAL));
}

TEST(RobustFutexTest, PthreadMutexAttr) {
  constexpr int kNumMutexes = 3;

  // Create a bunch of robust mutexes.
  pthread_mutexattr_t attrs[kNumMutexes];
  pthread_mutex_t mtxs[kNumMutexes];
  for (int i = 0; i < kNumMutexes; i++) {
    TEST_PCHECK(pthread_mutexattr_init(&attrs[i]) == 0);
    TEST_PCHECK(pthread_mutexattr_setrobust(&attrs[i], PTHREAD_MUTEX_ROBUST) ==
                0);
    TEST_PCHECK(pthread_mutex_init(&mtxs[i], &attrs[i]) == 0);
  }

  // Start thread to lock the mutexes and then exit.
  ScopedThread t([&] {
    for (int i = 0; i < kNumMutexes; i++) {
      TEST_PCHECK(pthread_mutex_lock(&mtxs[i]) == 0);
    }
    pthread_exit(NULL);
  });

  // Wait for thread.
  t.Join();

  // Now try to take the mutexes.
  for (int i = 0; i < kNumMutexes; i++) {
    // Should get EOWNERDEAD.
    EXPECT_EQ(pthread_mutex_lock(&mtxs[i]), EOWNERDEAD);
    // Make the mutex consistent.
    EXPECT_EQ(pthread_mutex_consistent(&mtxs[i]), 0);
    // Unlock.
    EXPECT_EQ(pthread_mutex_unlock(&mtxs[i]), 0);
  }
}

#endif  // __ANDROID__

}  // namespace
}  // namespace testing
}  // namespace gvisor
