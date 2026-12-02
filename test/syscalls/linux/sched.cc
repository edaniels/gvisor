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
#include <linux/capability.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstring>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/rlimit_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

// Taken from the v1 version of Linux's struct sched_attr.
//
// In the future, if our tests' libc is updated to include this struct in the
// headers, this definition can be safely removed.
struct sched_attr {
  __u32 size;

  __u32 sched_policy;
  __u64 sched_flags;

  /* SCHED_NORMAL, SCHED_BATCH */
  __s32 sched_nice;

  /* SCHED_FIFO, SCHED_RR */
  __u32 sched_priority;

  /* SCHED_DEADLINE */
  __u64 sched_runtime;
  __u64 sched_deadline;
  __u64 sched_period;

  /* Utilization hints */
  __u32 sched_util_min;
  __u32 sched_util_max;
};

// In linux, pid is limited to 29 bits because how futex is implemented.
constexpr int kImpossiblePID = (1 << 29) + 1;
constexpr uint64_t kUsec = 1000;
constexpr uint64_t kMinDeadlineRuntimeNsec = 1 << 10;
constexpr uint64_t kSchedFlagSugov = 0x10000000;
constexpr int kSchedExtPolicy = 7;
constexpr int kEarlyParameterPolicies[] = {
    SCHED_FIFO,
    SCHED_RR,
    SCHED_FIFO | SCHED_RESET_ON_FORK,
    SCHED_RR | SCHED_RESET_ON_FORK,
    SCHED_OTHER | SCHED_RESET_ON_FORK,
    SCHED_BATCH | SCHED_RESET_ON_FORK,
    SCHED_IDLE | SCHED_RESET_ON_FORK,
};

int sched_setattr(pid_t pid, struct sched_attr* attr, unsigned int flags) {
  return syscall(SYS_sched_setattr, pid, attr, flags);
}

int sched_getattr(pid_t pid, struct sched_attr* attr, unsigned int size,
                  unsigned int flags) {
  return syscall(SYS_sched_getattr, pid, attr, size, flags);
}

// gVisor does not expose the deadline period sysctls and uses Linux's default
// bounds.
uint64_t ReadDeadlinePeriodBound(const char* path, uint64_t default_value) {
  auto contents = GetContents(path);
  if (contents.ok()) {
    return std::stoull(contents.ValueOrDie());
  }
  EXPECT_EQ(contents.error().errno_value(), ENOENT) << path;
  return default_value;
}

PosixErrorOr<Cleanup> schedulerCleanup() {
  struct sched_attr old = {};
  int ret = sched_getattr(0, &old, sizeof(old), 0);
  if (ret < 0) {
    return PosixError(errno, "ioprio_get() failed");
  }

  return Cleanup([old]() mutable { sched_setattr(0, &old, 0); });
}

TEST(SchedGetparamTest, ReturnsZero) {
  struct sched_param param;
  EXPECT_THAT(sched_getparam(getpid(), &param), SyscallSucceeds());
  EXPECT_EQ(param.sched_priority, 0);
  EXPECT_THAT(sched_getparam(/*pid=*/0, &param), SyscallSucceeds());
  EXPECT_EQ(param.sched_priority, 0);
}

TEST(SchedGetparamTest, InvalidPIDReturnsEINVAL) {
  struct sched_param param;
  EXPECT_THAT(sched_getparam(/*pid=*/-1, &param),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SchedGetparamTest, ImpossiblePIDReturnsESRCH) {
  struct sched_param param;
  EXPECT_THAT(sched_getparam(kImpossiblePID, &param),
              SyscallFailsWithErrno(ESRCH));
}

TEST(SchedGetparamTest, NullParamReturnsEINVAL) {
  EXPECT_THAT(sched_getparam(0, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SchedGetschedulerTest, ReturnsSchedOther) {
  EXPECT_THAT(sched_getscheduler(getpid()),
              SyscallSucceedsWithValue(SCHED_OTHER));
  EXPECT_THAT(sched_getscheduler(/*pid=*/0),
              SyscallSucceedsWithValue(SCHED_OTHER));
}

TEST(SchedGetschedulerTest, ReturnsEINVAL) {
  EXPECT_THAT(sched_getscheduler(/*pid=*/-1), SyscallFailsWithErrno(EINVAL));
}

TEST(SchedGetschedulerTest, ReturnsESRCH) {
  EXPECT_THAT(sched_getscheduler(kImpossiblePID), SyscallFailsWithErrno(ESRCH));
}

TEST(SchedSetschedulerTest, InvalidParameterPrecedesTargetLookup) {
  for (int policy : {SCHED_FIFO, SCHED_FIFO | SCHED_RESET_ON_FORK,
                     SCHED_OTHER | SCHED_RESET_ON_FORK}) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(kImpossiblePID, policy, nullptr),
                SyscallFailsWithErrno(EINVAL));
  }
  auto* bad_param = reinterpret_cast<struct sched_param*>(uintptr_t{1});
  for (int policy : kEarlyParameterPolicies) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(kImpossiblePID, policy, bad_param),
                SyscallFailsWithErrno(EFAULT));
  }
}

TEST(SchedSetschedulerTest, UnmappedParameterReturnsEFAULT) {
  auto* bad_param = reinterpret_cast<struct sched_param*>(uintptr_t{1});
  for (int policy : kEarlyParameterPolicies) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(0, policy, bad_param),
                SyscallFailsWithErrno(EFAULT));
  }
}

TEST(SchedSetschedulerTest, PlainNullParameterReturnsEINVAL) {
  for (int policy : {SCHED_OTHER, SCHED_BATCH, SCHED_IDLE}) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(0, policy, nullptr),
                SyscallFailsWithErrno(EINVAL));
  }
}

TEST(SchedSetschedulerTest, NonRealtimeResetOnForkReturnsEINVAL) {
  if (!IsRunningOnGvisor()) {
    GTEST_SKIP() << "Non-real-time reset-on-fork is supported on native Linux";
  }
  struct sched_param param = {};
  for (int policy :
       {SCHED_OTHER | SCHED_RESET_ON_FORK, SCHED_BATCH | SCHED_RESET_ON_FORK,
        SCHED_IDLE | SCHED_RESET_ON_FORK}) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(0, policy, &param),
                SyscallFailsWithErrno(EINVAL));
  }
  EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_OTHER));
}

TEST(SchedSetschedulerTest, BasicSetGet) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(schedulerCleanup());

  struct sched_param param = {};
  EXPECT_THAT(sched_setscheduler(0, SCHED_BATCH, &param), SyscallSucceeds());

  int policy = sched_getscheduler(0);
  EXPECT_THAT(policy, SyscallSucceeds());
  EXPECT_EQ(policy, SCHED_BATCH);
}

TEST(SchedSetschedulerTest, InheritedAcrossFork) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(schedulerCleanup());

  struct sched_param param = {};
  ASSERT_THAT(sched_setscheduler(0, SCHED_BATCH, &param), SyscallSucceeds());

  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_PCHECK(sched_getscheduler(0) == SCHED_BATCH);
        struct sched_attr attr = {};
        TEST_CHECK_SUCCESS(sched_getattr(0, &attr, sizeof(attr), 0));
        TEST_CHECK(attr.sched_policy == SCHED_BATCH);

        struct sched_param child_param = {};
        TEST_CHECK_SUCCESS(sched_setscheduler(0, SCHED_IDLE, &child_param));
        TEST_PCHECK(sched_getscheduler(0) == SCHED_IDLE);
      }),
      IsPosixErrorOkAndHolds(0));

  EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_BATCH));
}

TEST(SchedSetschedulerTest, InheritedAcrossCloneThread) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(schedulerCleanup());

  struct sched_param param = {};
  ASSERT_THAT(sched_setscheduler(0, SCHED_BATCH, &param), SyscallSucceeds());

  ScopedThread th([&] {
    EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_BATCH));
    struct sched_attr attr = {};
    EXPECT_THAT(sched_getattr(0, &attr, sizeof(attr), 0), SyscallSucceeds());
    EXPECT_EQ(attr.sched_policy, SCHED_BATCH);

    struct sched_param child_param = {};
    EXPECT_THAT(sched_setscheduler(0, SCHED_IDLE, &child_param),
                SyscallSucceeds());
    EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_IDLE));
  });
  th.Join();

  EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_BATCH));
}

// Without CAP_SYS_NICE and with an RLIMIT_RTPRIO of 0, Linux refuses to set a
// real-time policy with EPERM.
TEST(SchedSetschedulerTest, RealtimeWithoutPrivilegeReturnsEPERM) {
  AutoCapability cap(CAP_SYS_NICE, false);
  auto rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_RTPRIO, 0));

  struct sched_param param = {};
  param.sched_priority = 1;
  EXPECT_THAT(sched_setscheduler(0, SCHED_FIFO, &param),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(sched_setscheduler(0, SCHED_RR, &param),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(sched_setscheduler(0, SCHED_FIFO | SCHED_RESET_ON_FORK, &param),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_OTHER));
}

// Real-time policies take a priority from 1 to 99.
TEST(SchedSetschedulerTest, RealtimeInvalidPriorityReturnsEINVAL) {
  AutoCapability cap(CAP_SYS_NICE, false);
  auto rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_RTPRIO, 0));

  struct sched_param param = {};
  param.sched_priority = 0;
  EXPECT_THAT(sched_setscheduler(0, SCHED_FIFO, &param),
              SyscallFailsWithErrno(EINVAL));
  param.sched_priority = 100;
  EXPECT_THAT(sched_setscheduler(0, SCHED_RR, &param),
              SyscallFailsWithErrno(EINVAL));
}

// Real-time policies take priorities from 1 to 99, and the others only 0.
TEST(SchedGetPriorityTest, RealtimeRange) {
  EXPECT_THAT(sched_get_priority_min(SCHED_FIFO), SyscallSucceedsWithValue(1));
  EXPECT_THAT(sched_get_priority_max(SCHED_FIFO), SyscallSucceedsWithValue(99));
  EXPECT_THAT(sched_get_priority_min(SCHED_RR), SyscallSucceedsWithValue(1));
  EXPECT_THAT(sched_get_priority_max(SCHED_RR), SyscallSucceedsWithValue(99));
  EXPECT_THAT(sched_get_priority_min(SCHED_OTHER), SyscallSucceedsWithValue(0));
  EXPECT_THAT(sched_get_priority_max(SCHED_OTHER), SyscallSucceedsWithValue(0));
}

// sched_setattr(2) refuses real-time policies as sched_setscheduler(2) does,
// with or without SCHED_FLAG_RESET_ON_FORK.
TEST(SchedAttrTest, RealtimeWithoutPrivilegeReturnsEPERM) {
  AutoCapability cap(CAP_SYS_NICE, false);
  auto rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_RTPRIO, 0));

  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = SCHED_FIFO;
  attr.sched_priority = 1;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_policy = SCHED_RR;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_flags = SCHED_FLAG_RESET_ON_FORK;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_flags = 0;
  attr.sched_priority = 0;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EINVAL));
  attr.sched_priority = 100;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(sched_getscheduler(0), SyscallSucceedsWithValue(SCHED_OTHER));
}

// Linux checks scheduling arguments before permission over another UID's
// thread, and checks support for optional features after that permission.
TEST(SchedSetschedulerTest, OtherUidChecksArgumentsBeforeOwnership) {
  constexpr int kUnprivilegedUid = 12345;
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));

  int child_ready[2];
  ASSERT_THAT(pipe(child_ready), SyscallSucceeds());
  int child_release[2];
  ASSERT_THAT(pipe(child_release), SyscallSucceeds());

  pid_t child = fork();
  ASSERT_THAT(child, SyscallSucceeds());
  if (child == 0) {
    close(child_ready[0]);
    close(child_release[1]);
    TEST_PCHECK(
        setresuid(kUnprivilegedUid, kUnprivilegedUid, kUnprivilegedUid) == 0);
    char ready = 'r';
    TEST_PCHECK(write(child_ready[1], &ready, 1) == 1);
    char release;
    TEST_PCHECK(read(child_release[0], &release, 1) == 0);
    _exit(0);
  }

  close(child_ready[1]);
  close(child_release[0]);
  auto cleanup = Cleanup([&] {
    close(child_release[1]);
    int status;
    EXPECT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
        << "status = " << status;
  });
  char ready;
  ASSERT_THAT(read(child_ready[0], &ready, 1), SyscallSucceedsWithValue(1));
  close(child_ready[0]);

  AutoCapability cap(CAP_SYS_NICE, false);

  struct {
    int policy;
    int priority;
    int expected_errno;
  } const cases[] = {
      {SCHED_FIFO, 0, EINVAL},  {SCHED_FIFO, 100, EINVAL},
      {SCHED_RR, 0, EINVAL},    {SCHED_RR, 100, EINVAL},
      {SCHED_OTHER, 1, EINVAL}, {SCHED_FIFO, 1, EPERM},
      {SCHED_RR, 99, EPERM},    {SCHED_OTHER, 0, EPERM},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(::testing::Message()
                 << "policy=" << c.policy << " priority=" << c.priority);

    struct sched_param param = {};
    param.sched_priority = c.priority;
    EXPECT_THAT(sched_setscheduler(child, c.policy, &param),
                SyscallFailsWithErrno(c.expected_errno));

    struct sched_attr attr = {};
    attr.size = sizeof(attr);
    attr.sched_policy = c.policy;
    attr.sched_priority = c.priority;
    EXPECT_THAT(sched_setattr(child, &attr, 0),
                SyscallFailsWithErrno(c.expected_errno));
  }

  struct sched_param param = {};
  EXPECT_THAT(
      sched_setscheduler(child, SCHED_OTHER | SCHED_RESET_ON_FORK, &param),
      SyscallFailsWithErrno(EPERM));

  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = SCHED_OTHER;
  attr.sched_flags = SCHED_FLAG_RESET_ON_FORK;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_flags = SCHED_FLAG_KEEP_POLICY;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_flags = 0x80;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EINVAL));
  attr.sched_policy = SCHED_FIFO;
  attr.sched_priority = 1;
  attr.sched_flags = SCHED_FLAG_RECLAIM;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_flags = 0x80;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EINVAL));
  attr.sched_flags = kSchedFlagSugov;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EPERM));
  attr.sched_priority = 0;
  EXPECT_THAT(sched_setattr(child, &attr, 0), SyscallFailsWithErrno(EINVAL));

  const uint64_t min_period_us = ReadDeadlinePeriodBound(
      "/proc/sys/kernel/sched_deadline_period_min_us", 100);
  const uint64_t max_period_us = ReadDeadlinePeriodBound(
      "/proc/sys/kernel/sched_deadline_period_max_us", 1 << 22);
  ASSERT_LE(min_period_us, max_period_us);
  uint64_t valid_period_us = 30 * 1000;
  if (valid_period_us < min_period_us) {
    valid_period_us = min_period_us;
  }
  if (valid_period_us > max_period_us) {
    valid_period_us = max_period_us;
  }
  const uint64_t valid_period_ns = valid_period_us * kUsec;
  uint64_t below_min_ns = 0;
  if (min_period_us > 0) {
    below_min_ns = (min_period_us - 1) * kUsec;
  }
  const uint64_t above_max_ns = (max_period_us + 1) * kUsec;

  struct {
    const char* name;
    struct sched_attr attr;
    int expected_errno;
  } const deadline_cases[] = {
      {"keep params without deadline fields",
       {.sched_policy = SCHED_DEADLINE, .sched_flags = SCHED_FLAG_KEEP_PARAMS},
       EINVAL},
      {"sugov without deadline fields",
       {.sched_policy = SCHED_DEADLINE, .sched_flags = kSchedFlagSugov},
       EPERM},
      {"zero deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntimeNsec},
       EINVAL},
      {"runtime below 1024ns",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntimeNsec - 1,
        .sched_deadline = valid_period_ns},
       EINVAL},
      {"runtime above deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = valid_period_ns + 1,
        .sched_deadline = valid_period_ns},
       EINVAL},
      {"period above maximum",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntimeNsec,
        .sched_deadline = above_max_ns,
        .sched_period = above_max_ns},
       EINVAL},
      {"priority 1",
       {.sched_policy = SCHED_DEADLINE,
        .sched_priority = 1,
        .sched_runtime = kMinDeadlineRuntimeNsec,
        .sched_deadline = valid_period_ns},
       EINVAL},
  };
  for (const auto& c : deadline_cases) {
    SCOPED_TRACE(c.name);
    struct sched_attr deadline_attr = c.attr;
    deadline_attr.size = sizeof(deadline_attr);
    EXPECT_THAT(sched_setattr(child, &deadline_attr, 0),
                SyscallFailsWithErrno(c.expected_errno));
  }

  // A native fair task's retained runtime varies with the target, so check
  // gVisor's fixed KEEP_PARAMS ordering separately.
  if (IsRunningOnGvisor()) {
    struct sched_attr keep_params_attr = {
        .size = sizeof(keep_params_attr),
        .sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_deadline = valid_period_ns,
        .sched_period = valid_period_ns,
    };
    EXPECT_THAT(sched_setattr(child, &keep_params_attr, 0),
                SyscallFailsWithErrno(EPERM));
  }

  // KEEP_PARAMS retains runtime but validates deadline and period fields.
  struct {
    const char* name;
    struct sched_attr attr;
    int expected_errno;
  } const keep_params_cases[] = {
      {"keep params period below deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_deadline = valid_period_ns,
        .sched_period = valid_period_ns - 1},
       EINVAL},
      {"keep params below minimum period",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_deadline = kMinDeadlineRuntimeNsec - 1,
        .sched_period = kMinDeadlineRuntimeNsec - 1},
       EINVAL},
      {"keep params period above maximum",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_deadline = above_max_ns,
        .sched_period = above_max_ns},
       EINVAL},
      {"keep params high deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_runtime = uint64_t{1} << 63,
        .sched_deadline = uint64_t{1} << 63},
       EINVAL},
      {"keep params high period",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_deadline = valid_period_ns,
        .sched_period = uint64_t{1} << 63},
       EINVAL},
      {"keep params valid runtime",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_runtime = kMinDeadlineRuntimeNsec,
        .sched_deadline = valid_period_ns},
       EPERM},
      {"keep params runtime below minimum",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_runtime = kMinDeadlineRuntimeNsec - 1,
        .sched_deadline = valid_period_ns},
       EPERM},
      {"keep params runtime above deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_KEEP_PARAMS,
        .sched_runtime = valid_period_ns + 1,
        .sched_deadline = valid_period_ns},
       EPERM},
  };
  for (const auto& c : keep_params_cases) {
    SCOPED_TRACE(c.name);
    // Native retained runtime can exceed the requested deadline.
    if (!IsRunningOnGvisor() && c.expected_errno == EPERM) {
      continue;
    }
    struct sched_attr keep_params_attr = c.attr;
    keep_params_attr.size = sizeof(keep_params_attr);
    EXPECT_THAT(sched_setattr(child, &keep_params_attr, 0),
                SyscallFailsWithErrno(c.expected_errno));
  }

  if (valid_period_ns >= kMinDeadlineRuntimeNsec) {
    struct sched_attr plain_attr = {
        .size = sizeof(plain_attr),
        .sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntimeNsec,
        .sched_deadline = valid_period_ns,
    };
    EXPECT_THAT(sched_setattr(child, &plain_attr, 0),
                SyscallFailsWithErrno(EPERM));
  }

  if (min_period_us > 0) {
    struct sched_attr below_min_attr = {
        .size = sizeof(below_min_attr),
        .sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntimeNsec,
        .sched_deadline = below_min_ns,
    };
    EXPECT_THAT(sched_setattr(child, &below_min_attr, 0),
                SyscallFailsWithErrno(EINVAL));
  }

  if (valid_period_ns > 0) {
    struct sched_attr deadline_above_period_attr = {
        .size = sizeof(deadline_above_period_attr),
        .sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntimeNsec,
        .sched_deadline = valid_period_ns,
        .sched_period = valid_period_ns - 1,
    };
    EXPECT_THAT(sched_setattr(child, &deadline_above_period_attr, 0),
                SyscallFailsWithErrno(EINVAL));
  }

  // Native kernels without SCHED_CLASS_EXT reject an EXT policy before
  // checking the target UID. Probe the policy to select the native error.
  bool native_ext_policy_unsupported = false;
  if (!IsRunningOnGvisor()) {
    struct sched_attr ext_probe = {
        .size = sizeof(ext_probe),
        .sched_policy = kSchedExtPolicy,
    };
    const int probe_result = sched_setattr(child, &ext_probe, 0);
    if (probe_result == -1 && errno == EINVAL) {
      native_ext_policy_unsupported = true;
    } else {
      EXPECT_THAT(probe_result, SyscallFailsWithErrno(EPERM));
    }
  }

  struct {
    uint64_t flags;
    int expected_errno;
  } const ext_cases[] = {
      {0, EPERM},
      {SCHED_FLAG_RESET_ON_FORK, EPERM},
      {SCHED_FLAG_RECLAIM, EPERM},
      {SCHED_FLAG_DL_OVERRUN, EPERM},
      {SCHED_FLAG_KEEP_PARAMS, EPERM},
      {SCHED_FLAG_KEEP_POLICY, EPERM},
      {SCHED_FLAG_UTIL_CLAMP_MIN, EPERM},
      {SCHED_FLAG_UTIL_CLAMP_MAX, EPERM},
      {kSchedFlagSugov, EPERM},
      {0x80, EINVAL},
  };
  for (const auto& c : ext_cases) {
    SCOPED_TRACE(::testing::Message() << "flags=" << c.flags);
    struct sched_attr ext_attr = {
        .size = sizeof(ext_attr),
        .sched_policy = kSchedExtPolicy,
        .sched_flags = c.flags,
    };
    int expected_errno = c.expected_errno;
    if (native_ext_policy_unsupported && c.expected_errno == EPERM &&
        c.flags != SCHED_FLAG_KEEP_POLICY) {
      expected_errno = EINVAL;
    }
    EXPECT_THAT(sched_setattr(child, &ext_attr, 0),
                SyscallFailsWithErrno(expected_errno));
  }
  struct sched_attr ext_priority_attr = {
      .size = sizeof(ext_priority_attr),
      .sched_policy = kSchedExtPolicy,
      .sched_priority = 1,
  };
  EXPECT_THAT(sched_setattr(child, &ext_priority_attr, 0),
              SyscallFailsWithErrno(EINVAL));

  int negative_keep_errno = EINVAL;
  if (IsRunningOnGvisor()) {
    negative_keep_errno = EPERM;
  }
  struct sched_attr negative_keep_attr = {
      .size = sizeof(negative_keep_attr),
      .sched_policy = UINT32_MAX,
      .sched_flags = SCHED_FLAG_KEEP_POLICY,
  };
  EXPECT_THAT(sched_setattr(child, &negative_keep_attr, 0),
              SyscallFailsWithErrno(negative_keep_errno));

  auto* bad_param = reinterpret_cast<struct sched_param*>(uintptr_t{1});
  for (int policy : kEarlyParameterPolicies) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(child, policy, bad_param),
                SyscallFailsWithErrno(EFAULT));
  }
  for (int policy : {SCHED_OTHER, SCHED_BATCH, SCHED_IDLE}) {
    SCOPED_TRACE(::testing::Message() << "policy=" << policy);
    EXPECT_THAT(sched_setscheduler(child, policy, bad_param),
                SyscallFailsWithErrno(EFAULT));
  }
}

TEST(SchedAttrTest, InvalidPIDReturnsEINVAL) {
  struct sched_attr attr = {};
  EXPECT_THAT(sched_setattr(-1, &attr, 0), SyscallFailsWithErrno(EINVAL));
}

TEST(SchedAttrTest, ImpossiblePIDReturnsESRCH) {
  struct sched_attr attr = {};
  EXPECT_THAT(sched_setattr(kImpossiblePID, &attr, 0),
              SyscallFailsWithErrno(ESRCH));
}

TEST(SchedAttrTest, BasicSetGet) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(schedulerCleanup());

  struct sched_attr attr = {};

  EXPECT_THAT(sched_getattr(0, &attr, sizeof(attr), 0), SyscallSucceeds());
  EXPECT_EQ(attr.sched_policy, SCHED_OTHER);
  EXPECT_EQ(attr.sched_nice, 0);

  attr = {
      .size = sizeof(attr),
      .sched_policy = SCHED_BATCH,
      .sched_nice = 5,
  };

  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallSucceeds());

  struct sched_attr gotten = {};
  EXPECT_THAT(sched_getattr(0, &gotten, sizeof(gotten), 0), SyscallSucceeds());
  EXPECT_EQ(gotten.sched_policy, SCHED_BATCH);
  EXPECT_EQ(gotten.sched_nice, 5);
}

TEST(SchedAttrTest, InheritedAcrossFork) {
  // Run in a separate thread because increasing sched_nice cannot be reverted
  // without CAP_SYS_NICE.
  ScopedThread th([] {
    struct sched_attr attr = {
        .size = sizeof(attr),
        .sched_policy = SCHED_BATCH,
        .sched_nice = 5,
    };
    ASSERT_THAT(sched_setattr(0, &attr, 0), SyscallSucceeds());

    EXPECT_THAT(InForkedProcess([] {
                  struct sched_attr child_attr = {};
                  TEST_CHECK_SUCCESS(
                      sched_getattr(0, &child_attr, sizeof(child_attr), 0));
                  TEST_CHECK(child_attr.sched_policy == SCHED_BATCH);
                  TEST_CHECK(child_attr.sched_nice == 5);

                  struct sched_attr new_attr = {
                      .size = sizeof(new_attr),
                      .sched_policy = SCHED_IDLE,
                  };
                  TEST_CHECK_SUCCESS(sched_setattr(0, &new_attr, 0));
                  TEST_CHECK_SUCCESS(
                      sched_getattr(0, &child_attr, sizeof(child_attr), 0));
                  TEST_CHECK(child_attr.sched_policy == SCHED_IDLE);
                }),
                IsPosixErrorOkAndHolds(0));

    struct sched_attr gotten = {};
    EXPECT_THAT(sched_getattr(0, &gotten, sizeof(gotten), 0),
                SyscallSucceeds());
    EXPECT_EQ(gotten.sched_policy, SCHED_BATCH);
    EXPECT_EQ(gotten.sched_nice, 5);
  });
  th.Join();
}

TEST(SchedAttrTest, ChildPID) {
  pid_t pid = fork();
  ASSERT_THAT(pid, SyscallSucceeds());
  if (pid == 0) {
    while (1) {
      absl::SleepFor(absl::Seconds(60));
    }
  }
  auto cleanup = Cleanup([&pid] {
    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
  });

  // We are the parent; set the child's scheduling properties
  struct sched_attr attr = {
      .size = sizeof(attr),
      .sched_policy = SCHED_IDLE,
  };
  EXPECT_THAT(sched_setattr(pid, &attr, 0), SyscallSucceeds());

  struct sched_attr gotten = {};
  EXPECT_THAT(sched_getattr(pid, &gotten, sizeof(gotten), 0),
              SyscallSucceeds());
  EXPECT_EQ(gotten.sched_policy, SCHED_IDLE);

  // Check that parent's nice was not affected
  struct sched_attr parent = {};
  EXPECT_THAT(sched_getattr(0, &parent, sizeof(parent), 0), SyscallSucceeds());
  EXPECT_NE(parent.sched_policy, SCHED_IDLE);
}

TEST(SchedAttrTest, InvalidArgs) {
  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = SCHED_OTHER;

  attr.sched_nice = 5;

  // Null pointer
  EXPECT_THAT(sched_setattr(0, nullptr, 0), SyscallFailsWithErrno(EINVAL));

  // Invalid struct size (too small, but not 0)
  attr.size = 12;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(E2BIG));
  attr.size = sizeof(attr);

  // Unsupported flag
  EXPECT_THAT(sched_setattr(0, &attr, 0x02), SyscallFailsWithErrno(EINVAL));

  // Unsupported policy
  attr.sched_policy = SCHED_DEADLINE;
  EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EINVAL));
}

TEST(SchedAttrTest, StructSizeE2BIG) {
  // Get the kernel size of the struct
  struct sched_attr fetch_attr = {
      .size = 1,
  };
  EXPECT_THAT(sched_setattr(0, &fetch_attr, 0), SyscallFailsWithErrno(E2BIG));
  EXPECT_GT(fetch_attr.size, 0);

  // Simulate a "newer" version of the struct.
  // The extra bytes are initialized non-zero
  uint32_t usize = fetch_attr.size + sizeof(struct sched_attr);
  char* buf = new char[usize];
  auto cleanup = Cleanup([&buf] { delete[] buf; });
  memset(buf, 50, usize);
  struct sched_attr* attr = (struct sched_attr*)buf;
  *attr = {
      .size = usize,
  };

  EXPECT_THAT(sched_setattr(0, attr, 0), SyscallFailsWithErrno(E2BIG));
  // The kernel should again specify the real size
  EXPECT_EQ(attr->size, fetch_attr.size);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
