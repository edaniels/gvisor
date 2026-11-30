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
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/rlimit_util.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

ABSL_FLAG(bool, sched_test_exec_child, false,
          "Exit with the status of ExecChildStatus instead of running tests, "
          "as the image that SchedSetschedulerTest.ExecKeepsResetOnFork "
          "executes.");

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

int sched_setattr(pid_t pid, struct sched_attr* attr, unsigned int flags) {
  return syscall(SYS_sched_setattr, pid, attr, flags);
}

int sched_getattr(pid_t pid, struct sched_attr* attr, unsigned int size,
                  unsigned int flags) {
  return syscall(SYS_sched_getattr, pid, attr, size, flags);
}

PosixErrorOr<Cleanup> schedulerCleanup() {
  struct sched_attr old = {};
  int ret = sched_getattr(0, &old, sizeof(old), 0);
  if (ret < 0) {
    return PosixError(errno, "ioprio_get() failed");
  }

  return Cleanup([old]() mutable { sched_setattr(0, &old, 0); });
}

// SchedulerState is the policy, flags and priority that sched_getattr(2)
// reports for a thread.
struct SchedulerState {
  uint32_t policy;
  uint64_t flags;
  uint32_t priority;
};

// GetSchedulerState returns the scheduler state of pid.
PosixErrorOr<SchedulerState> GetSchedulerState(pid_t pid) {
  struct sched_attr attr = {};
  if (sched_getattr(pid, &attr, sizeof(attr), 0) < 0) {
    return PosixError(errno, "sched_getattr");
  }
  return SchedulerState{attr.sched_policy, attr.sched_flags,
                        attr.sched_priority};
}

// ExpectSchedulerState checks that sched_getscheduler(2), sched_getparam(2)
// and sched_getattr(2) report state for pid.
void ExpectSchedulerState(pid_t pid, const SchedulerState& state) {
  int policy = state.policy;
  if (state.flags & SCHED_FLAG_RESET_ON_FORK) {
    policy |= SCHED_RESET_ON_FORK;
  }
  EXPECT_THAT(sched_getscheduler(pid), SyscallSucceedsWithValue(policy));
  struct sched_param param = {};
  param.sched_priority = -1;
  EXPECT_THAT(sched_getparam(pid, &param), SyscallSucceeds());
  EXPECT_EQ(param.sched_priority, static_cast<int>(state.priority));
  struct sched_attr attr = {};
  EXPECT_THAT(sched_getattr(pid, &attr, sizeof(attr), 0), SyscallSucceeds());
  EXPECT_EQ(attr.sched_policy, state.policy);
  EXPECT_EQ(attr.sched_flags, state.flags);
  EXPECT_EQ(attr.sched_priority, state.priority);
}

// SetPolicyWithSetscheduler gives pid the given policy at priority 0 with
// sched_setscheduler(2) and returns its result.
int SetPolicyWithSetscheduler(pid_t pid, int policy) {
  struct sched_param param = {};
  return sched_setscheduler(pid, policy, &param);
}

// SetPolicyWithSetattr gives pid the given policy and keeps its nice value
// with sched_setattr(2), and returns its result.
int SetPolicyWithSetattr(pid_t pid, int policy) {
  struct sched_attr attr = {};
  if (sched_getattr(pid, &attr, sizeof(attr), 0) < 0) {
    return -1;
  }
  struct sched_attr set = {};
  set.size = sizeof(set);
  set.sched_policy = policy;
  set.sched_nice = attr.sched_nice;
  return sched_setattr(pid, &set, 0);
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

TEST(SchedSetschedulerTest, BasicSetGet) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(schedulerCleanup());

  struct sched_param param = {};
  EXPECT_THAT(sched_setscheduler(0, SCHED_BATCH, &param), SyscallSucceeds());

  int policy = sched_getscheduler(0);
  EXPECT_THAT(policy, SyscallSucceeds());
  EXPECT_EQ(policy, SCHED_BATCH);
}

// sched_setscheduler(2) fails with EINVAL for a null param and with EFAULT for
// an unreadable one, before it looks up the target thread.
TEST(SchedSetschedulerTest, BadParam) {
  struct {
    pid_t pid;
    uintptr_t param;
    int expected_errno;
  } const cases[] = {
      {0, 0, EINVAL},
      {0, 1, EFAULT},
      {kImpossiblePID, 0, EINVAL},
      {kImpossiblePID, 1, EFAULT},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(absl::StrCat("pid=", c.pid, " param=", c.param));
    EXPECT_THAT(syscall(SYS_sched_setscheduler, c.pid, SCHED_OTHER, c.param),
                SyscallFailsWithErrno(c.expected_errno));
  }
}

// Without CAP_SYS_NICE and with an RLIMIT_RTPRIO of 0, Linux refuses to set a
// real-time policy with EPERM.
TEST(SchedSetschedulerTest, RealtimeWithoutPrivilegeReturnsEPERM) {
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));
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
  ExpectSchedulerState(0, before);
}

// Real-time policies take a priority from 1 to 99.
TEST(SchedSetschedulerTest, RealtimeInvalidPriorityReturnsEINVAL) {
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));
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
  ExpectSchedulerState(0, before);
}

// SCHED_ISO, a policy number that Linux reserves and does not implement.
constexpr int kSchedIso = 4;

// SCHED_EXT, the policy of BPF schedulers in Linux 6.12 and later, which older
// libc headers do not define.
constexpr int kSchedExt = 7;

// Real-time policies take priorities from 1 to 99, the other policies only 0,
// and an unknown policy has no range. gVisor answers 0 for SCHED_EXT, as Linux
// 6.12 and later do, while older kernels fail with EINVAL.
TEST(SchedGetPriorityTest, Range) {
  struct {
    int policy;
    int min;
    int max;
    int expected_errno;
    bool gvisor_only;
  } const cases[] = {
      {SCHED_FIFO, 1, 99, 0, false},    {SCHED_RR, 1, 99, 0, false},
      {SCHED_OTHER, 0, 0, 0, false},    {SCHED_BATCH, 0, 0, 0, false},
      {SCHED_IDLE, 0, 0, 0, false},     {SCHED_DEADLINE, 0, 0, 0, false},
      {kSchedExt, 0, 0, 0, true},       {-1, 0, 0, EINVAL, false},
      {kSchedIso, 0, 0, EINVAL, false}, {8, 0, 0, EINVAL, false},
      {100, 0, 0, EINVAL, false},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(absl::StrCat("policy=", c.policy));
    if (c.gvisor_only && !IsRunningOnGvisor()) {
      continue;
    }
    if (c.expected_errno != 0) {
      EXPECT_THAT(sched_get_priority_min(c.policy),
                  SyscallFailsWithErrno(c.expected_errno));
      EXPECT_THAT(sched_get_priority_max(c.policy),
                  SyscallFailsWithErrno(c.expected_errno));
      continue;
    }
    EXPECT_THAT(sched_get_priority_min(c.policy),
                SyscallSucceedsWithValue(c.min));
    EXPECT_THAT(sched_get_priority_max(c.policy),
                SyscallSucceedsWithValue(c.max));
  }
}

// sched_setscheduler(2) and sched_setattr(2) fail with EINVAL for a policy
// that Linux does not know. gVisor also rejects SCHED_EXT, as a kernel built
// without CONFIG_SCHED_CLASS_EXT does.
TEST(SchedSetschedulerTest, InvalidPolicyReturnsEINVAL) {
  struct {
    const char* name;
    int (*set_policy)(pid_t pid, int policy);
    int policy;
    bool gvisor_only;
  } const cases[] = {
      {"setscheduler iso", SetPolicyWithSetscheduler, kSchedIso, false},
      {"setscheduler 8", SetPolicyWithSetscheduler, 8, false},
      {"setscheduler ext", SetPolicyWithSetscheduler, kSchedExt, true},
      {"setattr iso", SetPolicyWithSetattr, kSchedIso, false},
      {"setattr 8", SetPolicyWithSetattr, 8, false},
      {"setattr ext", SetPolicyWithSetattr, kSchedExt, true},
  };
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if (c.gvisor_only && !IsRunningOnGvisor()) {
      continue;
    }
    EXPECT_THAT(c.set_policy(0, c.policy), SyscallFailsWithErrno(EINVAL));
    ExpectSchedulerState(0, before);
  }
}

// sched_setattr(2) refuses real-time policies as sched_setscheduler(2) does,
// with or without SCHED_FLAG_RESET_ON_FORK.
TEST(SchedAttrTest, RealtimeWithoutPrivilegeReturnsEPERM) {
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));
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
  ExpectSchedulerState(0, before);
}

// A sched_setattr(2) flag that Linux does not define.
constexpr uint64_t kUnknownFlag = 0x80;

// SCHED_FLAG_SUGOV from kernel/sched/sched.h, which userspace headers do not
// define.
constexpr uint64_t kSugov = 0x10000000;

// sched_setattr(2) and sched_setscheduler(2) fail with EINVAL for a negative
// policy or for utilization clamp flags in a struct too small to hold the
// clamps before they look up the target thread.
TEST(SchedAttrTest, ArgumentErrorsBeforeTargetLookup) {
  struct {
    uint32_t size;
    uint32_t policy;
    uint64_t flags;
  } const cases[] = {
      {sizeof(struct sched_attr), 0x80000000, 0},
      {48, SCHED_OTHER, SCHED_FLAG_UTIL_CLAMP_MIN},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(absl::StrCat("size=", c.size, " policy=", c.policy,
                              " flags=", c.flags));
    struct sched_attr attr = {};
    attr.size = c.size;
    attr.sched_policy = c.policy;
    attr.sched_flags = c.flags;
    EXPECT_THAT(sched_setattr(kImpossiblePID, &attr, 0),
                SyscallFailsWithErrno(EINVAL));
  }

  struct sched_param param = {};
  EXPECT_THAT(syscall(SYS_sched_setscheduler, kImpossiblePID, -1, &param),
              SyscallFailsWithErrno(EINVAL));
}

// sched_setattr(2) refuses a real-time policy with EPERM for every flag that
// Linux accepts before its permission check, and with EINVAL for an unknown
// flag and for SCHED_FLAG_KEEP_POLICY, which keeps the thread's normal policy.
TEST(SchedAttrTest, RealtimeFlags) {
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));
  AutoCapability cap(CAP_SYS_NICE, false);
  auto rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_RTPRIO, 0));

  struct {
    uint64_t flags;
    int expected_errno;
  } const cases[] = {
      {SCHED_FLAG_RESET_ON_FORK, EPERM},
      {SCHED_FLAG_RECLAIM, EPERM},
      {SCHED_FLAG_DL_OVERRUN, EPERM},
      {SCHED_FLAG_KEEP_PARAMS, EPERM},
      {SCHED_FLAG_UTIL_CLAMP_MIN, EPERM},
      {SCHED_FLAG_UTIL_CLAMP_MAX, EPERM},
      {kSugov, EPERM},
      {SCHED_FLAG_KEEP_POLICY, EINVAL},
      {kUnknownFlag, EINVAL},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(absl::StrCat("flags=", c.flags));

    struct sched_attr attr = {};
    attr.size = sizeof(attr);
    attr.sched_policy = SCHED_FIFO;
    attr.sched_priority = 1;
    attr.sched_flags = c.flags;
    EXPECT_THAT(sched_setattr(0, &attr, 0),
                SyscallFailsWithErrno(c.expected_errno));
  }
  ExpectSchedulerState(0, before);
}

constexpr uint64_t kMsec = 1000 * 1000;

// The shortest SCHED_DEADLINE runtime in nanoseconds that Linux accepts.
constexpr uint64_t kMinDeadlineRuntime = 1 << 10;

// DeadlinePeriodBounds holds the shortest and longest SCHED_DEADLINE periods
// in nanoseconds that sched_setattr(2) accepts.
struct DeadlinePeriodBounds {
  uint64_t min;
  uint64_t max;
};

// The defaults of kernel.sched_deadline_period_min_us and
// kernel.sched_deadline_period_max_us, which gVisor always uses.
constexpr DeadlinePeriodBounds kDefaultDeadlinePeriodBounds = {
    100 * 1000, (uint64_t{1} << 22) * 1000};

// ReadUsecSysctl returns in nanoseconds the value of the sysctl file at path,
// which holds microseconds. It returns EINVAL if the file does not hold a
// number.
PosixErrorOr<uint64_t> ReadUsecSysctl(absl::string_view path) {
  ASSIGN_OR_RETURN_ERRNO(std::string contents, GetContents(path));
  uint64_t usec;
  if (!absl::SimpleAtoi(contents, &usec)) {
    return PosixError(EINVAL, absl::StrCat(path, " holds ", contents));
  }
  return usec * 1000;
}

// ReadDeadlinePeriodBounds returns the bounds that Linux applies now, from
// kernel.sched_deadline_period_min_us and kernel.sched_deadline_period_max_us.
// It returns no bounds on Linux before 5.9, which has neither these sysctls
// nor bounds on the period.
PosixErrorOr<std::optional<DeadlinePeriodBounds>> ReadDeadlinePeriodBounds() {
  PosixErrorOr<uint64_t> min =
      ReadUsecSysctl("/proc/sys/kernel/sched_deadline_period_min_us");
  if (!min.ok() && min.error().errno_value() == ENOENT) {
    return std::optional<DeadlinePeriodBounds>();
  }
  RETURN_IF_ERRNO(min);
  ASSIGN_OR_RETURN_ERRNO(
      uint64_t max,
      ReadUsecSysctl("/proc/sys/kernel/sched_deadline_period_max_us"));
  return std::optional<DeadlinePeriodBounds>(
      DeadlinePeriodBounds{min.ValueOrDie(), max});
}

// GetDeadlinePeriodBounds returns the bounds that sched_setattr(2) applies,
// which are the defaults on gVisor.
PosixErrorOr<std::optional<DeadlinePeriodBounds>> GetDeadlinePeriodBounds() {
  if (IsRunningOnGvisor()) {
    return std::optional<DeadlinePeriodBounds>(kDefaultDeadlinePeriodBounds);
  }
  return ReadDeadlinePeriodBounds();
}

// IsPeriodWithinBounds returns whether bounds allow the SCHED_DEADLINE period
// of attr, which is its deadline when its period is 0.
bool IsPeriodWithinBounds(const std::optional<DeadlinePeriodBounds>& bounds,
                          const struct sched_attr& attr) {
  if (!bounds.has_value()) {
    return true;
  }
  uint64_t period =
      attr.sched_period != 0 ? attr.sched_period : attr.sched_deadline;
  return period >= bounds->min && period <= bounds->max;
}

// Without CAP_SYS_NICE, sched_setattr(2) refuses SCHED_DEADLINE with EPERM
// for valid parameters, also with the utilization clamp flags and
// SCHED_FLAG_SUGOV, which Linux rejects only after its permission check, and
// with EINVAL for invalid parameters.
TEST(SchedAttrTest, DeadlineWithoutPrivilege) {
  const std::optional<DeadlinePeriodBounds> bounds =
      ASSERT_NO_ERRNO_AND_VALUE(GetDeadlinePeriodBounds());
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));
  AutoCapability cap(CAP_SYS_NICE, false);

  struct DeadlineCase {
    const char* name;
    struct sched_attr attr;
    int expected_errno;
    // Whether the case is valid only when its period is within the bounds.
    bool needs_period_within_bounds;
  };
  std::vector<DeadlineCase> cases = {
      {"valid",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec,
        .sched_period = 100 * kMsec},
       EPERM,
       true},
      {"valid without period",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec},
       EPERM,
       true},
      {"reclaim",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_RECLAIM,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec},
       EPERM,
       true},
      {"dl overrun",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_DL_OVERRUN,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec},
       EPERM,
       true},
      {"reset on fork",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_RESET_ON_FORK,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec},
       EPERM,
       true},
      {"util clamp min",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_UTIL_CLAMP_MIN,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec},
       EPERM,
       true},
      {"util clamp max",
       {.sched_policy = SCHED_DEADLINE,
        .sched_flags = SCHED_FLAG_UTIL_CLAMP_MAX,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec,
        .sched_util_max = 1024},
       EPERM,
       true},
      {"sugov",
       {.sched_policy = SCHED_DEADLINE, .sched_flags = kSugov},
       EPERM,
       false},
      {"shortest runtime",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntime,
        .sched_deadline = 10 * kMsec},
       EPERM,
       true},
      {"runtime below shortest",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = kMinDeadlineRuntime - 1,
        .sched_deadline = 10 * kMsec},
       EINVAL,
       false},
      {"zero deadline",
       {.sched_policy = SCHED_DEADLINE, .sched_runtime = 10 * kMsec},
       EINVAL,
       false},
      {"runtime above deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = 40 * kMsec,
        .sched_deadline = 30 * kMsec},
       EINVAL,
       false},
      {"priority 1",
       {.sched_policy = SCHED_DEADLINE,
        .sched_priority = 1,
        .sched_runtime = 10 * kMsec,
        .sched_deadline = 30 * kMsec},
       EINVAL,
       false},
  };
  if (bounds.has_value()) {
    cases.push_back({"shortest period",
                     {.sched_policy = SCHED_DEADLINE,
                      .sched_runtime = kMinDeadlineRuntime,
                      .sched_deadline = bounds->min},
                     EPERM,
                     false});
    cases.push_back({"period below shortest",
                     {.sched_policy = SCHED_DEADLINE,
                      .sched_runtime = kMinDeadlineRuntime,
                      .sched_deadline = bounds->min - 1},
                     EINVAL,
                     false});
    cases.push_back({"longest period",
                     {.sched_policy = SCHED_DEADLINE,
                      .sched_runtime = kMinDeadlineRuntime,
                      .sched_deadline = kMinDeadlineRuntime,
                      .sched_period = bounds->max},
                     EPERM,
                     false});
    cases.push_back({"period above longest",
                     {.sched_policy = SCHED_DEADLINE,
                      .sched_runtime = kMinDeadlineRuntime,
                      .sched_deadline = kMinDeadlineRuntime,
                      .sched_period = bounds->max + 1},
                     EINVAL,
                     false});
  }
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if (c.needs_period_within_bounds && !IsPeriodWithinBounds(bounds, c.attr)) {
      continue;
    }
    struct sched_attr attr = c.attr;
    attr.size = sizeof(attr);
    EXPECT_THAT(sched_setattr(0, &attr, 0),
                SyscallFailsWithErrno(c.expected_errno));
  }
  ExpectSchedulerState(0, before);
}

constexpr int kUnprivilegedUid = 12345;

// OtherUidChild is a child process that runs as another UID until
// ReleaseOtherUidChild lets it exit.
struct OtherUidChild {
  pid_t pid;
  int release_fd;
};

// ForkOtherUidChild forks a child that switches its real UID to ruid and its
// effective and saved UIDs to euid and blocks, and returns it once it runs as
// them.
PosixErrorOr<OtherUidChild> ForkOtherUidChild(int ruid, int euid) {
  int child_ready[2];
  if (pipe(child_ready) < 0) {
    return PosixError(errno, "pipe");
  }
  int child_release[2];
  if (pipe(child_release) < 0) {
    int err = errno;
    close(child_ready[0]);
    close(child_ready[1]);
    return PosixError(err, "pipe");
  }

  pid_t pid = fork();
  if (pid == 0) {
    close(child_ready[0]);
    close(child_release[1]);
    TEST_PCHECK(setresuid(ruid, euid, euid) == 0);
    char ready = 'r';
    TEST_PCHECK(write(child_ready[1], &ready, 1) == 1);
    char release;
    TEST_PCHECK(read(child_release[0], &release, 1) == 0);
    _exit(0);
  }
  int fork_errno = errno;
  close(child_ready[1]);
  close(child_release[0]);
  if (pid < 0) {
    close(child_ready[0]);
    close(child_release[1]);
    return PosixError(fork_errno, "fork");
  }

  OtherUidChild child = {pid, child_release[1]};
  char ready;
  int n = RetryEINTR(read)(child_ready[0], &ready, 1);
  int read_errno = errno;
  close(child_ready[0]);
  if (n != 1) {
    close(child.release_fd);
    RetryEINTR(waitpid)(pid, nullptr, 0);
    return PosixError(n < 0 ? read_errno : EIO, "child did not switch UID");
  }
  return child;
}

// ReleaseOtherUidChild lets child exit, reaps it and returns its wait status.
PosixErrorOr<int> ReleaseOtherUidChild(const OtherUidChild& child) {
  close(child.release_fd);
  int status;
  if (RetryEINTR(waitpid)(child.pid, &status, 0) != child.pid) {
    return PosixError(errno, "waitpid");
  }
  return status;
}

// ReapOnExit returns a Cleanup that releases child and expects it to exit 0.
Cleanup ReapOnExit(const OtherUidChild& child) {
  return Cleanup([child] {
    EXPECT_THAT(ReleaseOtherUidChild(child), IsPosixErrorOkAndHolds(0));
  });
}

// On a thread owned by another UID, sched_setattr(2) fails with EINVAL for an
// argument that Linux rejects before its permission check, and with EPERM
// for every other request, including flags, fields and policies that gVisor
// does not implement.
TEST(SchedAttrTest, OtherUidChecksArgumentsBeforeOwnership) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));
  const std::optional<DeadlinePeriodBounds> bounds =
      ASSERT_NO_ERRNO_AND_VALUE(GetDeadlinePeriodBounds());

  OtherUidChild child = ASSERT_NO_ERRNO_AND_VALUE(
      ForkOtherUidChild(kUnprivilegedUid, kUnprivilegedUid));
  Cleanup reap = ReapOnExit(child);
  const SchedulerState before =
      ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(child.pid));
  AutoCapability cap(CAP_SYS_NICE, false);

  struct SetattrCase {
    const char* name;
    struct sched_attr attr;
    int expected_errno;
  };
  std::vector<SetattrCase> cases = {
      {"fifo priority 0", {.sched_policy = SCHED_FIFO}, EINVAL},
      {"fifo priority 100",
       {.sched_policy = SCHED_FIFO, .sched_priority = 100},
       EINVAL},
      {"rr priority 0", {.sched_policy = SCHED_RR}, EINVAL},
      {"rr priority 100",
       {.sched_policy = SCHED_RR, .sched_priority = 100},
       EINVAL},
      {"other priority 1",
       {.sched_policy = SCHED_OTHER, .sched_priority = 1},
       EINVAL},
      {"iso", {.sched_policy = kSchedIso}, EINVAL},
      {"other unknown flag",
       {.sched_policy = SCHED_OTHER, .sched_flags = kUnknownFlag},
       EINVAL},
      {"fifo unknown flag",
       {.sched_policy = SCHED_FIFO,
        .sched_flags = kUnknownFlag,
        .sched_priority = 1},
       EINVAL},
      {"keep policy priority 1",
       {.sched_policy = SCHED_FIFO,
        .sched_flags = SCHED_FLAG_KEEP_POLICY,
        .sched_priority = 1},
       EINVAL},
      {"deadline zero deadline", {.sched_policy = SCHED_DEADLINE}, EINVAL},
      {"deadline runtime below 1024ns",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = 1023,
        .sched_deadline = 10 * kMsec},
       EINVAL},
      {"deadline runtime above deadline",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = 20 * kMsec,
        .sched_deadline = 10 * kMsec},
       EINVAL},
      {"deadline above period",
       {.sched_policy = SCHED_DEADLINE,
        .sched_runtime = 1 * kMsec,
        .sched_deadline = 20 * kMsec,
        .sched_period = 10 * kMsec},
       EINVAL},
      {"fifo priority 1",
       {.sched_policy = SCHED_FIFO, .sched_priority = 1},
       EPERM},
      {"rr priority 99",
       {.sched_policy = SCHED_RR, .sched_priority = 99},
       EPERM},
      {"fifo sugov",
       {.sched_policy = SCHED_FIFO, .sched_flags = kSugov, .sched_priority = 1},
       EPERM},
      {"other", {.sched_policy = SCHED_OTHER}, EPERM},
      {"batch", {.sched_policy = SCHED_BATCH}, EPERM},
      {"idle", {.sched_policy = SCHED_IDLE}, EPERM},
      {"other nice -20",
       {.sched_policy = SCHED_OTHER, .sched_nice = -20},
       EPERM},
      {"other reset on fork",
       {.sched_policy = SCHED_OTHER, .sched_flags = SCHED_FLAG_RESET_ON_FORK},
       EPERM},
      {"other reclaim",
       {.sched_policy = SCHED_OTHER, .sched_flags = SCHED_FLAG_RECLAIM},
       EPERM},
      {"other dl overrun",
       {.sched_policy = SCHED_OTHER, .sched_flags = SCHED_FLAG_DL_OVERRUN},
       EPERM},
      {"other keep params",
       {.sched_policy = SCHED_OTHER, .sched_flags = SCHED_FLAG_KEEP_PARAMS},
       EPERM},
      {"keep policy ignores policy",
       {.sched_policy = kSchedIso, .sched_flags = SCHED_FLAG_KEEP_POLICY},
       EPERM},
      {"other util clamp min",
       {.sched_policy = SCHED_OTHER, .sched_flags = SCHED_FLAG_UTIL_CLAMP_MIN},
       EPERM},
      {"other util clamp max",
       {.sched_policy = SCHED_OTHER,
        .sched_flags = SCHED_FLAG_UTIL_CLAMP_MAX,
        .sched_util_max = 1024},
       EPERM},
      {"other sugov",
       {.sched_policy = SCHED_OTHER, .sched_flags = kSugov},
       EPERM},
      {"other runtime",
       {.sched_policy = SCHED_OTHER, .sched_runtime = 1 * kMsec},
       EPERM},
      {"other utilization without flags",
       {.sched_policy = SCHED_OTHER, .sched_util_min = 5},
       EPERM},
      {"deadline sugov",
       {.sched_policy = SCHED_DEADLINE, .sched_flags = kSugov},
       EPERM},
  };
  const struct sched_attr valid_deadline = {.sched_policy = SCHED_DEADLINE,
                                            .sched_runtime = 10 * kMsec,
                                            .sched_deadline = 30 * kMsec,
                                            .sched_period = 100 * kMsec};
  if (IsPeriodWithinBounds(bounds, valid_deadline)) {
    cases.push_back({"deadline", valid_deadline, EPERM});
  }
  if (bounds.has_value()) {
    cases.push_back({"deadline period below minimum",
                     {.sched_policy = SCHED_DEADLINE,
                      .sched_runtime = kMinDeadlineRuntime,
                      .sched_deadline = bounds->min - 1},
                     EINVAL});
    cases.push_back({"deadline period above maximum",
                     {.sched_policy = SCHED_DEADLINE,
                      .sched_runtime = kMinDeadlineRuntime,
                      .sched_deadline = kMinDeadlineRuntime,
                      .sched_period = bounds->max + 1},
                     EINVAL});
  }
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    struct sched_attr attr = c.attr;
    attr.size = sizeof(attr);
    EXPECT_THAT(sched_setattr(child.pid, &attr, 0),
                SyscallFailsWithErrno(c.expected_errno));
    ExpectSchedulerState(child.pid, before);
  }
}

// On a thread owned by another UID, sched_setscheduler(2) fails with EINVAL
// for a policy or priority that Linux rejects before its permission check,
// and with EPERM for every other request, including SCHED_RESET_ON_FORK.
TEST(SchedSetschedulerTest, OtherUidChecksArgumentsBeforeOwnership) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));

  OtherUidChild child = ASSERT_NO_ERRNO_AND_VALUE(
      ForkOtherUidChild(kUnprivilegedUid, kUnprivilegedUid));
  Cleanup reap = ReapOnExit(child);
  const SchedulerState before =
      ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(child.pid));
  AutoCapability cap(CAP_SYS_NICE, false);

  struct {
    int policy;
    int priority;
    int expected_errno;
  } const cases[] = {
      {SCHED_FIFO, 0, EINVAL},
      {SCHED_FIFO, 100, EINVAL},
      {SCHED_RR, 0, EINVAL},
      {SCHED_RR, 100, EINVAL},
      {SCHED_FIFO, -1, EINVAL},
      {SCHED_OTHER, 1, EINVAL},
      {SCHED_OTHER, -1, EINVAL},
      {SCHED_DEADLINE, 0, EINVAL},
      {kSchedIso, 0, EINVAL},
      {SCHED_OTHER | SCHED_RESET_ON_FORK, 1, EINVAL},
      {SCHED_FIFO, 1, EPERM},
      {SCHED_RR, 99, EPERM},
      {SCHED_FIFO | SCHED_RESET_ON_FORK, 1, EPERM},
      {SCHED_OTHER, 0, EPERM},
      {SCHED_BATCH, 0, EPERM},
      {SCHED_IDLE, 0, EPERM},
      {SCHED_OTHER | SCHED_RESET_ON_FORK, 0, EPERM},
      {SCHED_RESET_ON_FORK | SCHED_BATCH, 0, EPERM},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(absl::StrCat("policy=", c.policy, " priority=", c.priority));

    struct sched_param param = {};
    param.sched_priority = c.priority;
    EXPECT_THAT(sched_setscheduler(child.pid, c.policy, &param),
                SyscallFailsWithErrno(c.expected_errno));
    ExpectSchedulerState(child.pid, before);
  }
}

// With CAP_SYS_NICE in the initial user namespace, a caller may change the
// policy of a thread owned by another UID.
TEST(SchedSetschedulerTest, OtherUidWithCapSysNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));

  OtherUidChild child = ASSERT_NO_ERRNO_AND_VALUE(
      ForkOtherUidChild(kUnprivilegedUid, kUnprivilegedUid));
  Cleanup reap = ReapOnExit(child);

  struct {
    const char* name;
    int (*set_policy)(pid_t pid, int policy);
    int policy;
  } const cases[] = {
      {"setscheduler batch", SetPolicyWithSetscheduler, SCHED_BATCH},
      {"setscheduler other", SetPolicyWithSetscheduler, SCHED_OTHER},
      {"setattr idle", SetPolicyWithSetattr, SCHED_IDLE},
      {"setattr other", SetPolicyWithSetattr, SCHED_OTHER},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_THAT(c.set_policy(child.pid, c.policy), SyscallSucceeds());
    EXPECT_THAT(sched_getscheduler(child.pid),
                SyscallSucceedsWithValue(c.policy));
  }
}

constexpr int kSecondUid = 12346;
constexpr int kThirdUid = 12347;

// Without CAP_SYS_NICE, a caller may change the policy of a thread whose real
// or effective UID is the caller's effective UID, whatever the caller's real
// UID, as check_same_owner() in Linux's kernel/sched/syscalls.c decides.
TEST(SchedSetschedulerTest, CallerEffectiveUidOwnsTarget) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  const int uids[] = {kUnprivilegedUid, kSecondUid, kThirdUid};
  for (int uid : uids) {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/uid_map", uid)));
  }

  // The target's real UID is kUnprivilegedUid and its effective UID is
  // kSecondUid.
  struct {
    const char* name;
    int caller_ruid;
    int caller_euid;
    int expected_errno;
  } const cases[] = {
      {"caller euid is target ruid", kThirdUid, kUnprivilegedUid, 0},
      {"caller euid is target euid", kThirdUid, kSecondUid, 0},
      {"only caller ruid is target ruid", kUnprivilegedUid, kThirdUid, EPERM},
      {"only caller ruid is target euid", kSecondUid, kThirdUid, EPERM},
      {"no match", kThirdUid, kThirdUid, EPERM},
  };
  // Each call moves the target to SCHED_IDLE, which needs no privilege besides
  // ownership whatever the target's policy.
  struct {
    const char* name;
    int (*set_policy)(pid_t pid, int policy);
  } const calls[] = {
      {"setscheduler", SetPolicyWithSetscheduler},
      {"setattr", SetPolicyWithSetattr},
  };
  for (const auto& c : cases) {
    for (const auto& call : calls) {
      SCOPED_TRACE(absl::StrCat(c.name, ", ", call.name));
      const auto fn = [&c, &call] {
        OtherUidChild target = TEST_CHECK_NO_ERRNO_AND_VALUE(
            ForkOtherUidChild(kUnprivilegedUid, kSecondUid));
        const int before = sched_getscheduler(target.pid);
        TEST_PCHECK(before >= 0);
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));
        TEST_PCHECK(setresuid(c.caller_ruid, c.caller_euid, c.caller_euid) ==
                    0);
        if (c.expected_errno == 0) {
          TEST_PCHECK(call.set_policy(target.pid, SCHED_IDLE) == 0);
          TEST_CHECK(sched_getscheduler(target.pid) == SCHED_IDLE);
        } else {
          TEST_CHECK_ERRNO(call.set_policy(target.pid, SCHED_IDLE),
                           c.expected_errno);
          TEST_CHECK(sched_getscheduler(target.pid) == before);
        }
        TEST_CHECK(
            TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseOtherUidChild(target)) == 0);
      };
      EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
    }
  }
}

// WriteIDMap writes contents to the uid_map or gid_map file at path.
PosixError WriteIDMap(const std::string& path, absl::string_view contents) {
  int fd = open(path.c_str(), O_WRONLY);
  if (fd < 0) {
    return PosixError(errno, absl::StrCat("open ", path));
  }
  int n = write(fd, contents.data(), contents.size());
  int write_errno = errno;
  close(fd);
  if (n != static_cast<int>(contents.size())) {
    return PosixError(n < 0 ? write_errno : EIO, absl::StrCat("write ", path));
  }
  return NoError();
}

// ExpectCannotChangeOtherUid checks that the calling process, which has every
// capability in a user namespace that it created, cannot change the policy of
// a thread in that namespace that another UID owns. It must run in a forked
// process.
void ExpectCannotChangeOtherUid() {
  TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  OtherUidChild child = TEST_CHECK_NO_ERRNO_AND_VALUE(
      ForkOtherUidChild(kUnprivilegedUid, kUnprivilegedUid));
  const int before = sched_getscheduler(child.pid);
  TEST_PCHECK(before >= 0);

  struct {
    int (*set_policy)(pid_t pid, int policy);
  } const cases[] = {
      {SetPolicyWithSetscheduler},
      {SetPolicyWithSetattr},
  };
  for (const auto& c : cases) {
    TEST_CHECK_ERRNO(c.set_policy(child.pid, SCHED_BATCH), EPERM);
    TEST_CHECK(sched_getscheduler(child.pid) == before);
  }
  TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseOtherUidChild(child)) == 0);
}

// CAP_SYS_NICE in a user namespace other than the initial one does not let a
// caller change the policy of a thread owned by another UID, even a thread in
// that namespace, because Linux checks it with capable().
TEST(SchedSetschedulerTest, NestedUserNamespaceCannotChangeOtherUid) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));

  int unshared[2];
  ASSERT_THAT(pipe(unshared), SyscallSucceeds());
  int mapped[2];
  ASSERT_THAT(pipe(mapped), SyscallSucceeds());

  pid_t pid = fork();
  if (pid == 0) {
    close(unshared[0]);
    close(mapped[1]);
    TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
    char c = 'u';
    TEST_PCHECK(write(unshared[1], &c, 1) == 1);
    TEST_PCHECK(read(mapped[0], &c, 1) == 1);
    ExpectCannotChangeOtherUid();
    _exit(0);
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  close(unshared[1]);
  close(mapped[0]);
  // Closing mapped[1] before the map is written makes the child exit.
  auto reap = Cleanup([&] {
    close(unshared[0]);
    close(mapped[1]);
    int status;
    EXPECT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
                SyscallSucceedsWithValue(pid));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
        << "status = " << status;
  });

  char c;
  ASSERT_THAT(RetryEINTR(read)(unshared[0], &c, 1),
              SyscallSucceedsWithValue(1));
  // Map only kUnprivilegedUid, to itself, so that the test runs without
  // CAP_SETFCAP, which Linux and gVisor require to map the parent's UID 0.
  // The child keeps every capability in the namespace without a mapped UID.
  ASSERT_NO_ERRNO(WriteIDMap(
      absl::StrCat("/proc/", pid, "/uid_map"),
      absl::StrCat(kUnprivilegedUid, " ", kUnprivilegedUid, " 1\n")));
  ASSERT_THAT(write(mapped[1], &c, 1), SyscallSucceedsWithValue(1));
}

// DropCapSysNice drops CAP_SYS_NICE from the calling process.
void DropCapSysNice() {
  TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));
}

// SetSelfWithSetattr gives the calling thread the given policy, flags and nice
// value with sched_setattr(2), and returns its result.
int SetSelfWithSetattr(int policy, uint64_t flags, int nice) {
  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = policy;
  attr.sched_flags = flags;
  attr.sched_nice = nice;
  return sched_setattr(0, &attr, 0);
}

// SetSelfWithSetscheduler gives the calling thread the given policy with
// sched_setscheduler(2), ignores flags and nice, and returns its result.
int SetSelfWithSetscheduler(int policy, uint64_t /*flags*/, int /*nice*/) {
  return SetPolicyWithSetscheduler(0, policy);
}

// NiceLimitCase is a request to change the calling thread's scheduling from a
// starting policy and nice value under an RLIMIT_NICE, and what Linux answers.
struct NiceLimitCase {
  const char* name;
  int start_policy;
  int start_nice;
  rlim_t rlimit_nice_cur;
  rlim_t rlimit_nice_max;
  bool keep_cap_sys_nice;
  int (*set)(int policy, uint64_t flags, int nice);
  int policy;
  uint64_t flags;
  int nice;
  int expected_errno;
  int expected_policy;
  int expected_nice;
};

// CanLeaveIdle returns whether the calling thread can give itself a policy
// other than SCHED_IDLE, which it cannot when it has SCHED_IDLE, lacks
// CAP_SYS_NICE in the initial user namespace, and its RLIMIT_NICE does not
// allow its nice value.
PosixErrorOr<bool> CanLeaveIdle() {
  struct sched_attr current = {};
  if (sched_getattr(0, &current, sizeof(current), 0) < 0) {
    return PosixError(errno, "sched_getattr");
  }
  if (current.sched_policy != SCHED_IDLE) {
    return true;
  }
  ASSIGN_OR_RETURN_ERRNO(bool initial, InInitialUserNamespace());
  ASSIGN_OR_RETURN_ERRNO(bool have_sys_nice, HaveCapability(CAP_SYS_NICE));
  if (have_sys_nice && initial) {
    return true;
  }
  struct rlimit limit;
  if (getrlimit(RLIMIT_NICE, &limit) < 0) {
    return PosixError(errno, "getrlimit");
  }
  return static_cast<rlim_t>(20 - current.sched_nice) <= limit.rlim_cur;
}

// CanRunNiceLimitCase returns whether this process can set up c, which needs
// CAP_SYS_RESOURCE in the initial user namespace to raise the hard
// RLIMIT_NICE, CAP_SYS_NICE there to keep it or to start below the current
// nice value, and CanLeaveIdle.
PosixErrorOr<bool> CanRunNiceLimitCase(const NiceLimitCase& c) {
  ASSIGN_OR_RETURN_ERRNO(bool can_leave_idle, CanLeaveIdle());
  if (!can_leave_idle) {
    return false;
  }
  struct rlimit limit;
  if (getrlimit(RLIMIT_NICE, &limit) < 0) {
    return PosixError(errno, "getrlimit");
  }
  struct sched_attr current = {};
  if (sched_getattr(0, &current, sizeof(current), 0) < 0) {
    return PosixError(errno, "sched_getattr");
  }
  ASSIGN_OR_RETURN_ERRNO(bool initial, InInitialUserNamespace());
  ASSIGN_OR_RETURN_ERRNO(bool have_sys_nice, HaveCapability(CAP_SYS_NICE));
  if (c.rlimit_nice_max > limit.rlim_max) {
    ASSIGN_OR_RETURN_ERRNO(bool have_sys_resource,
                           HaveCapability(CAP_SYS_RESOURCE));
    if (!have_sys_resource || !initial) {
      return false;
    }
  }
  if (c.start_nice < current.sched_nice && !(have_sys_nice && initial)) {
    return false;
  }
  if (c.keep_cap_sys_nice) {
    return have_sys_nice && initial;
  }
  return true;
}

// CheckNiceLimitCase runs c in a forked process and checks that the request
// fails with c's errno or succeeds, and that the thread ends with c's
// expected policy and nice value.
void CheckNiceLimitCase(const NiceLimitCase& c) {
  const auto fn = [&c] {
    TEST_PCHECK(SetSelfWithSetattr(SCHED_OTHER, 0, c.start_nice) == 0);
    TEST_PCHECK(SetSelfWithSetattr(c.start_policy, 0, c.start_nice) == 0);
    if (!c.keep_cap_sys_nice) {
      DropCapSysNice();
    }
    struct rlimit limit = {c.rlimit_nice_cur, c.rlimit_nice_max};
    TEST_PCHECK(setrlimit(RLIMIT_NICE, &limit) == 0);

    if (c.expected_errno == 0) {
      TEST_PCHECK(c.set(c.policy, c.flags, c.nice) == 0);
    } else {
      TEST_CHECK_ERRNO(c.set(c.policy, c.flags, c.nice), c.expected_errno);
    }
    TEST_CHECK(sched_getscheduler(0) == c.expected_policy);
    struct sched_attr got = {};
    TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
    TEST_CHECK(got.sched_nice == c.expected_nice);
  };
  EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
}

// Without CAP_SYS_NICE, sched_setattr(2) lowers the nice value of a thread
// with SCHED_OTHER or SCHED_BATCH only as far as the soft RLIMIT_NICE of the
// thread allows. RLIMIT_NICE bounds 20 minus the nice value, after Linux
// clamps the nice value to [-20, 19].
TEST(SchedAttrTest, LoweringNiceRequiresRlimitNice) {
  NiceLimitCase const cases[] = {
      {"other", SCHED_OTHER, 10, 0, 0, false, SetSelfWithSetattr, SCHED_OTHER,
       0, 5, EPERM, SCHED_OTHER, 10},
      {"batch", SCHED_BATCH, 10, 0, 0, false, SetSelfWithSetattr, SCHED_BATCH,
       0, 5, EPERM, SCHED_BATCH, 10},
      {"other to batch", SCHED_OTHER, 10, 0, 0, false, SetSelfWithSetattr,
       SCHED_BATCH, 0, 5, EPERM, SCHED_OTHER, 10},
      {"within rlimit", SCHED_OTHER, 10, 15, 15, false, SetSelfWithSetattr,
       SCHED_OTHER, 0, 5, 0, SCHED_OTHER, 5},
      {"beyond rlimit", SCHED_OTHER, 10, 14, 14, false, SetSelfWithSetattr,
       SCHED_OTHER, 0, 5, EPERM, SCHED_OTHER, 10},
      {"beyond soft rlimit within hard", SCHED_OTHER, 10, 0, 40, false,
       SetSelfWithSetattr, SCHED_OTHER, 0, 5, EPERM, SCHED_OTHER, 10},
      {"clamped to -20 within rlimit", SCHED_OTHER, 10, 40, 40, false,
       SetSelfWithSetattr, SCHED_OTHER, 0, -100, 0, SCHED_OTHER, -20},
      {"raise", SCHED_OTHER, 5, 0, 0, false, SetSelfWithSetattr, SCHED_OTHER, 0,
       10, 0, SCHED_OTHER, 10},
      {"idle does not use nice", SCHED_OTHER, 10, 0, 0, false,
       SetSelfWithSetattr, SCHED_IDLE, 0, -20, 0, SCHED_IDLE, 10},
      {"keep params keeps nice", SCHED_OTHER, 10, 0, 0, false,
       SetSelfWithSetattr, SCHED_OTHER, SCHED_FLAG_KEEP_PARAMS, -20, 0,
       SCHED_OTHER, 10},
      {"with CAP_SYS_NICE", SCHED_OTHER, 10, 0, 0, true, SetSelfWithSetattr,
       SCHED_OTHER, 0, 5, 0, SCHED_OTHER, 5},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if (!ASSERT_NO_ERRNO_AND_VALUE(CanRunNiceLimitCase(c))) {
      continue;
    }
    CheckNiceLimitCase(c);
  }
}

// Without CAP_SYS_NICE, a thread leaves SCHED_IDLE only if its soft
// RLIMIT_NICE allows its current nice value, whatever nice value it asks for.
TEST(SchedAttrTest, LeavingIdleRequiresRlimitNice) {
  NiceLimitCase const cases[] = {
      {"setattr other", SCHED_IDLE, 10, 0, 0, false, SetSelfWithSetattr,
       SCHED_OTHER, 0, 10, EPERM, SCHED_IDLE, 10},
      {"setattr batch", SCHED_IDLE, 10, 0, 0, false, SetSelfWithSetattr,
       SCHED_BATCH, 0, 10, EPERM, SCHED_IDLE, 10},
      {"setattr within rlimit", SCHED_IDLE, 10, 10, 10, false,
       SetSelfWithSetattr, SCHED_OTHER, 0, 10, 0, SCHED_OTHER, 10},
      {"setattr beyond rlimit", SCHED_IDLE, 10, 9, 9, false, SetSelfWithSetattr,
       SCHED_OTHER, 0, 10, EPERM, SCHED_IDLE, 10},
      {"setattr beyond soft rlimit within hard", SCHED_IDLE, 10, 5, 40, false,
       SetSelfWithSetattr, SCHED_OTHER, 0, 10, EPERM, SCHED_IDLE, 10},
      {"setattr raise to a nice value the rlimit allows", SCHED_IDLE, 10, 5, 5,
       false, SetSelfWithSetattr, SCHED_OTHER, 0, 15, EPERM, SCHED_IDLE, 10},
      {"setattr stays idle", SCHED_IDLE, 10, 0, 0, false, SetSelfWithSetattr,
       SCHED_IDLE, 0, 10, 0, SCHED_IDLE, 10},
      {"setattr keep policy", SCHED_IDLE, 10, 0, 0, false, SetSelfWithSetattr,
       SCHED_OTHER, SCHED_FLAG_KEEP_POLICY, 10, 0, SCHED_IDLE, 10},
      {"setscheduler other", SCHED_IDLE, 10, 0, 0, false,
       SetSelfWithSetscheduler, SCHED_OTHER, 0, 0, EPERM, SCHED_IDLE, 10},
      {"setscheduler within rlimit", SCHED_IDLE, 10, 10, 10, false,
       SetSelfWithSetscheduler, SCHED_OTHER, 0, 0, 0, SCHED_OTHER, 10},
      {"with CAP_SYS_NICE", SCHED_IDLE, 10, 0, 0, true, SetSelfWithSetattr,
       SCHED_OTHER, 0, 10, 0, SCHED_OTHER, 10},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if (!ASSERT_NO_ERRNO_AND_VALUE(CanRunNiceLimitCase(c))) {
      continue;
    }
    CheckNiceLimitCase(c);
  }
}

// SetBatchWithSetscheduler gives pid SCHED_BATCH with sched_setscheduler(2)
// and returns its result.
int SetBatchWithSetscheduler(pid_t pid) {
  return SetPolicyWithSetscheduler(pid, SCHED_BATCH);
}

// SetBatchWithSetattr gives pid SCHED_BATCH with sched_setattr(2) and returns
// its result.
int SetBatchWithSetattr(pid_t pid) {
  return SetPolicyWithSetattr(pid, SCHED_BATCH);
}

// SetBatchWithFlags asks sched_setattr(2) to give pid SCHED_BATCH with the
// given flags and pid's nice value, and returns its result.
int SetBatchWithFlags(pid_t pid, uint64_t flags) {
  struct sched_attr attr = {};
  if (sched_getattr(pid, &attr, sizeof(attr), 0) < 0) {
    return -1;
  }
  struct sched_attr set = {};
  set.size = sizeof(set);
  set.sched_policy = SCHED_BATCH;
  set.sched_flags = flags;
  set.sched_nice = attr.sched_nice;
  return sched_setattr(pid, &set, 0);
}

// SetBatchWithSugov asks sched_setattr(2) to give pid SCHED_BATCH with
// SCHED_FLAG_SUGOV, which only the kernel may set, and returns its result.
int SetBatchWithSugov(pid_t pid) { return SetBatchWithFlags(pid, kSugov); }

// SetBatchWithUtilClamp asks sched_setattr(2) to give pid SCHED_BATCH with
// SCHED_FLAG_UTIL_CLAMP_MIN, and returns its result.
int SetBatchWithUtilClamp(pid_t pid) {
  return SetBatchWithFlags(pid, SCHED_FLAG_UTIL_CLAMP_MIN);
}

// KeepAffinity sets the CPU affinity of pid to its current affinity with
// sched_setaffinity(2) and returns its result.
int KeepAffinity(pid_t pid) {
  cpu_set_t mask;
  if (sched_getaffinity(pid, sizeof(mask), &mask) < 0) {
    return -1;
  }
  return sched_setaffinity(pid, sizeof(mask), &mask);
}

constexpr uint64_t kCapSysNice = uint64_t{1} << CAP_SYS_NICE;
constexpr uint64_t kCapSysResource = uint64_t{1} << CAP_SYS_RESOURCE;

// sched_setscheduler(2), sched_setattr(2) and sched_setaffinity(2) change a
// same-UID process that holds a permitted capability the caller lacks only if
// the caller has CAP_SYS_NICE in the target's user namespace, as
// cap_safe_nice() in Linux's security/commoncap.c requires. sched_setattr(2)
// rejects SCHED_FLAG_SUGOV with EINVAL before that check, and the utilization
// clamp flags only after it.
TEST(SchedSetschedulerTest, MorePrivilegedTargetRequiresCapSysNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));

  struct {
    const char* name;
    int (*change)(pid_t pid);
    uint64_t caller_drops;
    uint64_t target_drops;
    int expected_errno;
  } const cases[] = {
      {"setscheduler, target has CAP_SYS_NICE", SetBatchWithSetscheduler,
       kCapSysNice, 0, EPERM},
      {"setscheduler, target dropped CAP_SYS_NICE too",
       SetBatchWithSetscheduler, kCapSysNice, kCapSysNice, 0},
      {"setscheduler, caller keeps CAP_SYS_NICE", SetBatchWithSetscheduler,
       kCapSysResource, 0, 0},
      {"setscheduler, target has CAP_SYS_RESOURCE", SetBatchWithSetscheduler,
       kCapSysNice | kCapSysResource, kCapSysNice, EPERM},
      {"setattr, target has CAP_SYS_NICE", SetBatchWithSetattr, kCapSysNice, 0,
       EPERM},
      {"setattr, target dropped CAP_SYS_NICE too", SetBatchWithSetattr,
       kCapSysNice, kCapSysNice, 0},
      {"setattr sugov, target has CAP_SYS_NICE", SetBatchWithSugov, kCapSysNice,
       0, EINVAL},
      {"setattr util clamp, target has CAP_SYS_NICE", SetBatchWithUtilClamp,
       kCapSysNice, 0, EPERM},
      {"setaffinity, target has CAP_SYS_NICE", KeepAffinity, kCapSysNice, 0,
       EPERM},
      {"setaffinity, target dropped CAP_SYS_NICE too", KeepAffinity,
       kCapSysNice, kCapSysNice, 0},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      // The target inherits SCHED_OTHER, which it leaves for SCHED_BATCH
      // without RLIMIT_NICE.
      TEST_PCHECK(SetPolicyWithSetscheduler(0, SCHED_OTHER) == 0);
      BlockedChild target =
          TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([&c] {
            TEST_CHECK_NO_ERRNO(DropPermittedCapabilities(c.target_drops));
          }));
      TEST_CHECK_NO_ERRNO(DropPermittedCapabilities(c.caller_drops));
      if (c.expected_errno == 0) {
        TEST_PCHECK(c.change(target.pid) == 0);
      } else {
        TEST_CHECK_ERRNO(c.change(target.pid), c.expected_errno);
      }
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) ==
                 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// NewUserNamespace is the process of a test that creates a user namespace.
enum class NewUserNamespace {
  // The caller creates it before it forks the target, so both are in it.
  kCallerAndTarget,
  // The target creates it, so the caller owns it from the parent namespace.
  kTarget,
};

// sched_setscheduler(2), sched_setattr(2) and sched_setaffinity(2) check the
// CAP_SYS_NICE that changing a more privileged process needs in the target's
// user namespace, where a caller in the parent namespace that owns it has
// every capability.
TEST(SchedSetschedulerTest,
     MorePrivilegedTargetNeedsCapSysNiceInTargetUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));

  struct {
    const char* name;
    int (*change)(pid_t pid);
    NewUserNamespace new_userns;
    uint64_t caller_drops;
  } const cases[] = {
      {"setscheduler, caller and target in a new namespace",
       SetBatchWithSetscheduler, NewUserNamespace::kCallerAndTarget,
       kCapSysResource},
      {"setscheduler, target in a namespace the caller owns",
       SetBatchWithSetscheduler, NewUserNamespace::kTarget, kCapSysNice},
      {"setattr, caller and target in a new namespace", SetBatchWithSetattr,
       NewUserNamespace::kCallerAndTarget, kCapSysResource},
      {"setattr, target in a namespace the caller owns", SetBatchWithSetattr,
       NewUserNamespace::kTarget, kCapSysNice},
      {"setaffinity, caller and target in a new namespace", KeepAffinity,
       NewUserNamespace::kCallerAndTarget, kCapSysResource},
      {"setaffinity, target in a namespace the caller owns", KeepAffinity,
       NewUserNamespace::kTarget, kCapSysNice},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      TEST_PCHECK(SetPolicyWithSetscheduler(0, SCHED_OTHER) == 0);
      if (c.new_userns == NewUserNamespace::kCallerAndTarget) {
        TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
      }
      BlockedChild target =
          TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([&c] {
            if (c.new_userns == NewUserNamespace::kTarget) {
              TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
            }
          }));
      TEST_CHECK_NO_ERRNO(DropPermittedCapabilities(c.caller_drops));
      TEST_PCHECK(c.change(target.pid) == 0);
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) ==
                 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// SetOtherWithSetattr gives pid SCHED_OTHER and the given nice value with
// sched_setattr(2), and returns its result.
int SetOtherWithSetattr(pid_t pid, int nice) {
  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = SCHED_OTHER;
  attr.sched_nice = nice;
  return sched_setattr(pid, &attr, 0);
}

// SetOtherWithSetscheduler gives pid SCHED_OTHER with sched_setscheduler(2),
// which keeps its nice value and ignores nice, and returns its result.
int SetOtherWithSetscheduler(pid_t pid, int /*nice*/) {
  return SetPolicyWithSetscheduler(pid, SCHED_OTHER);
}

// sched_setattr(2) and sched_setscheduler(2) bound lowering another thread's
// nice value and moving it off SCHED_IDLE by that thread's nice value and
// RLIMIT_NICE, not by the caller's.
TEST(SchedAttrTest, TargetRlimitNiceBoundsChange) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));

  struct {
    const char* name;
    int caller_nice;
    rlim_t caller_rlimit_nice;
    int target_policy;
    int target_nice;
    rlim_t target_rlimit_nice;
    int (*change)(pid_t pid, int nice);
    int nice;
    int expected_errno;
    int expected_policy;
    int expected_nice;
  } const cases[] = {
      {"setattr lower, target's rlimit forbids, caller's allows", 0, 40,
       SCHED_OTHER, 10, 0, SetOtherWithSetattr, 5, EPERM, SCHED_OTHER, 10},
      {"setattr lower, target's rlimit allows, caller's forbids", 10, 0,
       SCHED_OTHER, 10, 15, SetOtherWithSetattr, 5, 0, SCHED_OTHER, 5},
      {"setattr leave idle, target's rlimit forbids, caller's allows", 0, 40,
       SCHED_IDLE, 10, 0, SetOtherWithSetattr, 10, EPERM, SCHED_IDLE, 10},
      {"setattr leave idle, target's rlimit allows, caller's forbids", 10, 0,
       SCHED_IDLE, 10, 10, SetOtherWithSetattr, 10, 0, SCHED_OTHER, 10},
      {"setscheduler keeps a nice value above the caller's", 0, 40, SCHED_OTHER,
       10, 0, SetOtherWithSetscheduler, 0, 0, SCHED_OTHER, 10},
      {"setscheduler leave idle, target's rlimit forbids, caller's allows", 0,
       40, SCHED_IDLE, 10, 0, SetOtherWithSetscheduler, 0, EPERM, SCHED_IDLE,
       10},
      {"setscheduler leave idle, target's rlimit allows, caller's forbids", 10,
       0, SCHED_IDLE, 10, 10, SetOtherWithSetscheduler, 0, 0, SCHED_OTHER, 10},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      TEST_PCHECK(SetSelfWithSetattr(SCHED_OTHER, 0, c.caller_nice) == 0);
      BlockedChild target =
          TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([&c] {
            TEST_PCHECK(SetSelfWithSetattr(SCHED_OTHER, 0, c.target_nice) == 0);
            TEST_PCHECK(SetSelfWithSetattr(c.target_policy, 0, c.target_nice) ==
                        0);
            struct rlimit limit = {c.target_rlimit_nice, c.target_rlimit_nice};
            TEST_PCHECK(setrlimit(RLIMIT_NICE, &limit) == 0);
          }));
      struct rlimit limit = {c.caller_rlimit_nice, c.caller_rlimit_nice};
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &limit) == 0);
      DropCapSysNice();

      if (c.expected_errno == 0) {
        TEST_PCHECK(c.change(target.pid, c.nice) == 0);
      } else {
        TEST_CHECK_ERRNO(c.change(target.pid, c.nice), c.expected_errno);
      }
      struct sched_attr got = {};
      TEST_PCHECK(sched_getattr(target.pid, &got, sizeof(got), 0) == 0);
      TEST_CHECK(static_cast<int>(got.sched_policy) == c.expected_policy);
      TEST_CHECK(got.sched_nice == c.expected_nice);
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) ==
                 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// sched_setattr(2) accepts the SCHED_DEADLINE fields, the utilization fields
// and the flags that only other policies use with a normal policy, and ignores
// them.
TEST(SchedAttrTest, NormalPolicyIgnoresUnusedFields) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(schedulerCleanup());
  struct sched_attr current = {};
  ASSERT_THAT(sched_getattr(0, &current, sizeof(current), 0),
              SyscallSucceeds());

  struct {
    const char* name;
    struct sched_attr attr;
  } const cases[] = {
      {"runtime", {.sched_runtime = 1 * kMsec}},
      {"deadline", {.sched_deadline = 1 * kMsec}},
      {"period", {.sched_period = 1 * kMsec}},
      {"utilization without clamp flags",
       {.sched_util_min = 5, .sched_util_max = 10}},
      {"reclaim", {.sched_flags = SCHED_FLAG_RECLAIM}},
      {"dl overrun", {.sched_flags = SCHED_FLAG_DL_OVERRUN}},
      {"keep params", {.sched_flags = SCHED_FLAG_KEEP_PARAMS}},
      {"keep policy ignores policy",
       {.sched_policy = kSchedIso, .sched_flags = SCHED_FLAG_KEEP_POLICY}},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    struct sched_attr attr = c.attr;
    attr.size = sizeof(attr);
    attr.sched_nice = current.sched_nice;
    EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallSucceeds());
    ExpectSchedulerState(0, {SCHED_OTHER, 0, 0});
  }
}

// sched_setattr(2) refuses utilization clamps with EOPNOTSUPP, as Linux does
// on a kernel built without CONFIG_UCLAMP_TASK. A kernel built with it accepts
// these clamps.
TEST(SchedAttrTest, UtilClampUnsupported) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  struct {
    const char* name;
    struct sched_attr attr;
  } const cases[] = {
      {"min", {.sched_flags = SCHED_FLAG_UTIL_CLAMP_MIN}},
      {"max",
       {.sched_flags = SCHED_FLAG_UTIL_CLAMP_MAX, .sched_util_max = 1024}},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const bool on_gvisor = IsRunningOnGvisor();
    const auto fn = [&c, on_gvisor] {
      struct sched_attr current = {};
      TEST_PCHECK(sched_getattr(0, &current, sizeof(current), 0) == 0);
      struct sched_attr attr = c.attr;
      attr.size = sizeof(attr);
      attr.sched_nice = current.sched_nice;
      int ret = sched_setattr(0, &attr, 0);
      if (on_gvisor) {
        TEST_CHECK(ret == -1 && errno == EOPNOTSUPP);
      } else {
        TEST_CHECK(ret == 0 || errno == EOPNOTSUPP);
      }
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// sched_setattr(2) rejects SCHED_FLAG_SUGOV with EINVAL before it checks the
// utilization clamp flags, also on a kernel built without CONFIG_UCLAMP_TASK.
TEST(SchedAttrTest, SugovRejectedBeforeUtilClamp) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  struct sched_attr current = {};
  ASSERT_THAT(sched_getattr(0, &current, sizeof(current), 0),
              SyscallSucceeds());
  const SchedulerState before = ASSERT_NO_ERRNO_AND_VALUE(GetSchedulerState(0));

  struct {
    const char* name;
    struct sched_attr attr;
  } const cases[] = {
      {"min", {.sched_flags = kSugov | SCHED_FLAG_UTIL_CLAMP_MIN}},
      {"max",
       {.sched_flags = kSugov | SCHED_FLAG_UTIL_CLAMP_MAX,
        .sched_util_max = 1024}},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    struct sched_attr attr = c.attr;
    attr.size = sizeof(attr);
    attr.sched_nice = current.sched_nice;
    EXPECT_THAT(sched_setattr(0, &attr, 0), SyscallFailsWithErrno(EINVAL));
    ExpectSchedulerState(0, before);
  }
}

// sched_setscheduler(2) and sched_setattr(2) record SCHED_RESET_ON_FORK with a
// normal policy, and sched_getscheduler(2) and sched_getattr(2) report it,
// also after a save and restore.
TEST(SchedSetschedulerTest, ResetOnForkReported) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  struct {
    const char* name;
    bool use_setattr;
    int policy;
  } const cases[] = {
      {"setscheduler other", false, SCHED_OTHER},
      {"setscheduler batch", false, SCHED_BATCH},
      {"setscheduler idle", false, SCHED_IDLE},
      {"setattr other", true, SCHED_OTHER},
      {"setattr batch", true, SCHED_BATCH},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      if (c.use_setattr) {
        struct sched_attr attr = {};
        TEST_PCHECK(sched_getattr(0, &attr, sizeof(attr), 0) == 0);
        struct sched_attr set = {};
        set.size = sizeof(set);
        set.sched_policy = c.policy;
        set.sched_flags = SCHED_FLAG_RESET_ON_FORK;
        set.sched_nice = attr.sched_nice;
        TEST_PCHECK(sched_setattr(0, &set, 0) == 0);
      } else {
        struct sched_param param = {};
        TEST_PCHECK(
            sched_setscheduler(0, c.policy | SCHED_RESET_ON_FORK, &param) == 0);
      }
      MaybeSave();
      TEST_CHECK(sched_getscheduler(0) == (c.policy | SCHED_RESET_ON_FORK));
      struct sched_attr got = {};
      TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
      TEST_CHECK(got.sched_policy == static_cast<uint32_t>(c.policy));
      TEST_CHECK(got.sched_flags == SCHED_FLAG_RESET_ON_FORK);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// BecomeOtherUidInNewUserNamespace switches the calling process to
// kUnprivilegedUid, which drops its capabilities, and then makes it create a
// user namespace, in which it has every capability.
void BecomeOtherUidInNewUserNamespace() {
  TEST_PCHECK(setresuid(kUnprivilegedUid, kUnprivilegedUid, kUnprivilegedUid) ==
              0);
  TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
  TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
}

// ClearResetOnForkWithSetscheduler asks sched_setscheduler(2) to clear the
// calling thread's SCHED_RESET_ON_FORK, and returns its result.
int ClearResetOnForkWithSetscheduler() {
  return SetPolicyWithSetscheduler(0, SCHED_OTHER);
}

// ClearResetOnForkWithSetattr asks sched_setattr(2) to give the calling thread
// SCHED_BATCH without SCHED_RESET_ON_FORK, and returns its result.
int ClearResetOnForkWithSetattr() {
  return SetPolicyWithSetattr(0, SCHED_BATCH);
}

// ClearResetOnForkWithKeepParams asks sched_setattr(2) with
// SCHED_FLAG_KEEP_PARAMS to clear the calling thread's SCHED_RESET_ON_FORK,
// and returns its result.
int ClearResetOnForkWithKeepParams() {
  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = SCHED_OTHER;
  attr.sched_flags = SCHED_FLAG_KEEP_PARAMS;
  return sched_setattr(0, &attr, 0);
}

// Only a thread with CAP_SYS_NICE in the initial user namespace can clear its
// SCHED_RESET_ON_FORK. Every capability in a user namespace that the thread
// creates does not let it, because Linux checks it with capable().
TEST(SchedSetschedulerTest, ClearingResetOnForkRequiresCapSysNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  const bool can_become_other_uid =
      ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)) &&
      ASSERT_NO_ERRNO_AND_VALUE(
          IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)) &&
      ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace());

  struct {
    const char* name;
    void (*lose_cap_sys_nice)();
    int (*clear)();
    bool becomes_other_uid;
  } const cases[] = {
      {"without CAP_SYS_NICE, setscheduler", DropCapSysNice,
       ClearResetOnForkWithSetscheduler, false},
      {"without CAP_SYS_NICE, setattr", DropCapSysNice,
       ClearResetOnForkWithSetattr, false},
      {"without CAP_SYS_NICE, keep params", DropCapSysNice,
       ClearResetOnForkWithKeepParams, false},
      {"other UID in a new user namespace, setscheduler",
       BecomeOtherUidInNewUserNamespace, ClearResetOnForkWithSetscheduler,
       true},
      {"other UID in a new user namespace, setattr",
       BecomeOtherUidInNewUserNamespace, ClearResetOnForkWithSetattr, true},
      {"other UID in a new user namespace, keep params",
       BecomeOtherUidInNewUserNamespace, ClearResetOnForkWithKeepParams, true},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if (c.becomes_other_uid && !can_become_other_uid) {
      continue;
    }
    const auto fn = [&c] {
      struct sched_param param = {};
      TEST_PCHECK(sched_setscheduler(0, SCHED_OTHER | SCHED_RESET_ON_FORK,
                                     &param) == 0);
      c.lose_cap_sys_nice();
      TEST_CHECK_ERRNO(c.clear(), EPERM);
      TEST_CHECK(sched_getscheduler(0) == (SCHED_OTHER | SCHED_RESET_ON_FORK));
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// A thread with CAP_SYS_NICE in the initial user namespace clears its
// SCHED_RESET_ON_FORK with sched_setscheduler(2) and sched_setattr(2), also
// with SCHED_FLAG_KEEP_PARAMS.
TEST(SchedSetschedulerTest, CapSysNiceClearsResetOnFork) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));

  struct {
    const char* name;
    int (*clear)();
    int expected_policy;
  } const cases[] = {
      {"setscheduler", ClearResetOnForkWithSetscheduler, SCHED_OTHER},
      {"setattr", ClearResetOnForkWithSetattr, SCHED_BATCH},
      {"keep params", ClearResetOnForkWithKeepParams, SCHED_OTHER},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      struct sched_param param = {};
      TEST_PCHECK(sched_setscheduler(0, SCHED_OTHER | SCHED_RESET_ON_FORK,
                                     &param) == 0);
      TEST_PCHECK(c.clear() == 0);
      TEST_CHECK(sched_getscheduler(0) == c.expected_policy);
      struct sched_attr got = {};
      TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
      TEST_CHECK(got.sched_flags == 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// HasChildSched returns whether the calling thread has the given policy and
// nice value and no SCHED_RESET_ON_FORK.
bool HasChildSched(int policy, int nice) {
  struct sched_attr got = {};
  return sched_getscheduler(0) == policy &&
         sched_getattr(0, &got, sizeof(got), 0) == 0 && got.sched_flags == 0 &&
         got.sched_nice == nice;
}

// ForkedChildStartsWith forks and returns whether the child starts with the
// given policy and nice value and without SCHED_RESET_ON_FORK.
bool ForkedChildStartsWith(int policy, int nice) {
  pid_t child = fork();
  if (child == 0) {
    _exit(HasChildSched(policy, nice) ? 0 : 1);
  }
  TEST_PCHECK(child > 0);
  int status;
  TEST_PCHECK(RetryEINTR(waitpid)(child, &status, 0) == child);
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// VforkedChildStartsWith vforks and returns whether the child starts with the
// given policy and nice value and without SCHED_RESET_ON_FORK.
bool VforkedChildStartsWith(int policy, int nice) {
  pid_t child = vfork();
  if (child == 0) {
    _exit(HasChildSched(policy, nice) ? 0 : 1);
  }
  TEST_PCHECK(child > 0);
  int status;
  TEST_PCHECK(RetryEINTR(waitpid)(child, &status, 0) == child);
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// ThreadStartsWith creates a thread and returns whether it starts with the
// given policy and nice value and without SCHED_RESET_ON_FORK.
bool ThreadStartsWith(int policy, int nice) {
  bool starts_with = false;
  ScopedThread thread([&starts_with, policy, nice] {
    starts_with = HasChildSched(policy, nice);
  });
  thread.Join();
  return starts_with;
}

// ForkCase is a scheduling setting of a parent, a way to start a child, and
// the nice value the child starts with.
struct ForkCase {
  const char* name;
  bool (*child_starts_with)(int policy, int nice);
  int policy;
  bool reset_on_fork;
  int nice;
  int child_nice;
};

// CheckForkCase gives the calling process c's setting, saves and restores
// when the test runs with save and restore, starts a child as c says, and
// checks that the child starts with c's policy and child_nice and without
// SCHED_RESET_ON_FORK while the parent keeps its setting. It must run in a
// forked process.
void CheckForkCase(const ForkCase& c) {
  // Set the nice value under SCHED_OTHER first, since SCHED_IDLE ignores it.
  struct sched_attr attr = {};
  attr.size = sizeof(attr);
  attr.sched_policy = SCHED_OTHER;
  attr.sched_nice = c.nice;
  TEST_PCHECK(sched_setattr(0, &attr, 0) == 0);
  attr.sched_policy = c.policy;
  attr.sched_flags = c.reset_on_fork ? SCHED_FLAG_RESET_ON_FORK : 0;
  TEST_PCHECK(sched_setattr(0, &attr, 0) == 0);
  MaybeSave();

  TEST_CHECK(c.child_starts_with(c.policy, c.child_nice));

  TEST_CHECK(sched_getscheduler(0) ==
             (c.policy | (c.reset_on_fork ? SCHED_RESET_ON_FORK : 0)));
  struct sched_attr got = {};
  TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
  TEST_CHECK(got.sched_nice == c.nice);
}

// A child process or thread inherits its parent's normal policy and
// non-negative nice value, with or without SCHED_RESET_ON_FORK, and starts
// without SCHED_RESET_ON_FORK.
TEST(SchedSetschedulerTest, ForkInheritsPolicyAndNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  ForkCase const cases[] = {
      {"batch fork", ForkedChildStartsWith, SCHED_BATCH, false, 5, 5},
      {"batch vfork", VforkedChildStartsWith, SCHED_BATCH, false, 5, 5},
      {"batch thread", ThreadStartsWith, SCHED_BATCH, false, 5, 5},
      {"batch reset on fork fork", ForkedChildStartsWith, SCHED_BATCH, true, 5,
       5},
      {"idle reset on fork fork", ForkedChildStartsWith, SCHED_IDLE, true, 5,
       5},
      {"other reset on fork fork", ForkedChildStartsWith, SCHED_OTHER, true, 19,
       19},
      {"other reset on fork vfork", VforkedChildStartsWith, SCHED_OTHER, true,
       19, 19},
      {"other reset on fork thread", ThreadStartsWith, SCHED_OTHER, true, 19,
       19},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_THAT(InForkedProcess([&c] { CheckForkCase(c); }),
                IsPosixErrorOkAndHolds(0));
  }
}

// CanLowerNice returns whether a child of this process can give itself
// SCHED_OTHER with a nice value of -20, which Linux allows only with
// CAP_SYS_NICE in the initial user namespace or an RLIMIT_NICE of 40.
PosixErrorOr<bool> CanLowerNice() {
  ASSIGN_OR_RETURN_ERRNO(bool initial, InInitialUserNamespace());
  ASSIGN_OR_RETURN_ERRNO(bool have_sys_nice, HaveCapability(CAP_SYS_NICE));
  if (have_sys_nice && initial) {
    return true;
  }
  struct rlimit limit;
  if (getrlimit(RLIMIT_NICE, &limit) < 0) {
    return PosixError(errno, "getrlimit");
  }
  return limit.rlim_cur >= 40;
}

// A child process or thread of a thread with SCHED_RESET_ON_FORK starts with a
// negative nice value raised to 0, and a child of a thread without it
// inherits the negative nice value.
TEST(SchedSetschedulerTest, ForkWithResetOnForkRaisesNegativeNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLowerNice()));

  ForkCase const cases[] = {
      {"other reset on fork fork", ForkedChildStartsWith, SCHED_OTHER, true, -5,
       0},
      {"other reset on fork vfork", VforkedChildStartsWith, SCHED_OTHER, true,
       -5, 0},
      {"other reset on fork thread", ThreadStartsWith, SCHED_OTHER, true, -5,
       0},
      {"batch reset on fork fork", ForkedChildStartsWith, SCHED_BATCH, true,
       -20, 0},
      {"other fork", ForkedChildStartsWith, SCHED_OTHER, false, -5, -5},
      {"other thread", ThreadStartsWith, SCHED_OTHER, false, -5, -5},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_THAT(InForkedProcess([&c] { CheckForkCase(c); }),
                IsPosixErrorOkAndHolds(0));
  }
}

// kExecChildMatches and kExecChildDiffers are the exit statuses of the image
// that ExecKeepsResetOnFork executes.
constexpr int kExecChildMatches = 42;
constexpr int kExecChildDiffers = 43;

// ExecChildStatus returns kExecChildMatches if the calling thread has
// SCHED_BATCH, SCHED_RESET_ON_FORK and a nice value of 19, and
// kExecChildDiffers otherwise. main returns it instead of running the tests
// in the image that ExecKeepsResetOnFork executes.
int ExecChildStatus() {
  struct sched_attr got = {};
  const bool matches =
      sched_getscheduler(0) == (SCHED_BATCH | SCHED_RESET_ON_FORK) &&
      sched_getattr(0, &got, sizeof(got), 0) == 0 &&
      got.sched_flags == SCHED_FLAG_RESET_ON_FORK && got.sched_nice == 19;
  return matches ? kExecChildMatches : kExecChildDiffers;
}

// execve(2) keeps the policy, nice value and SCHED_RESET_ON_FORK of the
// calling thread.
TEST(SchedSetschedulerTest, ExecKeepsResetOnFork) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  const auto fn = [] {
    struct sched_attr attr = {};
    attr.size = sizeof(attr);
    attr.sched_policy = SCHED_BATCH;
    attr.sched_flags = SCHED_FLAG_RESET_ON_FORK;
    attr.sched_nice = 19;
    TEST_PCHECK(sched_setattr(0, &attr, 0) == 0);
    MaybeSave();
    const char* const argv[] = {"/proc/self/exe", "--sched_test_exec_child",
                                nullptr};
    const char* const envp[] = {nullptr};
    execve(argv[0], const_cast<char* const*>(argv),
           const_cast<char* const*>(envp));
    TEST_PCHECK_MSG(false, "execve failed");
  };
  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess(fn));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kExecChildMatches)
      << "status = " << status;
}

// sched_setattr(2) with SCHED_FLAG_KEEP_PARAMS keeps the thread's policy and
// nice value and changes only its SCHED_RESET_ON_FORK.
TEST(SchedAttrTest, KeepParamsChangesOnlyResetOnFork) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  const auto fn = [] {
    struct sched_attr attr = {};
    attr.size = sizeof(attr);
    attr.sched_policy = SCHED_OTHER;
    attr.sched_nice = 19;
    TEST_PCHECK(sched_setattr(0, &attr, 0) == 0);

    attr.sched_policy = SCHED_BATCH;
    attr.sched_flags = SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_RESET_ON_FORK;
    attr.sched_nice = 0;
    TEST_PCHECK(sched_setattr(0, &attr, 0) == 0);

    TEST_CHECK(sched_getscheduler(0) == (SCHED_OTHER | SCHED_RESET_ON_FORK));
    struct sched_attr got = {};
    TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
    TEST_CHECK(got.sched_nice == 19);
  };
  EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
}

// sched_setattr(2) with SCHED_FLAG_KEEP_POLICY keeps the thread's policy and
// SCHED_RESET_ON_FORK, whatever SCHED_FLAG_RESET_ON_FORK asks for, and still
// sets the nice value.
TEST(SchedAttrTest, KeepPolicyKeepsPolicyAndResetOnFork) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  struct {
    const char* name;
    uint64_t start_flags;
    uint64_t flags;
    int expected_policy;
  } const cases[] = {
      {"keeps SCHED_RESET_ON_FORK", SCHED_FLAG_RESET_ON_FORK,
       SCHED_FLAG_KEEP_POLICY, SCHED_BATCH | SCHED_RESET_ON_FORK},
      {"ignores SCHED_FLAG_RESET_ON_FORK", 0,
       SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_RESET_ON_FORK, SCHED_BATCH},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      TEST_PCHECK(SetSelfWithSetattr(SCHED_BATCH, c.start_flags, 10) == 0);
      TEST_PCHECK(SetSelfWithSetattr(SCHED_OTHER, c.flags, 19) == 0);

      TEST_CHECK(sched_getscheduler(0) == c.expected_policy);
      struct sched_attr got = {};
      TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
      TEST_CHECK(got.sched_nice == 19);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// With SCHED_FLAG_KEEP_PARAMS, sched_setattr(2) checks permission for a
// real-time policy as Linux does, which needs CAP_SYS_NICE or an
// RLIMIT_RTPRIO of at least the priority, and then changes only
// SCHED_RESET_ON_FORK.
TEST(SchedAttrTest, KeepParamsRealtimeChangesOnlyResetOnFork) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  struct {
    const char* name;
    bool keep_cap_sys_nice;
    rlim_t rlimit_rtprio;
    int policy;
    uint32_t priority;
    int expected_errno;
  } const cases[] = {
      {"fifo with CAP_SYS_NICE", true, 0, SCHED_FIFO, 1, 0},
      {"rr 99 with CAP_SYS_NICE", true, 0, SCHED_RR, 99, 0},
      {"fifo without CAP_SYS_NICE", false, 0, SCHED_FIFO, 1, EPERM},
      {"fifo within RLIMIT_RTPRIO", false, 1, SCHED_FIFO, 1, 0},
      {"fifo beyond RLIMIT_RTPRIO", false, 1, SCHED_FIFO, 2, EPERM},
  };
  struct rlimit rtprio;
  ASSERT_THAT(getrlimit(RLIMIT_RTPRIO, &rtprio), SyscallSucceeds());
  const bool initial = ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace());
  const bool can_raise_rtprio =
      initial && ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE));
  const bool can_keep_cap_sys_nice =
      initial && ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE));
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if ((c.keep_cap_sys_nice && !can_keep_cap_sys_nice) ||
        (c.rlimit_rtprio > rtprio.rlim_max && !can_raise_rtprio)) {
      continue;
    }
    const auto fn = [&c] {
      TEST_PCHECK(SetSelfWithSetattr(SCHED_OTHER, 0, 10) == 0);
      struct rlimit limit = {c.rlimit_rtprio, c.rlimit_rtprio};
      TEST_PCHECK(setrlimit(RLIMIT_RTPRIO, &limit) == 0);
      if (!c.keep_cap_sys_nice) {
        DropCapSysNice();
      }

      struct sched_attr attr = {};
      attr.size = sizeof(attr);
      attr.sched_policy = c.policy;
      attr.sched_flags = SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_RESET_ON_FORK;
      attr.sched_priority = c.priority;
      if (c.expected_errno == 0) {
        TEST_PCHECK(sched_setattr(0, &attr, 0) == 0);
        TEST_CHECK(sched_getscheduler(0) ==
                   (SCHED_OTHER | SCHED_RESET_ON_FORK));
      } else {
        TEST_CHECK_ERRNO(sched_setattr(0, &attr, 0), c.expected_errno);
        TEST_CHECK(sched_getscheduler(0) == SCHED_OTHER);
      }
      struct sched_attr got = {};
      TEST_PCHECK(sched_getattr(0, &got, sizeof(got), 0) == 0);
      TEST_CHECK(got.sched_priority == 0);
      TEST_CHECK(got.sched_nice == 10);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// gVisor refuses SCHED_DEADLINE with EPERM even with SCHED_FLAG_KEEP_PARAMS and
// CAP_SYS_NICE, because it does not implement the bandwidth admission test
// that Linux runs there before it changes only SCHED_RESET_ON_FORK.
TEST(SchedAttrTest, KeepParamsDeadlineReturnsEPERM) {
  SKIP_IF(!IsRunningOnGvisor());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));

  const auto fn = [] {
    TEST_PCHECK(SetSelfWithSetattr(SCHED_OTHER, 0, 10) == 0);
    struct sched_attr attr = {};
    attr.size = sizeof(attr);
    attr.sched_policy = SCHED_DEADLINE;
    attr.sched_flags = SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_RESET_ON_FORK;
    attr.sched_runtime = 10 * kMsec;
    attr.sched_deadline = 30 * kMsec;
    attr.sched_period = 100 * kMsec;
    TEST_CHECK_ERRNO(sched_setattr(0, &attr, 0), EPERM);
    TEST_CHECK(sched_getscheduler(0) == SCHED_OTHER);
  };
  EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
}

// ProcStatPolicy returns the policy field of /proc/self/stat.
PosixErrorOr<int> ProcStatPolicy() {
  ASSIGN_OR_RETURN_ERRNO(std::string stat, GetContents("/proc/self/stat"));
  // Split the fields after the command name, which may hold spaces. The first
  // of them is field 3 of proc_pid_stat(5).
  size_t comm_end = stat.rfind(')');
  if (comm_end == std::string::npos || comm_end + 2 > stat.size()) {
    return PosixError(EINVAL, absl::StrCat("bad /proc/self/stat ", stat));
  }
  std::vector<std::string> fields =
      absl::StrSplit(stat.substr(comm_end + 2), ' ', absl::SkipEmpty());
  // The policy is field 41 of proc_pid_stat(5).
  constexpr size_t kPolicyIndex = 41 - 3;
  int policy;
  if (fields.size() <= kPolicyIndex ||
      !absl::SimpleAtoi(fields[kPolicyIndex], &policy)) {
    return PosixError(EINVAL, absl::StrCat("bad /proc/self/stat ", stat));
  }
  return policy;
}

// /proc/[pid]/stat reports the policy of a thread without
// SCHED_RESET_ON_FORK.
TEST(SchedSetschedulerTest, ProcStatReportsPolicy) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanLeaveIdle()));
  struct {
    const char* name;
    int policy;
    int stat_policy;
  } const cases[] = {
      {"other", SCHED_OTHER, SCHED_OTHER},
      {"batch", SCHED_BATCH, SCHED_BATCH},
      {"idle", SCHED_IDLE, SCHED_IDLE},
      {"batch reset on fork", SCHED_BATCH | SCHED_RESET_ON_FORK, SCHED_BATCH},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      TEST_PCHECK(SetPolicyWithSetscheduler(0, c.policy) == 0);
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ProcStatPolicy()) ==
                 c.stat_policy);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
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

  // Nonzero syscall flags
  EXPECT_THAT(sched_setattr(0, &attr, 0x02), SyscallFailsWithErrno(EINVAL));

  // SCHED_DEADLINE without a deadline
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

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);
  if (absl::GetFlag(FLAGS_sched_test_exec_child)) {
    return gvisor::testing::ExecChildStatus();
  }
  return gvisor::testing::RunAllTests();
}
