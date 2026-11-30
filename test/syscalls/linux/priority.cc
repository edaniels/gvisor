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

#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdint>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_split.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

int ioprio_set(int which, int who, int ioprio) {
  return syscall(SYS_ioprio_set, which, who, ioprio);
}

int ioprio_get(int which, int who) {
  return syscall(SYS_ioprio_get, which, who);
}

#ifndef IOPRIO_WHO_PROCESS

#define IOPRIO_WHO_PROCESS 1
#define IOPRIO_WHO_PGRP 2
#define IOPRIO_WHO_USER 3

#define IOPRIO_CLASS_NONE 0
#define IOPRIO_CLASS_RT 1
#define IOPRIO_CLASS_IDLE 3

#define IOPRIO_CLASS_SHIFT 13

#define IOPRIO_PRIO_VALUE(class, data) ((class << IOPRIO_CLASS_SHIFT) | data)

#endif

// These tests are for both the getpriority(2) and setpriority(2) syscalls
// These tests are very rudimentary because getpriority and setpriority
// have not yet been fully implemented.

// Getpriority does something
TEST(GetpriorityTest, Implemented) {
  // "getpriority() can legitimately return the value -1, it is necessary to
  // clear the external variable errno prior to the call"
  errno = 0;
  EXPECT_THAT(getpriority(PRIO_PROCESS, /*who=*/0), SyscallSucceeds());
}

// Invalid which
TEST(GetpriorityTest, InvalidWhich) {
  errno = 0;
  EXPECT_THAT(getpriority(/*which=*/3, /*who=*/0),
              SyscallFailsWithErrno(EINVAL));
}

// Process is found when which=PRIO_PROCESS
TEST(GetpriorityTest, ValidWho) {
  errno = 0;
  EXPECT_THAT(getpriority(PRIO_PROCESS, getpid()), SyscallSucceeds());
}

// Process is not found when which=PRIO_PROCESS
TEST(GetpriorityTest, InvalidWho) {
  errno = 0;
  // Flaky, but it's tough to avoid a race condition when finding an unused pid
  EXPECT_THAT(getpriority(PRIO_PROCESS, /*who=*/INT_MAX - 1),
              SyscallFailsWithErrno(ESRCH));
}

// Setpriority does something
TEST(SetpriorityTest, Implemented) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  // No need to clear errno for setpriority():
  // "The setpriority() call returns 0 if there is no error, or -1 if there is"
  EXPECT_THAT(setpriority(PRIO_PROCESS, /*who=*/0,
                          /*nice=*/16),  // NOLINT(bugprone-argument-comment)
              SyscallSucceeds());
}

// Invalid which
TEST(Setpriority, InvalidWhich) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  EXPECT_THAT(setpriority(/*which=*/3, /*who=*/0,
                          /*nice=*/16),  // NOLINT(bugprone-argument-comment)
              SyscallFailsWithErrno(EINVAL));
}

// Process is found when which=PRIO_PROCESS
TEST(SetpriorityTest, ValidWho) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  EXPECT_THAT(setpriority(PRIO_PROCESS, getpid(),
                          /*nice=*/16),  // NOLINT(bugprone-argument-comment)
              SyscallSucceeds());
}

// niceval is within the range [-20, 19]
TEST(SetpriorityTest, InsideRange) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  // Set 0 < niceval < 19
  int nice = 12;
  EXPECT_THAT(setpriority(PRIO_PROCESS, getpid(), nice), SyscallSucceeds());

  errno = 0;
  EXPECT_THAT(getpriority(PRIO_PROCESS, getpid()),
              SyscallSucceedsWithValue(nice));

  // Set -20 < niceval < 0
  nice = -12;
  EXPECT_THAT(setpriority(PRIO_PROCESS, getpid(), nice), SyscallSucceeds());

  errno = 0;
  EXPECT_THAT(getpriority(PRIO_PROCESS, getpid()),
              SyscallSucceedsWithValue(nice));
}

// Verify that priority/niceness are exposed via /proc/PID/stat.
TEST(SetpriorityTest, NicenessExposedViaProcfs) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  constexpr int kNiceVal = 12;
  ASSERT_THAT(setpriority(PRIO_PROCESS, getpid(), kNiceVal), SyscallSucceeds());

  errno = 0;
  ASSERT_THAT(getpriority(PRIO_PROCESS, getpid()),
              SyscallSucceedsWithValue(kNiceVal));

  // Now verify we can read that same value via /proc/self/stat.
  std::string proc_stat;
  ASSERT_NO_ERRNO(GetContents("/proc/self/stat", &proc_stat));
  std::vector<std::string> pieces = absl::StrSplit(proc_stat, ' ');
  ASSERT_GT(pieces.size(), 20);

  int niceness_procfs = 0;
  ASSERT_TRUE(absl::SimpleAtoi(pieces[18], &niceness_procfs));
  EXPECT_EQ(niceness_procfs, kNiceVal);
}

// In the kernel's implementation, values outside the range of [-20, 19] are
// truncated to these minimum and maximum values. See
// https://elixir.bootlin.com/linux/v4.4/source/kernel/sys.c#L190
TEST(SetpriorityTest, OutsideRange) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  // Set niceval > 19
  EXPECT_THAT(setpriority(PRIO_PROCESS, getpid(),
                          /*nice=*/100),  // NOLINT(bugprone-argument-comment)
              SyscallSucceeds());

  errno = 0;
  // Test niceval truncated to 19
  EXPECT_THAT(getpriority(PRIO_PROCESS, getpid()),
              SyscallSucceedsWithValue(
                  /*maxnice=*/19));  // NOLINT(bugprone-argument-comment)

  // Set niceval < -20
  EXPECT_THAT(setpriority(PRIO_PROCESS, getpid(),
                          /*nice=*/-100),  // NOLINT(bugprone-argument-comment)
              SyscallSucceeds());

  errno = 0;
  // Test niceval truncated to -20
  EXPECT_THAT(getpriority(PRIO_PROCESS, getpid()),
              SyscallSucceedsWithValue(
                  /*minnice=*/-20));  // NOLINT(bugprone-argument-comment)
}

// Process is not found when which=PRIO_PROCESS
TEST(SetpriorityTest, InvalidWho) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  // Flaky, but it's tough to avoid a race condition when finding an unused pid
  EXPECT_THAT(setpriority(PRIO_PROCESS,
                          /*who=*/INT_MAX - 1,
                          /*nice=*/16),  // NOLINT(bugprone-argument-comment)
              SyscallFailsWithErrno(ESRCH));
}

// Nice succeeds, correctly modifies (or in this case does not
// modify priority of process
TEST(SetpriorityTest, NiceSucceeds) {
  errno = 0;
  const int priority_before = getpriority(PRIO_PROCESS, /*who=*/0);
  ASSERT_THAT(nice(/*inc=*/0), SyscallSucceeds());

  // nice(0) should not change priority
  EXPECT_EQ(priority_before, getpriority(PRIO_PROCESS, /*who=*/0));
}

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that setpriority on another task owned by a different UID requires
// CAP_SYS_NICE.
TEST(SetpriorityTest, OtherUidRequiresCapSysNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));

  int child_ready[2];
  ASSERT_THAT(pipe(child_ready), SyscallSucceeds());

  pid_t child = fork();
  ASSERT_THAT(child, SyscallSucceeds());

  if (child == 0) {
    constexpr int kUnprivilegedUid = 12345;
    close(child_ready[0]);
    TEST_PCHECK(
        setresuid(kUnprivilegedUid, kUnprivilegedUid, kUnprivilegedUid) == 0);

    char ready = 'r';
    write(child_ready[1], &ready, 1);
    close(child_ready[1]);
    _exit(0);
  }

  close(child_ready[1]);
  char ready;
  ASSERT_THAT(read(child_ready[0], &ready, 1), SyscallSucceedsWithValue(1));
  close(child_ready[0]);

  EXPECT_THAT(setpriority(PRIO_PROCESS, child, 0), SyscallSucceeds());

  AutoCapability cap(CAP_SYS_NICE, false);
  EXPECT_THAT(setpriority(PRIO_PROCESS, child, 0),
              SyscallFailsWithErrno(EPERM));

  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status = " << status;
}

// Without CAP_SYS_NICE, setpriority(2) lowers a nice value only as far as the
// target's soft RLIMIT_NICE allows, and fails with EACCES otherwise.
// RLIMIT_NICE bounds 20 minus the nice value, after Linux clamps the nice
// value to [-20, 19].
TEST(SetpriorityTest, LoweringNiceRequiresRlimitNice) {
  struct {
    const char* name;
    int start_nice;
    struct rlimit rlimit_nice;
    int nice;
    int expected_errno;
    int expected_nice;
  } const cases[] = {
      {"lower", 10, {0, 0}, 5, EACCES, 10},
      {"lower within rlimit", 10, {15, 15}, 5, 0, 5},
      {"lower beyond rlimit", 10, {14, 14}, 5, EACCES, 10},
      {"lower beyond soft rlimit within hard", 10, {0, 40}, 5, EACCES, 10},
      {"lower clamped to -20 within rlimit", 10, {40, 40}, -100, 0, -20},
      {"lower clamped to -20 beyond rlimit", 10, {39, 39}, -100, EACCES, 10},
      {"keep", 10, {0, 0}, 10, 0, 10},
      {"raise", 5, {0, 0}, 10, 0, 10},
  };
  struct rlimit limit;
  ASSERT_THAT(getrlimit(RLIMIT_NICE, &limit), SyscallSucceeds());
  const bool initial = ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace());
  const bool can_raise_rlimit =
      initial && ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE));
  const bool can_lower_nice =
      initial && ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE));
  errno = 0;
  const int current_nice = getpriority(PRIO_PROCESS, 0);
  ASSERT_EQ(errno, 0);
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    if ((c.rlimit_nice.rlim_max > limit.rlim_max && !can_raise_rlimit) ||
        (c.start_nice < current_nice && !can_lower_nice)) {
      continue;
    }
    const auto fn = [&c] {
      TEST_PCHECK(setpriority(PRIO_PROCESS, 0, c.start_nice) == 0);
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &c.rlimit_nice) == 0);

      if (c.expected_errno == 0) {
        TEST_PCHECK(setpriority(PRIO_PROCESS, 0, c.nice) == 0);
      } else {
        TEST_CHECK_ERRNO(setpriority(PRIO_PROCESS, 0, c.nice),
                         c.expected_errno);
      }
      errno = 0;
      TEST_CHECK(getpriority(PRIO_PROCESS, 0) == c.expected_nice);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// Every capability in a user namespace that the caller creates does not let
// it lower its nice value beyond its RLIMIT_NICE, because Linux checks
// CAP_SYS_NICE with capable().
TEST(SetpriorityTest, NestedUserNamespaceCannotBypassRlimitNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));

  const auto fn = [] {
    errno = 0;
    int start = getpriority(PRIO_PROCESS, 0);
    TEST_PCHECK(errno == 0);
    if (start < 10) {
      start = 10;
    }
    TEST_PCHECK(setpriority(PRIO_PROCESS, 0, start) == 0);
    struct rlimit zero = {0, 0};
    TEST_PCHECK(setrlimit(RLIMIT_NICE, &zero) == 0);
    TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
    TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

    TEST_CHECK_ERRNO(setpriority(PRIO_PROCESS, 0, start - 5), EACCES);
    errno = 0;
    TEST_CHECK(getpriority(PRIO_PROCESS, 0) == start);
  };
  EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
}

// setpriority(2) bounds lowering another process's nice value by that
// process's nice value and RLIMIT_NICE, not by the caller's.
TEST(SetpriorityTest, TargetRlimitNiceBoundsLowering) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));

  struct {
    const char* name;
    int caller_nice;
    rlim_t caller_rlimit_nice;
    int target_nice;
    rlim_t target_rlimit_nice;
    int nice;
    int expected_errno;
    int expected_nice;
  } const cases[] = {
      {"target's rlimit forbids, caller's allows", 0, 40, 10, 0, 5, EACCES, 10},
      {"target's rlimit allows, caller's forbids", 10, 0, 10, 15, 5, 0, 5},
      {"raise to below the caller's nice value", 10, 0, 0, 0, 5, 0, 5},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      TEST_PCHECK(setpriority(PRIO_PROCESS, 0, c.caller_nice) == 0);
      BlockedChild target =
          TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([&c] {
            TEST_PCHECK(setpriority(PRIO_PROCESS, 0, c.target_nice) == 0);
            struct rlimit limit = {c.target_rlimit_nice, c.target_rlimit_nice};
            TEST_PCHECK(setrlimit(RLIMIT_NICE, &limit) == 0);
          }));
      struct rlimit limit = {c.caller_rlimit_nice, c.caller_rlimit_nice};
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &limit) == 0);
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));

      if (c.expected_errno == 0) {
        TEST_PCHECK(setpriority(PRIO_PROCESS, target.pid, c.nice) == 0);
      } else {
        TEST_CHECK_ERRNO(setpriority(PRIO_PROCESS, target.pid, c.nice),
                         c.expected_errno);
      }
      errno = 0;
      TEST_CHECK(getpriority(PRIO_PROCESS, target.pid) == c.expected_nice);
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) ==
                 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// RaiseNice raises the nice value of pid to 19 with setpriority(2) and returns
// its result.
int RaiseNice(pid_t pid) { return setpriority(PRIO_PROCESS, pid, 19); }

// LowerNice lowers the nice value of pid by 1 with setpriority(2) and returns
// its result.
int LowerNice(pid_t pid) {
  errno = 0;
  int nice = getpriority(PRIO_PROCESS, pid);
  if (errno != 0) {
    return -1;
  }
  return setpriority(PRIO_PROCESS, pid, nice - 1);
}

// SetIdleIoprio gives pid the idle I/O priority class with ioprio_set(2) and
// returns its result.
int SetIdleIoprio(pid_t pid) {
  return ioprio_set(IOPRIO_WHO_PROCESS, pid,
                    IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0));
}

constexpr uint64_t kCapSysNice = uint64_t{1} << CAP_SYS_NICE;
constexpr uint64_t kCapSysResource = uint64_t{1} << CAP_SYS_RESOURCE;

// setpriority(2) and ioprio_set(2) change a same-UID process that holds a
// permitted capability the caller lacks only if the caller has CAP_SYS_NICE
// in the target's user namespace, as cap_safe_nice() in Linux's
// security/commoncap.c requires. setpriority(2) checks RLIMIT_NICE and fails
// with EACCES before that check.
TEST(PriorityTest, MorePrivilegedTargetRequiresCapSysNice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct {
    const char* name;
    int (*change)(pid_t pid);
    uint64_t caller_drops;
    uint64_t target_drops;
    int expected_errno;
  } const cases[] = {
      {"setpriority, target has CAP_SYS_NICE", RaiseNice, kCapSysNice, 0,
       EPERM},
      {"setpriority, target dropped CAP_SYS_NICE too", RaiseNice, kCapSysNice,
       kCapSysNice, 0},
      {"setpriority, caller keeps CAP_SYS_NICE", RaiseNice, kCapSysResource, 0,
       0},
      {"setpriority, target has CAP_SYS_RESOURCE", RaiseNice,
       kCapSysNice | kCapSysResource, kCapSysNice, EPERM},
      {"setpriority lowers beyond RLIMIT_NICE, target has CAP_SYS_NICE",
       LowerNice, kCapSysNice, 0, EACCES},
      {"ioprio_set, target has CAP_SYS_NICE", SetIdleIoprio, kCapSysNice, 0,
       EPERM},
      {"ioprio_set, target dropped CAP_SYS_NICE too", SetIdleIoprio,
       kCapSysNice, kCapSysNice, 0},
      {"ioprio_set, caller keeps CAP_SYS_NICE", SetIdleIoprio, kCapSysResource,
       0, 0},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      // The target inherits a nice value of at least 10 and an RLIMIT_NICE of
      // 0, so that lowering its nice value needs CAP_SYS_NICE.
      errno = 0;
      int nice = getpriority(PRIO_PROCESS, 0);
      TEST_PCHECK(errno == 0);
      if (nice < 10) {
        TEST_PCHECK(setpriority(PRIO_PROCESS, 0, 10) == 0);
      }
      struct rlimit zero = {0, 0};
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &zero) == 0);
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

// setpriority(2) and ioprio_set(2) check the CAP_SYS_NICE that changing a
// more privileged process needs in the target's user namespace, where a
// caller in the parent namespace that owns it has every capability.
TEST(PriorityTest, MorePrivilegedTargetNeedsCapSysNiceInTargetUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));

  struct {
    const char* name;
    int (*change)(pid_t pid);
    NewUserNamespace new_userns;
    uint64_t caller_drops;
  } const cases[] = {
      {"setpriority, caller and target in a new namespace", RaiseNice,
       NewUserNamespace::kCallerAndTarget, kCapSysResource},
      {"setpriority, target in a namespace the caller owns", RaiseNice,
       NewUserNamespace::kTarget, kCapSysNice},
      {"ioprio_set, caller and target in a new namespace", SetIdleIoprio,
       NewUserNamespace::kCallerAndTarget, kCapSysResource},
      {"ioprio_set, target in a namespace the caller owns", SetIdleIoprio,
       NewUserNamespace::kTarget, kCapSysNice},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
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

// ResUids is a real, effective and saved UID.
struct ResUids {
  uid_t ruid;
  uid_t euid;
  uid_t suid;
};

constexpr uid_t kOtherUid = 12345;

// ioprio_set(2) changes a task whose real UID is the caller's real or
// effective UID, and any other task only with CAP_SYS_NICE in the initial
// user namespace, as set_task_ioprio() in Linux's block/blk-ioc.c decides.
TEST(IoprioTest, OwnershipFollowsTargetRealUid) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(getuid() != 0 || geteuid() != 0);

  struct {
    const char* name;
    ResUids caller_ids;
    bool caller_keeps_cap_sys_nice;
    ResUids target_ids;
    int expected_errno;
  } const cases[] = {
      {"target real UID differs", {0, 0, 0}, false, {kOtherUid, 0, 0}, EPERM},
      {"target real UID differs, with CAP_SYS_NICE",
       {0, 0, 0},
       true,
       {kOtherUid, 0, 0},
       0},
      {"target real UID is the caller's real UID",
       {0, kOtherUid, 0},
       false,
       {0, 0, 0},
       0},
      {"target real UID is the caller's effective UID",
       {kOtherUid, 0, kOtherUid},
       false,
       {0, kOtherUid, kOtherUid},
       0},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      BlockedChild target =
          TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([&c] {
            TEST_PCHECK(setresuid(c.target_ids.ruid, c.target_ids.euid,
                                  c.target_ids.suid) == 0);
          }));
      if (!c.caller_keeps_cap_sys_nice) {
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));
      }
      TEST_PCHECK(setresuid(c.caller_ids.ruid, c.caller_ids.euid,
                            c.caller_ids.suid) == 0);
      if (c.expected_errno == 0) {
        TEST_PCHECK(SetIdleIoprio(target.pid) == 0);
      } else {
        TEST_CHECK_ERRNO(SetIdleIoprio(target.pid), c.expected_errno);
      }
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) ==
                 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// ioprio_set(2) refuses with EPERM to change a task whose real UID is not the
// caller's real or effective UID, even when the caller owns the task's user
// namespace and so has CAP_SYS_NICE in it, because set_task_ioprio() checks
// CAP_SYS_NICE with capable().
TEST(IoprioTest, NestedUserNamespaceCannotChangeOtherUid) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  SKIP_IF(
      !ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/uid_map", kOtherUid)));
  SKIP_IF(getuid() == kOtherUid || geteuid() == kOtherUid);

  const auto fn = [] {
    // The target keeps the caller's effective UID, so that the caller owns the
    // user namespace that the target creates.
    BlockedChild target = TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([] {
      TEST_PCHECK(setresuid(kOtherUid, -1, -1) == 0);
      TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
    }));
    const int before = ioprio_get(IOPRIO_WHO_PROCESS, target.pid);
    TEST_PCHECK(before >= 0);
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));
    TEST_CHECK_ERRNO(SetIdleIoprio(target.pid), EPERM);
    TEST_CHECK(ioprio_get(IOPRIO_WHO_PROCESS, target.pid) == before);
    TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) == 0);
  };
  EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
}

// ioprio_get(2) reads the I/O priority of any process, whatever its owner, as
// Linux's get_task_ioprio() does.
TEST(IoprioTest, GetDoesNotCheckOwnership) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(
      !ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/uid_map", kOtherUid)));

  const auto fn = [] {
    BlockedChild target = TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([] {
      TEST_PCHECK(SetIdleIoprio(0) == 0);
      TEST_PCHECK(setresuid(kOtherUid, kOtherUid, kOtherUid) == 0);
    }));
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_NICE, false));
    TEST_CHECK(ioprio_get(IOPRIO_WHO_PROCESS, target.pid) ==
               IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0));
    TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) == 0);
  };
  EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
}
#endif  // __Fuchsia__

// Threads resulting from clone() maintain parent's priority
// Changes to child priority do not affect parent's priority
TEST(GetpriorityTest, CloneMaintainsPriority) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  constexpr int kParentPriority = 16;
  constexpr int kChildPriority = 14;
  ASSERT_THAT(setpriority(PRIO_PROCESS, getpid(), kParentPriority),
              SyscallSucceeds());

  ScopedThread th([]() {
    // Check that priority equals that of parent thread
    pid_t my_tid;
    EXPECT_THAT(my_tid = syscall(__NR_gettid), SyscallSucceeds());
    EXPECT_THAT(getpriority(PRIO_PROCESS, my_tid),
                SyscallSucceedsWithValue(kParentPriority));

    // Change the child thread's priority
    EXPECT_THAT(setpriority(PRIO_PROCESS, my_tid, kChildPriority),
                SyscallSucceeds());
  });
  th.Join();

  // Check that parent's priority reemained the same even though
  // the child's priority was altered
  EXPECT_EQ(kParentPriority, getpriority(PRIO_PROCESS, syscall(__NR_gettid)));
}

PosixErrorOr<Cleanup> ioPrioCleanup() {
  int old_prio = ioprio_get(IOPRIO_WHO_PROCESS, 0);
  if (old_prio < 0) {
    return PosixError(errno, "ioprio_get() failed");
  }

  return Cleanup([old_prio] { ioprio_set(IOPRIO_WHO_PROCESS, 0, old_prio); });
}

TEST(IoprioTest, BasicSetGet) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(ioPrioCleanup());

  ASSERT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, 0,
                         IOPRIO_PRIO_VALUE(IOPRIO_CLASS_NONE, 0)),
              SyscallSucceeds());
  EXPECT_THAT(
      ioprio_get(IOPRIO_WHO_PROCESS, 0),
      SyscallSucceedsWithValue(IOPRIO_PRIO_VALUE(IOPRIO_CLASS_NONE, 0)));

  // Try setting IO class to IDLE
  EXPECT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, 0,
                         IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)),
              SyscallSucceeds());
  EXPECT_THAT(
      ioprio_get(IOPRIO_WHO_PROCESS, 0),
      SyscallSucceedsWithValue(IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)));
}

TEST(IoprioTest, ValidWho) {
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(ioPrioCleanup());

  EXPECT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, getpid(),
                         IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)),
              SyscallSucceeds());
  EXPECT_THAT(
      ioprio_get(IOPRIO_WHO_PROCESS, getpid()),
      SyscallSucceedsWithValue(IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)));
}

TEST(IoprioTest, InvalidClassesAndData) {
  // Using an invalid class
  EXPECT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE(5, 0)),
              SyscallFailsWithErrno(EINVAL));

  // Class NONE with non-zero data
  EXPECT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, 0,
                         IOPRIO_PRIO_VALUE(IOPRIO_CLASS_NONE, 1)),
              SyscallFailsWithErrno(EINVAL));
}

TEST(IoprioTest, RtRequiresCapability) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_NICE)));

  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(ioPrioCleanup());

  EXPECT_THAT(
      ioprio_set(IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_RT, 4)),
      SyscallSucceeds());

  AutoCapability cap_admin(CAP_SYS_ADMIN, false);
  AutoCapability cap_nice(CAP_SYS_NICE, false);

  EXPECT_THAT(
      ioprio_set(IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_RT, 4)),
      SyscallFailsWithErrno(EPERM));
}

TEST(IoprioTest, ChildPID) {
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

  // A forked child may receive a different default priority from its parent.
  ASSERT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, pid,
                         IOPRIO_PRIO_VALUE(IOPRIO_CLASS_NONE, 0)),
              SyscallSucceeds());
  EXPECT_THAT(
      ioprio_get(IOPRIO_WHO_PROCESS, pid),
      SyscallSucceedsWithValue(IOPRIO_PRIO_VALUE(IOPRIO_CLASS_NONE, 0)));

  // Parent: try to set child's ioprio
  EXPECT_THAT(ioprio_set(IOPRIO_WHO_PROCESS, pid,
                         IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)),
              SyscallSucceeds());

  EXPECT_THAT(
      ioprio_get(IOPRIO_WHO_PROCESS, pid),
      SyscallSucceedsWithValue(IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0)));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
