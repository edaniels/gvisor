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
#include <linux/prctl.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_format.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

PosixErrorOr<ProcLimitsEntry> GetProcLimitEntryByType(LimitType limit_type) {
  ASSIGN_OR_RETURN_ERRNO(std::string proc_self_limits,
                         GetContents("/proc/self/limits"));
  ASSIGN_OR_RETURN_ERRNO(auto entries, ParseProcLimits(proc_self_limits));
  auto it = absl::c_find_if(entries, [limit_type](const ProcLimitsEntry& v) {
    return v.limit_type == limit_type;
  });
  if (it == entries.end()) {
    return PosixError(ENOENT, absl::StrFormat("limit type \"%s\" not found",
                                              LimitTypeToString(limit_type)));
  }
  return *it;
}

TEST(RlimitTest, SetRlimitHigher) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct rlimit rl = {};
  EXPECT_THAT(getrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());

  // Lower the rlimit first, as it may be equal to /proc/sys/fs/nr_open, in
  // which case even users with CAP_SYS_RESOURCE can't raise it.
  rl.rlim_cur--;
  rl.rlim_max--;
  ASSERT_THAT(setrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());

  // Now verify we can read the changed values via /proc/self/limits
  const ProcLimitsEntry limit_entry = ASSERT_NO_ERRNO_AND_VALUE(
      GetProcLimitEntryByType(LimitType::kNumberOfFiles));
  EXPECT_EQ(rl.rlim_cur, limit_entry.cur_limit);
  EXPECT_EQ(rl.rlim_max, limit_entry.max_limit);

  rl.rlim_max++;
  EXPECT_THAT(setrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());
}

TEST(RlimitTest, UnprivilegedSetRlimit) {
  // Drop privileges if necessary.
  AutoCapability cap(CAP_SYS_RESOURCE, false);

  // Lowering the hard limit is irreversible without CAP_SYS_RESOURCE, so use a
  // subprocess. Zero is valid regardless of the inherited limit and does not
  // affect already-open descriptors.
  EXPECT_THAT(InForkedProcess([] {
                struct rlimit rl = {};
                TEST_PCHECK(setrlimit(RLIMIT_NOFILE, &rl) == 0);

                struct rlimit rl2 = {};
                TEST_PCHECK(getrlimit(RLIMIT_NOFILE, &rl2) == 0);
                TEST_CHECK(rl2.rlim_cur == 0);
                TEST_CHECK(rl2.rlim_max == 0);

                rl.rlim_max = 1;
                TEST_CHECK_ERRNO(setrlimit(RLIMIT_NOFILE, &rl), EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(RlimitTest, SetSoftRlimitAboveHard) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct rlimit rl = {};
  EXPECT_THAT(getrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());

  rl.rlim_cur = rl.rlim_max + 1;
  EXPECT_THAT(setrlimit(RLIMIT_NOFILE, &rl), SyscallFailsWithErrno(EINVAL));
}

// Without CAP_SYS_RESOURCE, setrlimit(2) on RLIMIT_NICE lowers either limit,
// fails with EPERM for a raised hard limit, and fails with EINVAL for a soft
// limit above the hard limit before it checks permission.
TEST(RlimitTest, UnprivilegedSetRlimitNice) {
  constexpr rlim_t kStart = 20;
  struct rlimit start = {};
  ASSERT_THAT(getrlimit(RLIMIT_NICE, &start), SyscallSucceeds());
  const bool can_raise =
      ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)) &&
      ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace());
  SKIP_IF(start.rlim_max < kStart && !can_raise);

  struct {
    const char* name;
    struct rlimit limit;
    int expected_errno;
  } const cases[] = {
      {"lower soft", {10, kStart}, 0},
      {"lower both", {5, 15}, 0},
      {"soft above hard", {kStart + 10, kStart}, EINVAL},
      {"raise hard", {kStart + 1, kStart + 1}, EPERM},
      {"soft above raised hard", {kStart + 20, kStart + 1}, EINVAL},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      struct rlimit setup = {kStart, kStart};
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &setup) == 0);
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_RESOURCE, false));

      struct rlimit want = c.limit;
      if (c.expected_errno == 0) {
        TEST_PCHECK(setrlimit(RLIMIT_NICE, &c.limit) == 0);
      } else {
        TEST_CHECK_ERRNO(setrlimit(RLIMIT_NICE, &c.limit), c.expected_errno);
        want = setup;
      }
      struct rlimit got = {};
      TEST_PCHECK(getrlimit(RLIMIT_NICE, &got) == 0);
      TEST_CHECK(got.rlim_cur == want.rlim_cur);
      TEST_CHECK(got.rlim_max == want.rlim_max);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// setrlimit(2) and prlimit64(2) fail with EINVAL for a soft limit above the
// hard limit before they check RLIMIT_NOFILE against its maximum and a raised
// hard limit against CAP_SYS_RESOURCE, as do_prlimit() in Linux's kernel/sys.c
// does, and before gVisor refuses a resource that it does not let a process
// set.
TEST(RlimitTest, SoftAboveHardFailsBeforeLimitChecks) {
  struct {
    const char* name;
    int resource;
    struct rlimit limit;
  } const cases[] = {
      {"sigpending, which gVisor does not let a process set",
       RLIMIT_SIGPENDING,
       {10, 5}},
      {"locks, which gVisor does not let a process set", RLIMIT_LOCKS, {10, 5}},
      {"nice, raising the hard limit", RLIMIT_NICE, {10, 5}},
      {"nofile, above its maximum",
       RLIMIT_NOFILE,
       {RLIM_INFINITY, RLIM_INFINITY - 1}},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      struct rlimit zero = {0, 0};
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &zero) == 0);
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_RESOURCE, false));
      TEST_CHECK_ERRNO(syscall(SYS_setrlimit, c.resource, &c.limit), EINVAL);
      TEST_CHECK_ERRNO(syscall(SYS_prlimit64, 0, c.resource, &c.limit, nullptr),
                       EINVAL);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// setrlimit(2) copies in the limit before it checks the resource, so an
// unreadable limit fails with EFAULT even for an unknown resource.
TEST(RlimitTest, SetrlimitCopiesInBeforeCheckingResource) {
  constexpr int kUnknownResource = 1000;
  EXPECT_THAT(syscall(SYS_setrlimit, kUnknownResource, nullptr),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscall(SYS_setrlimit, kUnknownResource, /*rlim=*/1),
              SyscallFailsWithErrno(EFAULT));
}

// RaiseHardNiceLimitWithSetrlimit raises the hard RLIMIT_NICE of the calling
// process from 0 to 10 with setrlimit(2) and returns its result.
int RaiseHardNiceLimitWithSetrlimit() {
  struct rlimit limit = {0, 10};
  return syscall(SYS_setrlimit, RLIMIT_NICE, &limit);
}

// RaiseHardNiceLimitWithPrlimit raises the hard RLIMIT_NICE of the calling
// process from 0 to 10 with prlimit64(2) and returns its result.
int RaiseHardNiceLimitWithPrlimit() {
  struct rlimit limit = {0, 10};
  return syscall(SYS_prlimit64, 0, RLIMIT_NICE, &limit, nullptr);
}

// Every capability in a user namespace that the caller creates does not let
// it raise a hard limit, because Linux checks CAP_SYS_RESOURCE with capable().
TEST(RlimitTest, NestedUserNamespaceCannotRaiseHardLimit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));

  struct {
    const char* name;
    int (*raise)();
  } const cases[] = {
      {"setrlimit", RaiseHardNiceLimitWithSetrlimit},
      {"prlimit64", RaiseHardNiceLimitWithPrlimit},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      struct rlimit zero = {0, 0};
      TEST_PCHECK(setrlimit(RLIMIT_NICE, &zero) == 0);
      TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
      TEST_CHECK(
          TEST_CHECK_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

      TEST_CHECK_ERRNO(c.raise(), EPERM);
      struct rlimit got = {};
      TEST_PCHECK(getrlimit(RLIMIT_NICE, &got) == 0);
      TEST_CHECK(got.rlim_max == 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// prlimit64(2) raises another process's hard limit only if the caller has
// CAP_SYS_RESOURCE in the initial user namespace, whatever the target has.
TEST(RlimitTest, PrlimitRaiseChecksCallerCapability) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));

  constexpr rlim_t kLow = 4096;
  constexpr rlim_t kHigh = 8192;
  struct {
    const char* name;
    bool caller_keeps_cap;
    bool target_keeps_cap;
    int expected_errno;
  } const cases[] = {
      {"caller without, target with", false, true, EPERM},
      {"caller without, target without", false, false, EPERM},
      {"caller with, target without", true, false, 0},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      struct rlimit low = {kLow, kLow};
      TEST_PCHECK(setrlimit(RLIMIT_MEMLOCK, &low) == 0);
      BlockedChild target =
          TEST_CHECK_NO_ERRNO_AND_VALUE(ForkBlockedChild([&c] {
            if (!c.target_keeps_cap) {
              TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_RESOURCE, false));
            }
          }));
      if (!c.caller_keeps_cap) {
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_RESOURCE, false));
      }

      struct rlimit high = {kHigh, kHigh};
      int ret =
          syscall(SYS_prlimit64, target.pid, RLIMIT_MEMLOCK, &high, nullptr);
      rlim_t want = kHigh;
      if (c.expected_errno == 0) {
        TEST_PCHECK(ret == 0);
      } else {
        TEST_CHECK_ERRNO(ret, c.expected_errno);
        want = kLow;
      }
      struct rlimit got = {};
      TEST_PCHECK(syscall(SYS_prlimit64, target.pid, RLIMIT_MEMLOCK, nullptr,
                          &got) == 0);
      TEST_CHECK(got.rlim_max == want);
      TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(target)) ==
                 0);
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

constexpr int kNamespaceRootUid = 12345;
constexpr int kNestedRootUid = 23456;

// WriteFile writes contents to the file at path.
void WriteFile(const std::string& path, const std::string& contents) {
  int fd = open(path.c_str(), O_WRONLY);
  TEST_PCHECK(fd >= 0);
  TEST_PCHECK(write(fd, contents.data(), contents.size()) ==
              static_cast<ssize_t>(contents.size()));
  TEST_PCHECK(close(fd) == 0);
}

// SwitchToUidAndGid sets every UID and GID of the calling process to id.
void SwitchToUidAndGid(int id) {
  TEST_PCHECK(setresgid(id, id, id) == 0);
  TEST_PCHECK(setresuid(id, id, id) == 0);
}

// LowerNofileErrno lowers the RLIMIT_NOFILE of pid with prlimit64(2) and
// returns 0 on success and errno otherwise.
int LowerNofileErrno(pid_t pid) {
  struct rlimit lower = {64, 64};
  if (syscall(SYS_prlimit64, pid, RLIMIT_NOFILE, &lower, nullptr) == 0) {
    return 0;
  }
  return errno;
}

// WaitExitStatus waits for pid and returns its exit status.
int WaitExitStatus(pid_t pid) {
  int status;
  TEST_PCHECK(RetryEINTR(waitpid)(pid, &status, 0) == pid);
  TEST_CHECK(WIFEXITED(status));
  return WEXITSTATUS(status);
}

// PrlimitFromPidNamespaceOwner returns the result of LowerNofileErrno from the
// root of a user namespace, which owns a PID namespace, on a root process of
// the initial user namespace that joined that PID namespace. It must run in a
// forked process with every capability in the initial user namespace.
int PrlimitFromPidNamespaceOwner() {
  int owner_pid[2], target_pid[2], result[2], release[2];
  TEST_PCHECK(pipe(owner_pid) == 0);
  TEST_PCHECK(pipe(target_pid) == 0);
  TEST_PCHECK(pipe(result) == 0);
  TEST_PCHECK(pipe(release) == 0);

  pid_t creator = fork();
  if (creator == 0) {
    close(owner_pid[0]);
    close(target_pid[1]);
    close(result[0]);
    close(release[1]);
    SwitchToUidAndGid(kNamespaceRootUid);
    // Changing credentials makes the process non-dumpable, which leaves its
    // /proc/self files owned by root.
    TEST_PCHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    TEST_PCHECK(unshare(CLONE_NEWUSER | CLONE_NEWPID) == 0);
    WriteFile("/proc/self/setgroups", "deny");
    WriteFile("/proc/self/uid_map",
              absl::StrCat("0 ", kNamespaceRootUid, " 1"));
    WriteFile("/proc/self/gid_map",
              absl::StrCat("0 ", kNamespaceRootUid, " 1"));
    // The owner is the first process of the new PID namespace. It stays until
    // the caller releases it, since its exit kills the target.
    pid_t owner = fork();
    if (owner == 0) {
      close(owner_pid[1]);
      pid_t target;
      TEST_PCHECK(RetryEINTR(read)(target_pid[0], &target, sizeof(target)) ==
                  sizeof(target));
      int err = LowerNofileErrno(target);
      TEST_PCHECK(write(result[1], &err, sizeof(err)) == sizeof(err));
      char c;
      TEST_PCHECK(read(release[0], &c, 1) == 0);
      _exit(0);
    }
    TEST_PCHECK(owner > 0);
    TEST_PCHECK(write(owner_pid[1], &owner, sizeof(owner)) == sizeof(owner));
    _exit(WaitExitStatus(owner));
  }
  TEST_PCHECK(creator > 0);
  close(owner_pid[1]);
  close(target_pid[0]);
  close(result[1]);
  close(release[0]);

  pid_t owner;
  TEST_PCHECK(RetryEINTR(read)(owner_pid[0], &owner, sizeof(owner)) ==
              sizeof(owner));
  pid_t joiner = fork();
  if (joiner == 0) {
    close(release[1]);
    int ns = open(absl::StrCat("/proc/", owner, "/ns/pid").c_str(), O_RDONLY);
    TEST_PCHECK(ns >= 0);
    TEST_PCHECK(setns(ns, CLONE_NEWPID) == 0);
    pid_t target = fork();
    if (target == 0) {
      pid_t self = getpid();
      TEST_PCHECK(write(target_pid[1], &self, sizeof(self)) == sizeof(self));
      pause();
      _exit(0);
    }
    TEST_PCHECK(target > 0);
    close(target_pid[1]);
    // The target dies with the owner, which ends its PID namespace.
    TEST_PCHECK(RetryEINTR(waitpid)(target, nullptr, 0) == target);
    _exit(0);
  }
  TEST_PCHECK(joiner > 0);
  close(target_pid[1]);

  int err;
  TEST_PCHECK(RetryEINTR(read)(result[0], &err, sizeof(err)) == sizeof(err));
  close(release[1]);
  TEST_CHECK(WaitExitStatus(creator) == 0);
  TEST_CHECK(WaitExitStatus(joiner) == 0);
  return err;
}

// PrlimitIntoOwnedUserNamespace returns the result of LowerNofileErrno from a
// process without capabilities on a process with another UID in a user
// namespace that the caller's UID owns. It must run in a forked process with
// every capability in the initial user namespace.
int PrlimitIntoOwnedUserNamespace() {
  int unshared[2], mapped[2], ready[2], release[2];
  TEST_PCHECK(pipe(unshared) == 0);
  TEST_PCHECK(pipe(mapped) == 0);
  TEST_PCHECK(pipe(ready) == 0);
  TEST_PCHECK(pipe(release) == 0);

  pid_t target = fork();
  if (target == 0) {
    close(unshared[0]);
    close(mapped[1]);
    close(ready[0]);
    close(release[1]);
    SwitchToUidAndGid(kNamespaceRootUid);
    TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
    char c = 'u';
    TEST_PCHECK(write(unshared[1], &c, 1) == 1);
    TEST_PCHECK(read(mapped[0], &c, 1) == 1);
    SwitchToUidAndGid(0);
    TEST_PCHECK(write(ready[1], &c, 1) == 1);
    TEST_PCHECK(read(release[0], &c, 1) == 0);
    _exit(0);
  }
  TEST_PCHECK(target > 0);
  close(unshared[1]);
  close(mapped[0]);
  close(ready[1]);
  close(release[0]);

  char c;
  TEST_PCHECK(RetryEINTR(read)(unshared[0], &c, 1) == 1);
  // Map root in the target's user namespace to a UID and GID that differ
  // from the caller's.
  WriteFile(absl::StrCat("/proc/", target, "/uid_map"),
            absl::StrCat("0 ", kNestedRootUid, " 1"));
  WriteFile(absl::StrCat("/proc/", target, "/gid_map"),
            absl::StrCat("0 ", kNestedRootUid, " 1"));
  TEST_PCHECK(write(mapped[1], &c, 1) == 1);
  TEST_PCHECK(RetryEINTR(read)(ready[0], &c, 1) == 1);

  pid_t caller = fork();
  if (caller == 0) {
    close(release[1]);
    SwitchToUidAndGid(kNamespaceRootUid);
    _exit(LowerNofileErrno(target));
  }
  TEST_PCHECK(caller > 0);
  int result = WaitExitStatus(caller);
  close(release[1]);
  TEST_CHECK(WaitExitStatus(target) == 0);
  return result;
}

// prlimit64(2) lets a caller whose IDs do not match the target's change the
// target's limits only with CAP_SYS_RESOURCE in the target's user namespace,
// whichever user namespace owns the caller's PID namespace.
TEST(RlimitTest, PrlimitChecksCapabilityInTargetUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));

  struct {
    const char* name;
    int (*prlimit_errno)();
    int expected_errno;
  } const cases[] = {
      {"caller's user namespace owns the PID namespace, target's does not",
       PrlimitFromPidNamespaceOwner, EPERM},
      {"caller owns the target's user namespace, not the PID namespace",
       PrlimitIntoOwnedUserNamespace, 0},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] { TEST_CHECK(c.prlimit_errno() == c.expected_errno); };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

// prlimit64(2) fails with ESRCH for a negative pid, and with EPERM for a
// target the caller may not change before it checks the resource.
TEST(RlimitTest, PrlimitChecksTargetBeforeResource) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kNamespaceRootUid)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/gid_map", kNamespaceRootUid)));

  constexpr int kUnknownResource = 100;
  struct {
    const char* name;
    bool other_uid_target;
    pid_t pid;
    int resource;
    int expected_errno;
  } const cases[] = {
      {"unknown resource on self", false, 0, kUnknownResource, EINVAL},
      {"unknown resource on another UID", true, 0, kUnknownResource, EPERM},
      {"negative pid", false, -1, RLIMIT_NOFILE, ESRCH},
      {"negative pid, unknown resource", false, -1, kUnknownResource, ESRCH},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto fn = [&c] {
      pid_t pid = c.pid;
      BlockedChild other = {0, -1};
      if (c.other_uid_target) {
        other = TEST_CHECK_NO_ERRNO_AND_VALUE(
            ForkBlockedChild([] { SwitchToUidAndGid(kNamespaceRootUid); }));
        pid = other.pid;
      }
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_RESOURCE, false));
      struct rlimit old = {};
      TEST_CHECK_ERRNO(syscall(SYS_prlimit64, pid, c.resource, nullptr, &old),
                       c.expected_errno);
      if (c.other_uid_target) {
        TEST_CHECK(TEST_CHECK_NO_ERRNO_AND_VALUE(ReleaseBlockedChild(other)) ==
                   0);
      }
    };
    EXPECT_THAT(InForkedProcess(fn), IsPosixErrorOkAndHolds(0));
  }
}

TEST(RlimitTest, RlimitNProc) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));

  // The native test can be run in a user namespace without a mapping for
  // kNobody or there can be other processes that are running from the kNobody
  // user.
  SKIP_IF(GvisorPlatform() == Platform::kNative);

  // Run the test in a sub-thread to avoid changing UID of the current thread.
  ScopedThread([&] {
    constexpr int kNobody = 65534;
    EXPECT_THAT(syscall(SYS_setuid, kNobody), SyscallSucceeds());

    struct rlimit rl = {};
    EXPECT_THAT(getrlimit(RLIMIT_NPROC, &rl), SyscallSucceeds());

    constexpr int kNProc = 10;
    rl.rlim_cur = kNProc;
    EXPECT_THAT(setrlimit(RLIMIT_NPROC, &rl), SyscallSucceeds());

    constexpr int kIterations = 2;
    // Run test actions a few times to check that processes are not leaked.
    for (int iter = 0; iter < kIterations; iter++) {
      pid_t pids[kNProc];
      for (int i = 0; i < kNProc; i++) {
        pid_t pid = fork();
        if (pid == 0) {
          // Child process: Wait passively until the parent terminates us.
          while (true) {
            pause();
          }
        }
        // Parent process: Record the child's PID and continue the test.
        EXPECT_THAT(pid, SyscallSucceeds());
        pids[i] = pid;
      }
      auto cleanup = Cleanup([pids] {
        for (int i = 0; i < kNProc; i++) {
          if (pids[i] < 0) {
            continue;
          }
          EXPECT_THAT(kill(pids[i], SIGKILL), SyscallSucceeds());
          EXPECT_THAT(waitpid(pids[i], nullptr, 0), SyscallSucceeds());
        }
      });
      pid_t pid = fork();
      if (pid == 0) {
        _exit(1);
      }
      EXPECT_THAT(pid, SyscallFailsWithErrno(EAGAIN));
    }
  }).Join();
}

TEST(RlimitTest, SetRlimitRtPrio) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct rlimit old_rl = {};
  EXPECT_THAT(getrlimit(RLIMIT_RTPRIO, &old_rl), SyscallSucceeds());

  struct rlimit rl = {
      .rlim_cur = 5,
      .rlim_max = 10,
  };
  int const ret = setrlimit(RLIMIT_RTPRIO, &rl);
  if (ret == -1 && rl.rlim_max > old_rl.rlim_max) {
    // In a non-init user namespace, raising rlim_max above the current hard
    // limit fails with EPERM because CAP_SYS_RESOURCE is required in the
    // initial user namespace.
    EXPECT_EQ(errno, EPERM);
    return;
  }
  EXPECT_THAT(ret, SyscallSucceeds());

  EXPECT_THAT(getrlimit(RLIMIT_RTPRIO, &rl), SyscallSucceeds());
  EXPECT_EQ(rl.rlim_cur, 5);
  EXPECT_EQ(rl.rlim_max, 10);
}

TEST(RlimitTest, SetRlimitMsgqueue) {
  struct rlimit rl = {};
  ASSERT_THAT(getrlimit(RLIMIT_MSGQUEUE, &rl), SyscallSucceeds());
  EXPECT_THAT(setrlimit(RLIMIT_MSGQUEUE, &rl), SyscallSucceeds());

  if (rl.rlim_cur > 0) {
    rl.rlim_cur--;
  }
  EXPECT_THAT(setrlimit(RLIMIT_MSGQUEUE, &rl), SyscallSucceeds());

  struct rlimit got = {};
  EXPECT_THAT(getrlimit(RLIMIT_MSGQUEUE, &got), SyscallSucceeds());
  EXPECT_EQ(got.rlim_cur, rl.rlim_cur);
  EXPECT_EQ(got.rlim_max, rl.rlim_max);
}

TEST(RlimitTest, ParseProcPidLimits) {
  auto proc_self_limits =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/self/limits"));
  auto entries = ASSERT_NO_ERRNO_AND_VALUE(ParseProcLimits(proc_self_limits));
  EXPECT_EQ(entries.size(), LimitTypes.size());
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
