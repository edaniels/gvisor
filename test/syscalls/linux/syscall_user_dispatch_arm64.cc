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
#include <linux/prctl.h>
#include <sys/prctl.h>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_ON 1
#endif

namespace gvisor {
namespace testing {

namespace {

// gVisor implements syscall user dispatch only on amd64, so
// prctl(PR_SET_SYSCALL_USER_DISPATCH) fails with EINVAL on arm64. Linux does
// the same on architectures without generic syscall entry, which the test does
// not assume of the host kernel. The call runs in a child process, since
// dispatch with a null selector diverts every later syscall.
TEST(SyscallUserDispatchTest, FailsWithEinval) {
  SKIP_IF(!IsRunningOnGvisor());
  EXPECT_THAT(InForkedProcess([] {
                TEST_CHECK_ERRNO(prctl(PR_SET_SYSCALL_USER_DISPATCH,
                                       PR_SYS_DISPATCH_ON, 0, 0, 0),
                                 EINVAL);
              }),
              IsPosixErrorOkAndHolds(0));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
