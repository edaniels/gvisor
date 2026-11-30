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

#include <fcntl.h>
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/rlimit_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

using ::testing::_;

namespace gvisor {
namespace testing {

namespace {

PosixErrorOr<bool> CanMlock() {
  struct rlimit rlim;
  if (getrlimit(RLIMIT_MEMLOCK, &rlim) < 0) {
    return PosixError(errno, "getrlimit(RLIMIT_MEMLOCK)");
  }
  if (rlim.rlim_cur != 0) {
    return true;
  }
  return HaveCapability(CAP_IPC_LOCK);
}

// Returns true if the page containing addr is mlocked.
bool IsPageMlocked(uintptr_t addr) {
  // This relies on msync(MS_INVALIDATE) interacting correctly with mlocked
  // pages, which is tested for by the MsyncInvalidate case below.
  int const rv = msync(reinterpret_cast<void*>(addr & ~(kPageSize - 1)),
                       kPageSize, MS_ASYNC | MS_INVALIDATE);
  if (rv == 0) {
    return false;
  }
  // This uses TEST_PCHECK_MSG since it's used in subprocesses.
  TEST_PCHECK_MSG(errno == EBUSY, "msync failed with unexpected errno");
  return true;
}

TEST(MlockTest, Basic) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
}

TEST(MlockTest, ProtNone) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()),
              SyscallFailsWithErrno(ENOMEM));
  // ENOMEM is returned because mlock can't populate the page, but it's still
  // considered locked.
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
}

TEST(MlockTest, MadviseDontneed) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_THAT(madvise(mapping.ptr(), mapping.len(), MADV_DONTNEED),
              SyscallFailsWithErrno(EINVAL));
}

TEST(MlockTest, MsyncInvalidate) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_THAT(msync(mapping.ptr(), mapping.len(), MS_ASYNC | MS_INVALIDATE),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(msync(mapping.ptr(), mapping.len(), MS_SYNC | MS_INVALIDATE),
              SyscallFailsWithErrno(EBUSY));
}

TEST(MlockTest, Fork) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
  EXPECT_THAT(
      InForkedProcess([&] { TEST_CHECK(!IsPageMlocked(mapping.addr())); }),
      IsPosixErrorOkAndHolds(0));
}

TEST(MlockTest, RlimitMemlockZero) {
  AutoCapability cap(CAP_IPC_LOCK, false);
  Cleanup reset_rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_MEMLOCK, 0));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()),
              SyscallFailsWithErrno(EPERM));
}

TEST(MlockTest, RlimitMemlockInsufficient) {
  AutoCapability cap(CAP_IPC_LOCK, false);
  Cleanup reset_rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_MEMLOCK, kPageSize));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(2 * kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()),
              SyscallFailsWithErrno(ENOMEM));
}

TEST(MunlockTest, Basic) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(munlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
}

TEST(MunlockTest, NotLocked) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  EXPECT_THAT(munlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
}

// There is currently no test for mlockall(MCL_CURRENT) because the default
// RLIMIT_MEMLOCK of 64 KB is insufficient to actually invoke
// mlockall(MCL_CURRENT).

TEST(MlockallTest, Future) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));

  // Run this test in a separate (single-threaded) subprocess to ensure that a
  // background thread doesn't try to mmap a large amount of memory, fail due
  // to hitting RLIMIT_MEMLOCK, and explode the process violently.
  auto const do_test = [] {
    auto const mapping =
        MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE).ValueOrDie();
    TEST_CHECK(!IsPageMlocked(mapping.addr()));
    TEST_PCHECK(mlockall(MCL_FUTURE) == 0);
    // Ensure that mlockall(MCL_FUTURE) is turned off before the end of the
    // test, as otherwise mmaps may fail unexpectedly.
    Cleanup do_munlockall([] { TEST_PCHECK(munlockall() == 0); });
    auto const mapping2 =
        MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE).ValueOrDie();
    TEST_CHECK(IsPageMlocked(mapping2.addr()));
    // Fire munlockall() and check that it disables mlockall(MCL_FUTURE).
    do_munlockall.Release()();
    auto const mapping3 =
        MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE).ValueOrDie();
    TEST_CHECK(!IsPageMlocked(mapping2.addr()));
  };
  EXPECT_THAT(InForkedProcess(do_test), IsPosixErrorOkAndHolds(0));
}

TEST(MunlockallTest, Basic) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED));
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(munlockall(), SyscallSucceeds());
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
}

#ifndef SYS_mlock2
#if defined(__x86_64__)
#define SYS_mlock2 325
#elif defined(__aarch64__)
#define SYS_mlock2 284
#endif
#endif

#ifndef MLOCK_ONFAULT
#define MLOCK_ONFAULT 0x01  // Linux: include/uapi/asm-generic/mman-common.h
#endif

#ifdef SYS_mlock2

int mlock2(void const* addr, size_t len, int flags) {
  return syscall(SYS_mlock2, addr, len, flags);
}

TEST(Mlock2Test, NoFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock2(mapping.ptr(), mapping.len(), 0), SyscallSucceeds());
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
}

TEST(Mlock2Test, MlockOnfault) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
  ASSERT_THAT(mlock2(mapping.ptr(), mapping.len(), MLOCK_ONFAULT),
              SyscallSucceeds());
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
}

TEST(Mlock2Test, UnknownFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  EXPECT_THAT(mlock2(mapping.ptr(), mapping.len(), ~0),
              SyscallFailsWithErrno(EINVAL));
}

#endif  // defined(SYS_mlock2)

TEST(MapLockedTest, Basic) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED));
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));
  EXPECT_THAT(munlock(mapping.ptr(), mapping.len()), SyscallSucceeds());
  EXPECT_FALSE(IsPageMlocked(mapping.addr()));
}

TEST(MapLockedTest, RlimitMemlockZero) {
  AutoCapability cap(CAP_IPC_LOCK, false);
  Cleanup reset_rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_MEMLOCK, 0));
  EXPECT_THAT(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED),
      PosixErrorIs(EPERM, _));
}

TEST(MapLockedTest, RlimitMemlockInsufficient) {
  AutoCapability cap(CAP_IPC_LOCK, false);
  Cleanup reset_rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_MEMLOCK, kPageSize));
  EXPECT_THAT(
      MmapAnon(2 * kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED),
      PosixErrorIs(EAGAIN, _));
}

TEST(MremapLockedTest, Basic) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED));
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));

  void* addr = mremap(mapping.ptr(), mapping.len(), 2 * mapping.len(),
                      MREMAP_MAYMOVE, nullptr);
  if (addr == MAP_FAILED) {
    FAIL() << "mremap failed: " << errno << " (" << strerror(errno) << ")";
  }
  mapping.release();
  mapping.reset(addr, 2 * mapping.len());
  EXPECT_TRUE(IsPageMlocked(reinterpret_cast<uintptr_t>(addr)));
}

TEST(MremapLockedTest, RlimitMemlockZero) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED));
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));

  AutoCapability cap(CAP_IPC_LOCK, false);
  Cleanup reset_rlimit =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSetSoftRlimit(RLIMIT_MEMLOCK, 0));
  void* addr = mremap(mapping.ptr(), mapping.len(), 2 * mapping.len(),
                      MREMAP_MAYMOVE, nullptr);
  EXPECT_TRUE(addr == MAP_FAILED && errno == EAGAIN)
      << "addr = " << addr << ", errno = " << errno;
}

TEST(MremapLockedTest, RlimitMemlockInsufficient) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  auto mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED));
  EXPECT_TRUE(IsPageMlocked(mapping.addr()));

  AutoCapability cap(CAP_IPC_LOCK, false);
  Cleanup reset_rlimit = ASSERT_NO_ERRNO_AND_VALUE(
      ScopedSetSoftRlimit(RLIMIT_MEMLOCK, mapping.len()));
  void* addr = mremap(mapping.ptr(), mapping.len(), 2 * mapping.len(),
                      MREMAP_MAYMOVE, nullptr);
  EXPECT_TRUE(addr == MAP_FAILED && errno == EAGAIN)
      << "addr = " << addr << ", errno = " << errno;
}

// PopulateMethod is how MapAndPopulate populates the second page of a private
// file mapping.
enum class PopulateMethod {
  // kMapPopulate maps both pages with MAP_POPULATE.
  kMapPopulate,
  // kMapLocked maps both pages with MAP_LOCKED.
  kMapLocked,
  // kMlock maps both pages and locks them with mlock().
  kMlock,
  // kMremapLockedInPlace locks the first page with mlock() and grows its
  // mapping in place with mremap().
  kMremapLockedInPlace,
  // kMremapLockedMoved locks the first page with mlock() and grows its mapping
  // with mremap() while moving it.
  kMremapLockedMoved,
  // kMlockThenMprotect maps both pages read-only, locks them with mlock() and
  // sets their protection with mprotect().
  kMlockThenMprotect,
  // kMlockOnfaultThenMprotect maps both pages read-only, locks them with
  // mlock2(MLOCK_ONFAULT) and sets their protection with mprotect().
  kMlockOnfaultThenMprotect,
  // kMprotect maps both pages read-only and sets their protection with
  // mprotect().
  kMprotect,
};

// MapAndPopulate maps the first two pages of fd privately with protection prot,
// populates the second page with method and returns the mapping.
PosixErrorOr<Mapping> MapAndPopulate(PopulateMethod method, int fd, int prot) {
  switch (method) {
    case PopulateMethod::kMapPopulate:
      return Mmap(nullptr, 2 * kPageSize, prot, MAP_PRIVATE | MAP_POPULATE, fd,
                  0);
    case PopulateMethod::kMapLocked:
      return Mmap(nullptr, 2 * kPageSize, prot, MAP_PRIVATE | MAP_LOCKED, fd,
                  0);
    case PopulateMethod::kMlock: {
      ASSIGN_OR_RETURN_ERRNO(Mapping mapping, Mmap(nullptr, 2 * kPageSize, prot,
                                                   MAP_PRIVATE, fd, 0));
      if (mlock(mapping.ptr(), mapping.len()) != 0) {
        return PosixError(errno, "mlock");
      }
      return mapping;
    }
    case PopulateMethod::kMremapLockedInPlace: {
      // Map both pages and unmap the second, so that the mapping of the first
      // can grow back over it in place.
      ASSIGN_OR_RETURN_ERRNO(Mapping mapping, Mmap(nullptr, 2 * kPageSize, prot,
                                                   MAP_PRIVATE, fd, 0));
      void* const second_page =
          reinterpret_cast<void*>(mapping.addr() + kPageSize);
      if (munmap(second_page, kPageSize) != 0) {
        return PosixError(errno, "munmap");
      }
      if (mlock(mapping.ptr(), kPageSize) != 0) {
        return PosixError(errno, "mlock");
      }
      if (mremap(mapping.ptr(), kPageSize, 2 * kPageSize, 0) == MAP_FAILED) {
        return PosixError(errno, "mremap");
      }
      return mapping;
    }
    case PopulateMethod::kMremapLockedMoved: {
      ASSIGN_OR_RETURN_ERRNO(
          Mapping mapping, Mmap(nullptr, kPageSize, prot, MAP_PRIVATE, fd, 0));
      if (mlock(mapping.ptr(), kPageSize) != 0) {
        return PosixError(errno, "mlock");
      }
      ASSIGN_OR_RETURN_ERRNO(Mapping destination,
                             MmapAnon(2 * kPageSize, PROT_NONE, MAP_PRIVATE));
      if (mremap(mapping.ptr(), kPageSize, 2 * kPageSize,
                 MREMAP_MAYMOVE | MREMAP_FIXED,
                 destination.ptr()) == MAP_FAILED) {
        return PosixError(errno, "mremap");
      }
      mapping.release();
      return destination;
    }
    case PopulateMethod::kMlockThenMprotect:
    case PopulateMethod::kMlockOnfaultThenMprotect:
    case PopulateMethod::kMprotect: {
      ASSIGN_OR_RETURN_ERRNO(
          Mapping mapping,
          Mmap(nullptr, 2 * kPageSize, PROT_READ, MAP_PRIVATE, fd, 0));
      if (method == PopulateMethod::kMlockThenMprotect &&
          mlock(mapping.ptr(), mapping.len()) != 0) {
        return PosixError(errno, "mlock");
      }
      if (method == PopulateMethod::kMlockOnfaultThenMprotect) {
#ifdef SYS_mlock2
        if (mlock2(mapping.ptr(), mapping.len(), MLOCK_ONFAULT) != 0) {
          return PosixError(errno, "mlock2");
        }
#else
        return PosixError(ENOSYS, "mlock2");
#endif  // defined(SYS_mlock2)
      }
      if (mprotect(mapping.ptr(), mapping.len(), prot) != 0) {
        return PosixError(errno, "mprotect");
      }
      return mapping;
    }
  }
  return PosixError(EINVAL, "unknown PopulateMethod");
}

// Populating a private file mapping that allows writes copies its pages on
// write, as Linux's populate_vma_page_range() does, so a later write to the
// file is not seen through the mapping. So does making a locked private mapping
// writable with mprotect(), as Linux's mprotect_fixup() does. Populating a
// read-only private mapping leaves its pages shared with the file, and so does
// making a private mapping writable when it is unlocked or locked on fault.
TEST(PopulateTest, CopiesWritablePrivateFilePages) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  struct PopulateCase {
    const char* name;
    PopulateMethod method;
    int prot;
    bool want_copied;
  };
  for (const PopulateCase& tc : std::vector<PopulateCase>{
           {"MAP_POPULATE writable", PopulateMethod::kMapPopulate,
            PROT_READ | PROT_WRITE, true},
           {"MAP_POPULATE read-only", PopulateMethod::kMapPopulate, PROT_READ,
            false},
           {"MAP_LOCKED writable", PopulateMethod::kMapLocked,
            PROT_READ | PROT_WRITE, true},
           {"mlock writable", PopulateMethod::kMlock, PROT_READ | PROT_WRITE,
            true},
           {"mlock read-only", PopulateMethod::kMlock, PROT_READ, false},
           {"mremap locked in place writable",
            PopulateMethod::kMremapLockedInPlace, PROT_READ | PROT_WRITE, true},
           {"mremap locked moved writable", PopulateMethod::kMremapLockedMoved,
            PROT_READ | PROT_WRITE, true},
           {"mprotect writable after mlock", PopulateMethod::kMlockThenMprotect,
            PROT_READ | PROT_WRITE, true},
           {"mprotect writable after mlock on fault",
            PopulateMethod::kMlockOnfaultThenMprotect, PROT_READ | PROT_WRITE,
            false},
           {"mprotect writable unlocked", PopulateMethod::kMprotect,
            PROT_READ | PROT_WRITE, false},
       }) {
    SCOPED_TRACE(tc.name);
    auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
        GetAbsoluteTestTmpdir(), std::string(2 * kPageSize, '\0'), 0644));
    auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
    auto const shared = ASSERT_NO_ERRNO_AND_VALUE(
        Mmap(nullptr, 2 * kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED,
             fd.get(), 0));
    auto const priv =
        ASSERT_NO_ERRNO_AND_VALUE(MapAndPopulate(tc.method, fd.get(), tc.prot));
    static_cast<volatile char*>(shared.ptr())[kPageSize] = 1;
    EXPECT_EQ(static_cast<volatile char*>(priv.ptr())[kPageSize],
              tc.want_copied ? 0 : 1);
  }
}

// OpenOnePageFile returns a file of one page, a memfd if memfd is true and else
// a file at path.
PosixErrorOr<FileDescriptor> OpenOnePageFile(bool memfd,
                                             const std::string& path) {
  if (!memfd) {
    return Open(path, O_RDWR);
  }
  int const fd = syscall(SYS_memfd_create, "mlock_test", 0);
  if (fd < 0) {
    return PosixError(errno, "memfd_create");
  }
  FileDescriptor file(fd);
  if (ftruncate(file.get(), kPageSize) != 0) {
    return PosixError(errno, "ftruncate");
  }
  return file;
}

// Populating a private file mapping that allows writes and extends past the end
// of its file copies the pages before the end of the file on write, as Linux's
// populate_vma_page_range() copies every page before the one it cannot fault
// in. mlock() of such a mapping fails with ENOMEM.
TEST(PopulateTest, CopiesWritablePrivatePagesBeforeEndOfFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanMlock()));
  struct EndOfFileCase {
    const char* name;
    // flags are the mmap flags of the private mapping besides MAP_PRIVATE.
    int flags;
    // If mlocked is true, the private mapping is locked with mlock() after it
    // is mapped.
    bool mlocked;
    bool memfd;
  };
  for (const EndOfFileCase& tc : std::vector<EndOfFileCase>{
           {"MAP_POPULATE file", MAP_POPULATE, false, false},
           {"MAP_POPULATE memfd", MAP_POPULATE, false, true},
           {"MAP_LOCKED file", MAP_LOCKED, false, false},
           {"MAP_LOCKED memfd", MAP_LOCKED, false, true},
           {"mlock file", 0, true, false},
           {"mlock memfd", 0, true, true},
       }) {
    SCOPED_TRACE(tc.name);
    auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
        GetAbsoluteTestTmpdir(), std::string(kPageSize, '\0'), 0644));
    auto const fd =
        ASSERT_NO_ERRNO_AND_VALUE(OpenOnePageFile(tc.memfd, file.path()));
    auto const shared = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
        nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));
    auto const priv = ASSERT_NO_ERRNO_AND_VALUE(
        Mmap(nullptr, 2 * kPageSize, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | tc.flags, fd.get(), 0));
    if (tc.mlocked) {
      EXPECT_THAT(mlock(priv.ptr(), priv.len()), SyscallFailsWithErrno(ENOMEM));
    }
    static_cast<volatile char*>(shared.ptr())[0] = 1;
    EXPECT_EQ(static_cast<volatile char*>(priv.ptr())[0], 0);
  }
}

// mlockall(MCL_CURRENT) copies the pages of a private file mapping that allows
// writes, as mlock() does.
TEST(MlockallTest, CurrentCopiesWritablePrivateFilePages) {
  // Lock all of a process's memory only with CAP_IPC_LOCK, since the default
  // RLIMIT_MEMLOCK is too small for it.
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_IPC_LOCK)));
  auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), std::string(kPageSize, '\0'), 0644));
  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
  auto const shared = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
      nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));
  auto const priv = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
      nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd.get(), 0));
  // Lock memory in a subprocess so that the test process stays unlocked.
  auto const do_test = [&] {
    TEST_PCHECK(mlockall(MCL_CURRENT) == 0);
    static_cast<volatile char*>(shared.ptr())[0] = 1;
    TEST_CHECK(static_cast<volatile char*>(priv.ptr())[0] == 0);
  };
  EXPECT_THAT(InForkedProcess(do_test), IsPosixErrorOkAndHolds(0));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
