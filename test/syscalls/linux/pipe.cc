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
#include <fcntl.h> /* Obtain O_* constant definitions */
#include <linux/futex.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <syscall.h>
#include <unistd.h>

#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/synchronization/notification.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

// Used as a non-zero sentinel value, below.
constexpr int kTestValue = 0x12345678;

// Used for synchronization in race tests.
const absl::Duration syncDelay = absl::Seconds(2);

std::atomic<int> global_num_signals_received = 0;
void SigRecordingHandler(int signum, siginfo_t* siginfo,
                         void* unused_ucontext) {
  global_num_signals_received++;
  ASSERT_THAT(syscall(SYS_futex, &global_num_signals_received,
                      FUTEX_WAKE | FUTEX_PRIVATE_FLAG, INT_MAX, 0, 0, 0),
              SyscallSucceeds());
}

PosixErrorOr<Cleanup> RegisterSignalHandler(int signum) {
  global_num_signals_received = 0;
  struct sigaction handler;
  handler.sa_sigaction = SigRecordingHandler;
  sigemptyset(&handler.sa_mask);
  handler.sa_flags = SA_SIGINFO;
  return ScopedSigaction(signum, handler);
}

void WaitForSignalDelivery(int expected) {
  while (1) {
    int v = global_num_signals_received;
    if (v >= expected) {
      break;
    }
    RetryEINTR(syscall)(SYS_futex, &global_num_signals_received,
                        FUTEX_WAIT | FUTEX_PRIVATE_FLAG, v, 0, 0, 0);
  }
}

// WaitUntilSleeping waits up to 5 seconds for the thread whose TID tid holds,
// once it is not 0, to sleep. It returns true if the thread sleeps in time.
bool WaitUntilSleeping(std::atomic<pid_t> const& tid) {
  absl::Time const deadline = absl::Now() + absl::Seconds(5);
  while (absl::Now() < deadline) {
    pid_t const t = tid.load();
    if (t != 0) {
      PosixErrorOr<std::string> const contents =
          GetContents(absl::StrCat("/proc/self/task/", t, "/stat"));
      if (contents.ok()) {
        std::string const& stat = contents.ValueOrDie();
        size_t const end = stat.rfind(')');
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

struct PipeCreator {
  std::string name_;

  // void (fds, is_blocking, is_namedpipe).
  std::function<void(int[2], bool*, bool*)> create_;
};

class PipeTest : public ::testing::TestWithParam<PipeCreator> {
 public:
  static void SetUpTestSuite() {
    // Tests intentionally generate SIGPIPE.
    TEST_PCHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  }

  // Initializes rfd_ and wfd_ as a blocking pipe.
  //
  // The return value indicates success: the test should be skipped otherwise.
  bool CreateBlocking() { return create(true); }

  // Initializes rfd_ and wfd_ as a non-blocking pipe.
  //
  // The return value is per CreateBlocking.
  bool CreateNonBlocking() { return create(false); }

  // Returns true iff the pipe represents a named pipe.
  bool IsNamedPipe() const { return named_pipe_; }

  size_t Size() const {
    int s1 = fcntl(rfd_.get(), F_GETPIPE_SZ);
    int s2 = fcntl(wfd_.get(), F_GETPIPE_SZ);
    EXPECT_GT(s1, 0);
    EXPECT_GT(s2, 0);
    EXPECT_EQ(s1, s2);
    return static_cast<size_t>(s1);
  }

  static void TearDownTestSuite() {
    TEST_PCHECK(signal(SIGPIPE, SIG_DFL) != SIG_ERR);
  }

 private:
  bool create(bool wants_blocking) {
    // Generate the pipe.
    int fds[2] = {-1, -1};
    bool is_blocking = false;
    GetParam().create_(fds, &is_blocking, &named_pipe_);
    if (fds[0] < 0 || fds[1] < 0) {
      return false;
    }

    // Save descriptors.
    rfd_.reset(fds[0]);
    wfd_.reset(fds[1]);

    // Adjust blocking, if needed.
    if (!is_blocking && wants_blocking) {
      // Clear the blocking flag.
      EXPECT_THAT(fcntl(fds[0], F_SETFL, 0), SyscallSucceeds());
      EXPECT_THAT(fcntl(fds[1], F_SETFL, 0), SyscallSucceeds());
    } else if (is_blocking && !wants_blocking) {
      // Set the descriptors to blocking.
      EXPECT_THAT(fcntl(fds[0], F_SETFL, O_NONBLOCK), SyscallSucceeds());
      EXPECT_THAT(fcntl(fds[1], F_SETFL, O_NONBLOCK), SyscallSucceeds());
    }

    return true;
  }

 protected:
  FileDescriptor rfd_;
  FileDescriptor wfd_;

 private:
  bool named_pipe_ = false;
};

TEST_P(PipeTest, Inode) {
  SKIP_IF(!CreateBlocking());

  // Ensure that the inode number is the same for each end.
  struct stat rst;
  ASSERT_THAT(fstat(rfd_.get(), &rst), SyscallSucceeds());
  struct stat wst;
  ASSERT_THAT(fstat(wfd_.get(), &wst), SyscallSucceeds());
  EXPECT_EQ(rst.st_ino, wst.st_ino);
}

TEST_P(PipeTest, Permissions) {
  SKIP_IF(!CreateBlocking());

  // Attempt bad operations.
  int buf = kTestValue;
  ASSERT_THAT(write(rfd_.get(), &buf, sizeof(buf)),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(read(wfd_.get(), &buf, sizeof(buf)),
              SyscallFailsWithErrno(EBADF));
}

TEST_P(PipeTest, Flags) {
  SKIP_IF(!CreateBlocking());

  if (IsNamedPipe()) {
    // May be stubbed to zero; define locally.
    EXPECT_THAT(fcntl(rfd_.get(), F_GETFL),
                SyscallSucceedsWithValue(kOLargeFile | O_RDONLY));
    EXPECT_THAT(fcntl(wfd_.get(), F_GETFL),
                SyscallSucceedsWithValue(kOLargeFile | O_WRONLY));
  } else {
    EXPECT_THAT(fcntl(rfd_.get(), F_GETFL), SyscallSucceedsWithValue(O_RDONLY));
    EXPECT_THAT(fcntl(wfd_.get(), F_GETFL), SyscallSucceedsWithValue(O_WRONLY));
  }
}

TEST_P(PipeTest, Write) {
  SKIP_IF(!CreateBlocking());

  int wbuf = kTestValue;
  int rbuf = ~kTestValue;
  ASSERT_THAT(write(wfd_.get(), &wbuf, sizeof(wbuf)),
              SyscallSucceedsWithValue(sizeof(wbuf)));
  ASSERT_THAT(read(rfd_.get(), &rbuf, sizeof(rbuf)),
              SyscallSucceedsWithValue(sizeof(rbuf)));
  EXPECT_EQ(wbuf, rbuf);
}

TEST_P(PipeTest, WritePage) {
  SKIP_IF(!CreateBlocking());

  std::vector<char> wbuf(kPageSize);
  RandomizeBuffer(wbuf.data(), wbuf.size());
  std::vector<char> rbuf(wbuf.size());

  ASSERT_THAT(write(wfd_.get(), wbuf.data(), wbuf.size()),
              SyscallSucceedsWithValue(wbuf.size()));
  ASSERT_THAT(read(rfd_.get(), rbuf.data(), rbuf.size()),
              SyscallSucceedsWithValue(rbuf.size()));
  EXPECT_EQ(memcmp(rbuf.data(), wbuf.data(), wbuf.size()), 0);
}

TEST_P(PipeTest, NonBlocking) {
  SKIP_IF(!CreateNonBlocking());

  int wbuf = kTestValue;
  int rbuf = ~kTestValue;
  EXPECT_THAT(read(rfd_.get(), &rbuf, sizeof(rbuf)),
              SyscallFailsWithErrno(EWOULDBLOCK));
  ASSERT_THAT(write(wfd_.get(), &wbuf, sizeof(wbuf)),
              SyscallSucceedsWithValue(sizeof(wbuf)));

  ASSERT_THAT(read(rfd_.get(), &rbuf, sizeof(rbuf)),
              SyscallSucceedsWithValue(sizeof(rbuf)));
  EXPECT_EQ(wbuf, rbuf);
  EXPECT_THAT(read(rfd_.get(), &rbuf, sizeof(rbuf)),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

TEST(PipeTest, StatFS) {
  int fds[2];
  ASSERT_THAT(pipe(fds), SyscallSucceeds());
  struct statfs st;
  EXPECT_THAT(fstatfs(fds[0], &st), SyscallSucceeds());
  EXPECT_EQ(st.f_type, PIPEFS_MAGIC);
  EXPECT_EQ(st.f_bsize, getpagesize());
  EXPECT_EQ(st.f_namelen, NAME_MAX);
}

TEST(Pipe2Test, CloExec) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_CLOEXEC), SyscallSucceeds());
  EXPECT_THAT(fcntl(fds[0], F_GETFD), SyscallSucceedsWithValue(FD_CLOEXEC));
  EXPECT_THAT(fcntl(fds[1], F_GETFD), SyscallSucceedsWithValue(FD_CLOEXEC));
  EXPECT_THAT(close(fds[0]), SyscallSucceeds());
  EXPECT_THAT(close(fds[1]), SyscallSucceeds());
}

TEST(Pipe2Test, BadOptions) {
  int fds[2];
  EXPECT_THAT(pipe2(fds, 0xDEAD), SyscallFailsWithErrno(EINVAL));
}

// O_DIRECT selects packet mode for writes, so only the write end has it.
TEST(Pipe2Test, Direct) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_DIRECT), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  EXPECT_THAT(fcntl(rfd.get(), F_GETFL), SyscallSucceedsWithValue(O_RDONLY));
  EXPECT_THAT(fcntl(wfd.get(), F_GETFL),
              SyscallSucceedsWithValue(O_WRONLY | O_DIRECT));
}

// PacketPipe is a pipe whose write end is in packet mode. See pipe(7).
struct PacketPipe {
  FileDescriptor rfd;
  FileDescriptor wfd;
};

PosixErrorOr<PacketPipe> NewPacketPipe() {
  int fds[2];
  if (pipe2(fds, O_DIRECT | O_NONBLOCK) < 0) {
    return PosixError(errno, "pipe2(O_DIRECT | O_NONBLOCK)");
  }
  return PacketPipe{FileDescriptor(fds[0]), FileDescriptor(fds[1])};
}

// FillWithPackets writes one-byte packets to the packet pipe p until each of
// its buffers holds one.
PosixError FillWithPackets(PacketPipe const& p) {
  int const size = fcntl(p.wfd.get(), F_GETPIPE_SZ);
  if (size < 0) {
    return PosixError(errno, "fcntl(F_GETPIPE_SZ)");
  }
  for (int i = 0; i < size / static_cast<int>(kPageSize); i++) {
    if (write(p.wfd.get(), "x", 1) != 1) {
      return PosixError(errno, absl::StrCat("write of packet ", i));
    }
  }
  return NoError();
}

TEST(PacketPipeTest, ReadReturnsOnePacket) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(p.wfd.get(), "defg", 4), SyscallSucceedsWithValue(4));

  char buf[16] = {};
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "abc");
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(4));
  EXPECT_EQ(absl::string_view(buf, 4), "defg");
  EXPECT_THAT(read(p.rfd.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

// A read shorter than the packet discards the rest of the packet.
TEST(PacketPipeTest, ShortReadDiscardsRestOfPacket) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(write(p.wfd.get(), "hello", 5), SyscallSucceedsWithValue(5));
  ASSERT_THAT(write(p.wfd.get(), "xyz", 3), SyscallSucceedsWithValue(3));

  char buf[16] = {};
  ASSERT_THAT(read(p.rfd.get(), buf, 2), SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf, 2), "he");
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "xyz");
}

// A write longer than a page is split into packets of a page.
TEST(PacketPipeTest, LongWriteSplitsIntoPagePackets) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  const size_t size = kPageSize + 100;
  std::vector<char> wbuf(size, 'x');
  ASSERT_THAT(write(p.wfd.get(), wbuf.data(), size),
              SyscallSucceedsWithValue(size));

  std::vector<char> rbuf(size);
  EXPECT_THAT(read(p.rfd.get(), rbuf.data(), size),
              SyscallSucceedsWithValue(kPageSize));
  EXPECT_THAT(read(p.rfd.get(), rbuf.data(), size),
              SyscallSucceedsWithValue(100));
}

// Like any write, a packet mode write first appends len % PAGE_SIZE bytes to
// the last buffer of the pipe if that buffer holds stream data and has room for
// them. Those bytes are stream data.
TEST(PacketPipeTest, ShortPacketAfterStreamDataIsStreamData) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "xy", 2), SyscallSucceedsWithValue(2));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(p.wfd.get(), "de", 2), SyscallSucceedsWithValue(2));

  char buf[16] = {};
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(7));
  EXPECT_EQ(absl::string_view(buf, 7), "xyabcde");
}

// A packet that does not fit in the last stream buffer starts a new buffer and
// is a packet. A read returns the stream data before the packet with it, and
// discards the part of the packet that does not fit. A read that ends where
// the packet starts leaves the packet whole.
TEST(PacketPipeTest, PacketAfterFullStreamPageIsAPacket) {
  struct {
    const char* name;
    size_t read_size;
    // last_byte is the last byte that the first read returns.
    char last_byte;
    // packet_left is the part of the packet that the next read returns.
    absl::string_view packet_left;
  } const cases[] = {
      {"read into the packet", kPageSize + 1, 'a', ""},
      {"read of the stream data", kPageSize, 'x', "abc"},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
    std::vector<char> page(kPageSize, 'x');
    ASSERT_THAT(write(p.wfd.get(), page.data(), page.size()),
                SyscallSucceedsWithValue(kPageSize));
    ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                SyscallSucceeds());
    ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));

    std::vector<char> buf(kPageSize + 16);
    ASSERT_THAT(read(p.rfd.get(), buf.data(), c.read_size),
                SyscallSucceedsWithValue(c.read_size));
    EXPECT_EQ(buf[c.read_size - 1], c.last_byte);
    if (c.packet_left.empty()) {
      EXPECT_THAT(read(p.rfd.get(), buf.data(), buf.size()),
                  SyscallFailsWithErrno(EAGAIN));
    } else {
      ASSERT_THAT(read(p.rfd.get(), buf.data(), buf.size()),
                  SyscallSucceedsWithValue(c.packet_left.size()));
      EXPECT_EQ(absl::string_view(buf.data(), c.packet_left.size()),
                c.packet_left);
    }
  }
}

// Writes without O_DIRECT are a byte stream, also after a packet.
TEST(PacketPipeTest, StreamWritesAfterPacketAreOneRead) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "de", 2), SyscallSucceedsWithValue(2));
  ASSERT_THAT(write(p.wfd.get(), "fg", 2), SyscallSucceedsWithValue(2));

  char buf[16] = {};
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "abc");
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(4));
  EXPECT_EQ(absl::string_view(buf, 4), "defg");
}

// Each packet takes one of the pipe's page-sized buffers, so a pipe holds at
// most as many packets as it has pages, however small they are.
TEST(PacketPipeTest, PacketsFillTheBuffers) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_NO_ERRNO(FillWithPackets(p));
  EXPECT_THAT(write(p.wfd.get(), "x", 1), SyscallFailsWithErrno(EAGAIN));

  struct pollfd pfd = {.fd = p.wfd.get(), .events = POLLOUT};
  ASSERT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));

  char buf[16];
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(1));
  EXPECT_THAT(write(p.wfd.get(), "x", 1), SyscallSucceedsWithValue(1));
}

// Clearing O_DIRECT does not make a pipe writable while packets still fill
// every buffer.
TEST(PacketPipeTest, OrdinaryWriteReadinessAfterPacket) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, kPageSize),
              SyscallSucceedsWithValue(kPageSize));
  ASSERT_THAT(write(p.wfd.get(), "p", 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());

  struct pollfd pfd = {.fd = p.wfd.get(), .events = POLLOUT};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(write(p.wfd.get(), "s", 1), SyscallFailsWithErrno(EAGAIN));

  char buf[1];
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(1));
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLOUT);
  EXPECT_THAT(write(p.wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
}

// Restore preserves exact ordinary admission and the byte-ring views.
TEST(PacketPipeTest, RestorePreservesOrdinaryAdmission) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, kPageSize),
              SyscallSucceedsWithValue(kPageSize));
  struct pollfd initial = {.fd = p.wfd.get(), .events = POLLOUT};
  // Packet-mode readiness activates exact accounting without queuing data.
  ASSERT_THAT(poll(&initial, 1, 0), SyscallSucceedsWithValue(1));
  MaybeSave();
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());

  std::vector<char> data(3 * kPageSize / 4, 's');
  ASSERT_THAT(write(p.wfd.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(data.size()));
  struct pollfd pfd = {.fd = p.wfd.get(), .events = POLLOUT};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  std::vector<char> drained(kPageSize / 2);
  ASSERT_THAT(read(p.rfd.get(), drained.data(), drained.size()),
              SyscallSucceedsWithValue(drained.size()));
  EXPECT_THAT(write(p.wfd.get(), data.data(), data.size()),
              SyscallFailsWithErrno(EAGAIN));
}

// Ordinary writes and readiness use exact buffer accounting after a transfer.
TEST(PacketPipeTest, OrdinaryWriteAccountsForExactBuffers) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, 2 * kPageSize),
              SyscallSucceedsWithValue(2 * kPageSize));
  ASSERT_THAT(write(p.wfd.get(), "p", 1), SyscallSucceedsWithValue(1));
  int src_fds[2];
  ASSERT_THAT(pipe2(src_fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor src_rfd(src_fds[0]);
  FileDescriptor src_wfd(src_fds[1]);
  ASSERT_THAT(write(src_wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(tee(src_rfd.get(), p.wfd.get(), 1, SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(1));
  MaybeSave();
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());

  struct pollfd pfd = {.fd = p.wfd.get(), .events = POLLOUT};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(write(p.wfd.get(), "x", 1), SyscallFailsWithErrno(EAGAIN));

  char buf[2];
  ASSERT_THAT(read(p.rfd.get(), buf, 1), SyscallSucceedsWithValue(1));
  EXPECT_EQ(buf[0], 'p');
  ASSERT_THAT(read(p.rfd.get(), buf, 1), SyscallSucceedsWithValue(1));
  EXPECT_EQ(buf[0], 's');
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLOUT);
  EXPECT_THAT(write(p.wfd.get(), "x", 1), SyscallSucceedsWithValue(1));
}

// A packet needs a new buffer unless its first bytes can be appended to a
// mergeable stream buffer. Stream data already in the pipe counts against the
// pipe's buffer capacity even when it cannot be appended to.
TEST(PacketPipeTest, PacketWriteAccountsForStreamBuffer) {
  for (bool mergeable : {true, false}) {
    SCOPED_TRACE(mergeable ? "mergeable" : "unmergeable");
    int src_fds[2];
    int dst_fds[2];
    ASSERT_THAT(pipe2(src_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor src_rfd(src_fds[0]);
    FileDescriptor src_wfd(src_fds[1]);
    ASSERT_THAT(pipe2(dst_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor dst_rfd(dst_fds[0]);
    FileDescriptor dst_wfd(dst_fds[1]);
    ASSERT_THAT(fcntl(dst_wfd.get(), F_SETPIPE_SZ, kPageSize),
                SyscallSucceedsWithValue(kPageSize));
    ASSERT_THAT(write(src_wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
    if (mergeable) {
      ASSERT_THAT(write(dst_wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
    } else {
      ASSERT_THAT(tee(src_rfd.get(), dst_wfd.get(), 1, SPLICE_F_NONBLOCK),
                  SyscallSucceedsWithValue(1));
    }
    ASSERT_THAT(fcntl(dst_wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                SyscallSucceeds());

    char buf[2] = {};
    if (mergeable) {
      ASSERT_THAT(write(dst_wfd.get(), "p", 1), SyscallSucceedsWithValue(1));
      ASSERT_THAT(read(dst_rfd.get(), buf, sizeof(buf)),
                  SyscallSucceedsWithValue(2));
      EXPECT_EQ(absl::string_view(buf, 2), "sp");
    } else {
      EXPECT_THAT(write(dst_wfd.get(), "p", 1), SyscallFailsWithErrno(EAGAIN));
      ASSERT_THAT(read(dst_rfd.get(), buf, sizeof(buf)),
                  SyscallSucceedsWithValue(1));
      EXPECT_EQ(absl::string_view(buf, 1), "s");
    }
  }
}

// Ordinary writes retain their exact buffer boundaries for packet admission.
TEST(PacketPipeTest, PacketWriteAccountsForOrdinaryBufferLayout) {
  struct {
    const char* name;
    std::vector<size_t> writes;
    int buffers;
  } const cases[] = {
      {"unaligned page writes", {1, kPageSize, 1, kPageSize}, 4},
      {"merge to page boundary",
       {1, kPageSize - 1, 1, kPageSize, kPageSize},
       4},
      {"full tail forces buffer", {kPageSize, 1}, 2},
      {"repeated partial buffers", {1, 1, kPageSize, 1, 1, kPageSize}, 4},
      {"partial final buffer", {1, kPageSize, 1, kPageSize - 1, 1}, 4},
      {"multi-page write", {2 * kPageSize}, 2},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    int fds[2];
    ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor rfd(fds[0]);
    FileDescriptor wfd(fds[1]);
    int const size = fcntl(wfd.get(), F_GETPIPE_SZ);
    ASSERT_THAT(size, SyscallSucceeds());
    if (!IsRunningOnGvisor() &&
        static_cast<size_t>(size) < c.buffers * kPageSize) {
      continue;
    }
    ASSERT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, c.buffers * kPageSize),
                SyscallSucceeds());
    size_t total = 0;
    for (size_t const size : c.writes) {
      std::vector<char> data(size, 's');
      ASSERT_THAT(write(wfd.get(), data.data(), size),
                  SyscallSucceedsWithValue(size));
      total += size;
    }
    ASSERT_THAT(fcntl(wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                SyscallSucceeds());
    MaybeSave();

    std::vector<char> packet(kPageSize, 'p');
    struct pollfd pfd = {.fd = wfd.get(), .events = POLLOUT};
    EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
    EXPECT_THAT(write(wfd.get(), packet.data(), packet.size()),
                SyscallFailsWithErrno(EAGAIN));
    if (c.buffers > 1) {
      EXPECT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, (c.buffers / 2) * kPageSize),
                  SyscallFailsWithErrno(EBUSY));
    }

    std::vector<char> drained(total);
    ASSERT_THAT(read(rfd.get(), drained.data(), total),
                SyscallSucceedsWithValue(total));
    EXPECT_THAT(write(wfd.get(), packet.data(), packet.size()),
                SyscallSucceedsWithValue(packet.size()));
  }
}

// Resizing materializes ordinary buffer boundaries without a preceding poll or
// packet write.
TEST(PacketPipeTest, DirectResizeMaterializesOrdinaryLayout) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  if (!IsRunningOnGvisor()) {
    int const size = fcntl(wfd.get(), F_GETPIPE_SZ);
    ASSERT_THAT(size, SyscallSucceeds());
    if (static_cast<size_t>(size) < 4 * kPageSize) {
      GTEST_SKIP() << "native pipe has fewer than four buffers";
    }
  }
  ASSERT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, 4 * kPageSize), SyscallSucceeds());
  for (size_t const size : {size_t(1), kPageSize, size_t(1), kPageSize}) {
    std::vector<char> data(size, 's');
    ASSERT_THAT(write(wfd.get(), data.data(), size),
                SyscallSucceedsWithValue(size));
  }
  ASSERT_THAT(fcntl(wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  if (IsRunningOnGvisor()) {
    EXPECT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, 3 * kPageSize),
                SyscallFailsWithErrno(EBUSY));
  } else {
    // Native Linux rounds a three-page request to four pages.
    ASSERT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, 3 * kPageSize),
                SyscallSucceeds());
    EXPECT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, 2 * kPageSize),
                SyscallFailsWithErrno(EBUSY));
  }
}

// A packet is written whole or not at all, even when part of it would fit.
TEST(PacketPipeTest, PacketIsWrittenWholeOrNotAtAll) {
  struct {
    const char* name;
    size_t size;
  } const cases[] = {
      {"two bytes", 2},
      {"a page", kPageSize},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
    int const size = fcntl(p.wfd.get(), F_GETPIPE_SZ);
    ASSERT_THAT(size, SyscallSucceeds());
    std::vector<char> data(size - 1, 'x');
    ASSERT_THAT(write(p.wfd.get(), data.data(), data.size()),
                SyscallSucceedsWithValue(data.size()));
    ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                SyscallSucceeds());
    std::vector<char> packet(c.size, 'p');
    EXPECT_THAT(write(p.wfd.get(), packet.data(), packet.size()),
                SyscallFailsWithErrno(EAGAIN));
  }
}

// A packet mode write that faults partway through a packet, or through the
// bytes that it appends to the last buffer, writes no bytes. Native kernels can
// queue an empty packet, which a read consumes.
TEST(PacketPipeTest, FaultingPacketWriteWritesNothing) {
  void* const mem = mmap(nullptr, 2 * kPageSize, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(mem, MAP_FAILED);
  auto const cleanup = Cleanup([&] { munmap(mem, 2 * kPageSize); });
  char* const no_access_page = static_cast<char*>(mem) + kPageSize;
  ASSERT_THAT(mprotect(no_access_page, kPageSize, PROT_NONE),
              SyscallSucceeds());

  struct {
    const char* name;
    // stream is written without O_DIRECT before the faulting write.
    absl::string_view stream;
  } const cases[] = {
      {"packet", ""},
      {"bytes appended to stream data", "xy"},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    if (!c.stream.empty()) {
      ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
      ASSERT_THAT(write(p.wfd.get(), c.stream.data(), c.stream.size()),
                  SyscallSucceedsWithValue(c.stream.size()));
      ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                  SyscallSucceeds());
    }
    EXPECT_THAT(write(p.wfd.get(), no_access_page - 50, 100),
                SyscallFailsWithErrno(EFAULT));
    int queued = -1;
    ASSERT_THAT(ioctl(p.rfd.get(), FIONREAD, &queued), SyscallSucceeds());
    EXPECT_EQ(queued, static_cast<int>(c.stream.size()));

    MaybeSave();
    char buf[16] = {};
    if (!c.stream.empty()) {
      ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)),
                  SyscallSucceedsWithValue(c.stream.size()));
      EXPECT_EQ(absl::string_view(buf, c.stream.size()), c.stream);
    } else if (IsRunningOnGvisor()) {
      struct pollfd pfd = {.fd = p.rfd.get(), .events = POLLIN};
      EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
      EXPECT_THAT(read(p.rfd.get(), buf, sizeof(buf)),
                  SyscallFailsWithErrno(EAGAIN));
    } else {
      struct pollfd pfd = {.fd = p.rfd.get(), .events = POLLIN};
      int const ready = poll(&pfd, 1, 0);
      ASSERT_THAT(ready, SyscallSucceeds());
      if (ready == 0) {
        EXPECT_THAT(read(p.rfd.get(), buf, sizeof(buf)),
                    SyscallFailsWithErrno(EAGAIN));
      } else {
        EXPECT_EQ(ready, 1);
        EXPECT_EQ(pfd.revents, POLLIN);
        EXPECT_THAT(read(p.rfd.get(), buf, sizeof(buf)),
                    SyscallSucceedsWithValue(0));
      }
    }
    EXPECT_THAT(read(p.rfd.get(), buf, sizeof(buf)),
                SyscallFailsWithErrno(EAGAIN));
  }
}

// A packet mode write wakes a reader that waits for data.
TEST(PacketPipeTest, WriteWakesWaitingReader) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  std::atomic<pid_t> reader_tid(0);
  ScopedThread reader([&] {
    reader_tid.store(gettid());
    struct pollfd pfd = {.fd = p.rfd.get(), .events = POLLIN};
    EXPECT_THAT(poll(&pfd, 1, absl::ToInt64Milliseconds(absl::Seconds(10))),
                SyscallSucceedsWithValue(1));
  });

  // After publishing its TID, the reader can only sleep in poll.
  EXPECT_TRUE(WaitUntilSleeping(reader_tid));
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
}

// A packet mode write to a pipe without readers fails with EPIPE and raises
// SIGPIPE.
TEST(PacketPipeTest, WriteWithoutReadersRaisesSigpipe) {
  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGPIPE));
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  p.rfd.reset();

  EXPECT_THAT(write(p.wfd.get(), "x", 1), SyscallFailsWithErrno(EPIPE));
  EXPECT_EQ(global_num_signals_received, 1);
}

// Each packet takes one of the pipe's buffers, so F_SETPIPE_SZ cannot shrink a
// pipe to fewer pages than the packets it holds, and can shrink it to as many.
TEST(PacketPipeTest, SetPipeSizeKeepsAPagePerPacket) {
  struct {
    const char* name;
    int packets;
    bool fits;
  } const cases[] = {
      {"one packet per page", 1, true},
      {"more packets than pages", 2, false},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    for (int i = 0; i < c.packets; i++) {
      ASSERT_THAT(write(p.wfd.get(), "x", 1), SyscallSucceedsWithValue(1));
    }

    if (c.fits) {
      EXPECT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, kPageSize),
                  SyscallSucceedsWithValue(kPageSize));
    } else {
      EXPECT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, kPageSize),
                  SyscallFailsWithErrno(EBUSY));
    }
  }
}

// A pipe cannot shrink below the buffers that hold its stream data and
// packets, even when their payloads would fit in fewer bytes.
TEST(PacketPipeTest, SetPipeSizeCountsStreamAndPacketBuffers) {
  int src_fds[2];
  int dst_fds[2];
  ASSERT_THAT(pipe2(src_fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor src_rfd(src_fds[0]);
  FileDescriptor src_wfd(src_fds[1]);
  ASSERT_THAT(pipe2(dst_fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor dst_rfd(dst_fds[0]);
  FileDescriptor dst_wfd(dst_fds[1]);
  ASSERT_THAT(fcntl(dst_wfd.get(), F_SETPIPE_SZ, 2 * kPageSize),
              SyscallSucceedsWithValue(2 * kPageSize));
  ASSERT_THAT(write(src_wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(tee(src_rfd.get(), dst_wfd.get(), 1, SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(1));
  ASSERT_THAT(fcntl(dst_wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  ASSERT_THAT(write(dst_wfd.get(), "p", 1), SyscallSucceedsWithValue(1));

  EXPECT_THAT(fcntl(dst_wfd.get(), F_SETPIPE_SZ, kPageSize),
              SyscallFailsWithErrno(EBUSY));
}

// A pipe that reads have emptied has no buffer that a write appends to, so
// packet mode writes to it are packets.
TEST(PacketPipeTest, PacketsAfterDrainedStreamDataArePackets) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "xy", 2), SyscallSucceedsWithValue(2));
  char buf[16] = {};
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(p.wfd.get(), "de", 2), SyscallSucceedsWithValue(2));

  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "abc");
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf, 2), "de");
}

// The bytes that a packet mode write appends to the last buffer take room in
// it, up to all of the room left, so a later write that no longer fits there
// is a packet.
TEST(PacketPipeTest, AppendedBytesFillTheLastBuffer) {
  struct {
    const char* name;
    size_t appended_size;
  } const cases[] = {
      {"part of the room left", kPageSize * 3 / 4},
      {"all of the room left", kPageSize - 2},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
    ASSERT_THAT(write(p.wfd.get(), "xy", 2), SyscallSucceedsWithValue(2));
    ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                SyscallSucceeds());
    std::vector<char> appended(c.appended_size, 'a');
    ASSERT_THAT(write(p.wfd.get(), appended.data(), appended.size()),
                SyscallSucceedsWithValue(appended.size()));
    std::vector<char> packet(kPageSize / 2, 'p');
    ASSERT_THAT(write(p.wfd.get(), packet.data(), packet.size()),
                SyscallSucceedsWithValue(packet.size()));

    // A read returns the stream bytes before the packet and the part of the
    // packet that fits, and discards the rest of the packet.
    std::vector<char> buf(2 + appended.size() + 1);
    ASSERT_THAT(read(p.rfd.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(buf.size()));
    EXPECT_EQ(buf.back(), 'p');
    EXPECT_THAT(read(p.rfd.get(), buf.data(), buf.size()),
                SyscallFailsWithErrno(EAGAIN));
  }
}

// A stream write longer than a page leaves its last len % PAGE_SIZE bytes in
// the last buffer, which a packet mode write appends to.
TEST(PacketPipeTest, PacketAppendsToTheLastPageOfALongStreamWrite) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  std::vector<char> stream(kPageSize + 2, 's');
  ASSERT_THAT(write(p.wfd.get(), stream.data(), stream.size()),
              SyscallSucceedsWithValue(stream.size()));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));

  std::vector<char> buf(stream.size() + 1);
  ASSERT_THAT(read(p.rfd.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(buf.size()));
  ASSERT_THAT(read(p.rfd.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf.data(), 2), "bc");
}

// Reopening either end of a pipe through /proc/self/fd with O_DIRECT fails
// with EINVAL, as opening a FIFO with O_DIRECT does.
TEST(PacketPipeTest, ReopenWithDirectFails) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  struct {
    const char* name;
    int fd;
    int flags;
  } const cases[] = {
      {"read end", rfd.get(), O_RDONLY | O_NONBLOCK | O_DIRECT},
      {"write end", wfd.get(), O_WRONLY | O_NONBLOCK | O_DIRECT},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_THAT(open(absl::StrCat("/proc/self/fd/", c.fd).c_str(), c.flags),
                SyscallFailsWithErrno(EINVAL));
  }
}

// Opening a FIFO with O_DIRECT fails with EINVAL after the open handshake, so
// a nonblocking open for writing without a reader fails with ENXIO first. Only
// fcntl(F_SETFL) can set O_DIRECT on a FIFO.
TEST(PacketPipeTest, FifoOpenWithDirectFailsAfterHandshake) {
  struct {
    const char* name;
    int flags;
    bool with_reader;
    int want_errno;
  } const cases[] = {
      {"read-write", O_RDWR | O_DIRECT, false, EINVAL},
      {"nonblocking read", O_RDONLY | O_NONBLOCK | O_DIRECT, false, EINVAL},
      {"nonblocking write without reader", O_WRONLY | O_NONBLOCK | O_DIRECT,
       false, ENXIO},
      {"nonblocking write with reader", O_WRONLY | O_NONBLOCK | O_DIRECT, true,
       EINVAL},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    const std::string path = NewTempAbsPath();
    ASSERT_THAT(mkfifo(path.c_str(), 0600), SyscallSucceeds());
    auto const cleanup = Cleanup([&] { unlink(path.c_str()); });
    FileDescriptor reader;
    if (c.with_reader) {
      reader = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
    }
    EXPECT_THAT(open(path.c_str(), c.flags),
                SyscallFailsWithErrno(c.want_errno));
  }
}

// An open of a FIFO with O_DIRECT releases a peer that waits for it to open the
// other end, and then closes its end, as in Linux.
TEST(PacketPipeTest, FifoOpenWithDirectReleasesWaitingPeer) {
  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGPIPE));
  struct {
    const char* name;
    int waiter_flags;
    int opener_flags;
    // expect_no_peer checks without blocking that fd, the waiter's end, has
    // no peer.
    std::function<void(int fd)> expect_no_peer;
  } const cases[] = {
      {"reader waits for writer", O_RDONLY, O_WRONLY | O_DIRECT,
       [](int fd) {
         // A nonblocking read returns 0 if the FIFO has no writer and fails
         // with EAGAIN if it has one.
         ASSERT_THAT(fcntl(fd, F_SETFL, O_NONBLOCK), SyscallSucceeds());
         char byte;
         EXPECT_THAT(read(fd, &byte, 1), SyscallSucceedsWithValue(0));
       }},
      {"writer waits for reader", O_WRONLY, O_RDONLY | O_DIRECT,
       [](int fd) {
         EXPECT_THAT(write(fd, "x", 1), SyscallFailsWithErrno(EPIPE));
       }},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    const std::string path = NewTempAbsPath();
    ASSERT_THAT(mkfifo(path.c_str(), 0600), SyscallSucceeds());
    auto const cleanup = Cleanup([&] { unlink(path.c_str()); });

    absl::Notification opened;
    int waiter_fd = -1;
    int waiter_errno = 0;
    ScopedThread waiter([&] {
      waiter_fd = open(path.c_str(), c.waiter_flags);
      waiter_errno = errno;
      opened.Notify();
    });
    EXPECT_THAT(open(path.c_str(), c.opener_flags),
                SyscallFailsWithErrno(EINVAL));
    if (!opened.WaitForNotificationWithTimeout(absl::Seconds(10))) {
      ADD_FAILURE() << "open did not release the waiting peer";
      // Release the waiter so that it can be joined.
      FileDescriptor const peer =
          ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR | O_NONBLOCK));
      opened.WaitForNotification();
    }
    waiter.Join();
    ASSERT_GE(waiter_fd, 0) << "open: " << strerror(waiter_errno);
    FileDescriptor const fd(waiter_fd);
    c.expect_no_peer(fd.get());
  }
}

// tee copies packets with their boundaries, also into a pipe without
// O_DIRECT.
TEST(PacketPipeTest, TeeKeepsPacketBoundaries) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  ASSERT_THAT(write(p.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(p.wfd.get(), "defg", 4), SyscallSucceedsWithValue(4));

  ASSERT_THAT(tee(p.rfd.get(), wfd.get(), 7, SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(7));

  char buf[16] = {};
  ASSERT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "abc");
  ASSERT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(4));
  EXPECT_EQ(absl::string_view(buf, 4), "defg");

  // The source is unchanged.
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(4));
}

// Packet writes after a tee do not merge into the copied stream data, since
// Linux does not merge writes into a buffer that tee copies.
TEST(PacketPipeTest, PacketWritesAfterTeeDoNotMerge) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(write(wfd.get(), "xyz", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(tee(rfd.get(), dst.wfd.get(), 3, SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(dst.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));

  // A read returns the stream bytes before the packet and the part of the
  // packet that fits, and discards the rest of the packet.
  char buf[4] = {};
  ASSERT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(4));
  EXPECT_EQ(absl::string_view(buf, 4), "xyza");
  EXPECT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

// Packets spliced after stream data are read like packets written after it.
TEST(PacketPipeTest, SpliceAfterStreamData) {
  PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  ASSERT_THAT(write(wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(write(src.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));

  ASSERT_THAT(
      splice(src.rfd.get(), nullptr, wfd.get(), nullptr, 2, SPLICE_F_NONBLOCK),
      SyscallSucceedsWithValue(2));

  char buf[2] = {};
  ASSERT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf, 2), "sa");
  EXPECT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EAGAIN));
}

// A splice moves no more packets than the destination has free buffers for.
TEST(PacketPipeTest, SpliceStopsAtTheLastFreeBuffer) {
  PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  int const size = fcntl(dst.wfd.get(), F_GETPIPE_SZ);
  ASSERT_THAT(size, SyscallSucceeds());
  int const buffers = size / kPageSize;
  for (int i = 0; i < buffers - 1; i++) {
    ASSERT_THAT(write(dst.wfd.get(), "x", 1), SyscallSucceedsWithValue(1));
  }
  ASSERT_THAT(write(src.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));
  ASSERT_THAT(write(src.wfd.get(), "cd", 2), SyscallSucceedsWithValue(2));

  EXPECT_THAT(splice(src.rfd.get(), nullptr, dst.wfd.get(), nullptr, 4,
                     SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(2));
}

// A splice moves packets whole, and stops before a packet that does not fit
// in the destination.
TEST(PacketPipeTest, SpliceStopsBeforeAPacketThatDoesNotFit) {
  PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  int const size = fcntl(wfd.get(), F_GETPIPE_SZ);
  ASSERT_THAT(size, SyscallSucceeds());
  // The destination has room for one and a half pages, in one free buffer.
  std::vector<char> stream(size - kPageSize - kPageSize / 2, 's');
  ASSERT_THAT(write(wfd.get(), stream.data(), stream.size()),
              SyscallSucceedsWithValue(stream.size()));
  std::vector<char> packets(2 * kPageSize, 'p');
  ASSERT_THAT(write(src.wfd.get(), packets.data(), packets.size()),
              SyscallSucceedsWithValue(packets.size()));

  EXPECT_THAT(splice(src.rfd.get(), nullptr, wfd.get(), nullptr, packets.size(),
                     SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(kPageSize));
  std::vector<char> buf(2 * kPageSize);
  EXPECT_THAT(read(src.rfd.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(kPageSize));
}

// A splice that ends partway through a packet moves the first part as a
// packet and leaves the rest in the source as a packet. A short read of the
// moved part discards the rest of it.
TEST(PacketPipeTest, SplicePartOfAPacket) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  ASSERT_THAT(write(p.wfd.get(), "abcdef", 6), SyscallSucceedsWithValue(6));

  ASSERT_THAT(
      splice(p.rfd.get(), nullptr, wfd.get(), nullptr, 4, SPLICE_F_NONBLOCK),
      SyscallSucceedsWithValue(4));

  char buf[16] = {};
  ASSERT_THAT(read(rfd.get(), buf, 2), SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf, 2), "ab");
  EXPECT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf, 2), "ef");
}

// A splice into a pipe with O_DIRECT moves packets as packets and stream data
// as stream data.
TEST(PacketPipeTest, SpliceIntoPacketPipe) {
  PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(write(src.wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(src.wfd.get(), "defg", 4), SyscallSucceedsWithValue(4));

  ASSERT_THAT(splice(src.rfd.get(), nullptr, dst.wfd.get(), nullptr, 7,
                     SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(7));

  char buf[16] = {};
  ASSERT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "abc");
  ASSERT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(4));
  EXPECT_EQ(absl::string_view(buf, 4), "defg");

  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  ASSERT_THAT(write(wfd.get(), "xy", 2), SyscallSucceedsWithValue(2));
  ASSERT_THAT(write(wfd.get(), "z", 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(
      splice(rfd.get(), nullptr, dst.wfd.get(), nullptr, 3, SPLICE_F_NONBLOCK),
      SyscallSucceedsWithValue(3));
  ASSERT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "xyz");
}

// A splice that moves all of the source moves its last buffer whole, with its
// packet flag and the end of its data in its page. A later packet mode write
// of less than a page appends to it only if it holds stream data with room
// for the write.
TEST(PacketPipeTest, SpliceOfWholeSourceKeepsItsLastBuffer) {
  struct {
    const char* name;
    // direct writes the source data in packet mode.
    bool direct;
    size_t size;
    // read_size is the length of each read of the destination after the
    // write.
    size_t read_size;
    // reads are the lengths that those reads return until the destination is
    // empty.
    std::vector<size_t> reads;
  } const cases[] = {
      // "ab" appends to the stream data, so the second read returns "b".
      {"stream with room", false, 3, 4, {4, 1}},
      // "ab" does not fit in the page, so it is a packet whose rest the
      // first read discards.
      {"stream without room", false, kPageSize - 1, kPageSize, {kPageSize}},
      // "ab" is a packet after the moved packet.
      {"packet", true, 3, 1, {1, 1}},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    int fds[2];
    ASSERT_THAT(pipe2(fds, O_NONBLOCK | (c.direct ? O_DIRECT : 0)),
                SyscallSucceeds());
    FileDescriptor src_rfd(fds[0]);
    FileDescriptor src_wfd(fds[1]);
    std::vector<char> data(c.size, 's');
    ASSERT_THAT(write(src_wfd.get(), data.data(), data.size()),
                SyscallSucceedsWithValue(data.size()));
    PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());

    ASSERT_THAT(splice(src_rfd.get(), nullptr, dst.wfd.get(), nullptr,
                       data.size(), SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(data.size()));
    ASSERT_THAT(write(dst.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));

    std::vector<char> buf(c.read_size);
    for (size_t const n : c.reads) {
      ASSERT_THAT(read(dst.rfd.get(), buf.data(), buf.size()),
                  SyscallSucceedsWithValue(n));
    }
    EXPECT_THAT(read(dst.rfd.get(), buf.data(), buf.size()),
                SyscallFailsWithErrno(EAGAIN));
  }
}

// PipeTransfer is splice(2) or tee(2) between two pipes.
struct PipeTransfer {
  const char* name;
  std::function<ssize_t(int in, int out, size_t len, unsigned int flags)> fn;
};

std::vector<PipeTransfer> PipeTransfers() {
  return {
      {"splice",
       [](int in, int out, size_t len, unsigned int flags) {
         return splice(in, nullptr, out, nullptr, len, flags);
       }},
      {"tee", [](int in, int out, size_t len,
                 unsigned int flags) { return tee(in, out, len, flags); }},
  };
}

// A transfer stops at the destination's buffer limit even when its byte
// capacity would admit part of another source buffer.
TEST(StreamPipeTest, TransferStopsAtDestinationBufferLimit) {
  for (PipeTransfer const& t : PipeTransfers()) {
    SCOPED_TRACE(t.name);
    int src_fds[2];
    ASSERT_THAT(pipe2(src_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor src_rfd(src_fds[0]);
    FileDescriptor src_wfd(src_fds[1]);
    size_t const buffer_size = 3 * kPageSize / 4;
    std::vector<char> data(buffer_size, 's');
    ASSERT_THAT(write(src_wfd.get(), data.data(), data.size()),
                SyscallSucceedsWithValue(data.size()));
    ASSERT_THAT(write(src_wfd.get(), data.data(), data.size()),
                SyscallSucceedsWithValue(data.size()));

    int dst_fds[2];
    ASSERT_THAT(pipe2(dst_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor dst_rfd(dst_fds[0]);
    FileDescriptor dst_wfd(dst_fds[1]);
    ASSERT_THAT(fcntl(dst_wfd.get(), F_SETPIPE_SZ, kPageSize),
                SyscallSucceedsWithValue(kPageSize));
    EXPECT_THAT(
        t.fn(src_rfd.get(), dst_wfd.get(), 2 * buffer_size, SPLICE_F_NONBLOCK),
        SyscallSucceedsWithValue(buffer_size));
    int queued = -1;
    ASSERT_THAT(ioctl(dst_rfd.get(), FIONREAD, &queued), SyscallSucceeds());
    EXPECT_EQ(queued, buffer_size);
    EXPECT_THAT(fcntl(dst_wfd.get(), F_SETPIPE_SZ, kPageSize),
                SyscallSucceedsWithValue(kPageSize));
  }
}

// Unmergeable stream buffers separated by packets each consume a pipe buffer.
TEST(PacketPipeTest, SeparatedStreamBuffersConsumeSlots) {
  int stream_fds[2];
  ASSERT_THAT(pipe2(stream_fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor stream_rfd(stream_fds[0]);
  FileDescriptor stream_wfd(stream_fds[1]);
  ASSERT_THAT(write(stream_wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
  PacketPipe packet = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(write(packet.wfd.get(), "p", 1), SyscallSucceedsWithValue(1));
  PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  if (!IsRunningOnGvisor()) {
    int const size = fcntl(dst.wfd.get(), F_GETPIPE_SZ);
    ASSERT_THAT(size, SyscallSucceeds());
    if (static_cast<size_t>(size) < 4 * kPageSize) {
      GTEST_SKIP() << "native pipe has fewer than four buffers";
    }
  }
  ASSERT_THAT(fcntl(dst.wfd.get(), F_SETPIPE_SZ, 4 * kPageSize),
              SyscallSucceedsWithValue(4 * kPageSize));
  for (int i = 0; i < 2; i++) {
    ASSERT_THAT(tee(stream_rfd.get(), dst.wfd.get(), 1, SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(1));
    ASSERT_THAT(tee(packet.rfd.get(), dst.wfd.get(), 1, SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(1));
  }

  MaybeSave();
  EXPECT_THAT(fcntl(dst.wfd.get(), F_SETPIPE_SZ, 2 * kPageSize),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(tee(stream_rfd.get(), dst.wfd.get(), 1, SPLICE_F_NONBLOCK),
              SyscallFailsWithErrno(EAGAIN));
  EXPECT_THAT(tee(packet.rfd.get(), dst.wfd.get(), 1, SPLICE_F_NONBLOCK),
              SyscallFailsWithErrno(EAGAIN));
}

// A source keeps its exact buffer layout after its last packet is consumed.
TEST(PacketPipeTest, TransferUsesExactSourceLayoutWithoutPackets) {
  for (PipeTransfer const& t : PipeTransfers()) {
    SCOPED_TRACE(t.name);
    PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_THAT(write(src.wfd.get(), "p", 1), SyscallSucceedsWithValue(1));
    int stream_fds[2];
    ASSERT_THAT(pipe2(stream_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor stream_rfd(stream_fds[0]);
    FileDescriptor stream_wfd(stream_fds[1]);
    ASSERT_THAT(write(stream_wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
    ASSERT_THAT(tee(stream_rfd.get(), src.wfd.get(), 1, SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(1));
    char buf[1];
    ASSERT_THAT(read(src.rfd.get(), buf, sizeof(buf)),
                SyscallSucceedsWithValue(1));
    ASSERT_THAT(tee(stream_rfd.get(), src.wfd.get(), 1, SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(1));
    MaybeSave();
    PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_THAT(fcntl(dst.wfd.get(), F_SETPIPE_SZ, kPageSize),
                SyscallSucceedsWithValue(kPageSize));

    EXPECT_THAT(t.fn(src.rfd.get(), dst.wfd.get(), 2, SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(1));
  }
}

// Each file-spliced buffer consumes a slot before a packet write is admitted.
TEST(PacketPipeTest, PacketWriteAccountsForFileBuffers) {
  TempPath const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), "ss", TempPath::kDefaultFileMode));
  FileDescriptor const in =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDONLY));
  PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(dst.wfd.get(), F_SETPIPE_SZ, 2 * kPageSize),
              SyscallSucceedsWithValue(2 * kPageSize));
  for (int i = 0; i < 2; i++) {
    ASSERT_THAT(
        splice(in.get(), nullptr, dst.wfd.get(), nullptr, 1, SPLICE_F_NONBLOCK),
        SyscallSucceedsWithValue(1));
  }

  EXPECT_THAT(write(dst.wfd.get(), "p", 1), SyscallFailsWithErrno(EAGAIN));
}

// A full pipe does not report that it is writable for another packet.
TEST(PacketPipeTest, FullBuffersSuppressPollout) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, 2 * kPageSize),
              SyscallSucceedsWithValue(2 * kPageSize));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  std::vector<char> page(kPageSize, 's');
  ASSERT_THAT(write(p.wfd.get(), page.data(), page.size()),
              SyscallSucceedsWithValue(page.size()));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "p", 1), SyscallSucceedsWithValue(1));

  struct pollfd pfd = {.fd = p.wfd.get(), .events = POLLOUT};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(write(p.wfd.get(), "p", 1), SyscallFailsWithErrno(EAGAIN));
}

// A non-page-multiple byte capacity does not make an ordinary pipe unwritable
// while the write path still accepts a byte.
TEST(StreamPipeTest, NonPageCapacityWriteReadiness) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  ASSERT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, kPageSize + 1), SyscallSucceeds());
  std::vector<char> data(kPageSize, 's');
  ASSERT_THAT(write(wfd.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(data.size()));

  struct pollfd pfd = {.fd = wfd.get(), .events = POLLOUT};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLOUT);
  EXPECT_THAT(write(wfd.get(), "x", 1), SyscallSucceedsWithValue(1));
}

// A full pipe buffer suppresses POLLOUT even when a packet mode write can
// append to it.
TEST(PacketPipeTest, MergeableBufferReadiness) {
  PacketPipe p = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETPIPE_SZ, kPageSize),
              SyscallSucceedsWithValue(kPageSize));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  ASSERT_THAT(write(p.wfd.get(), "s", 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(fcntl(p.wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());

  struct pollfd pfd = {.fd = p.wfd.get(), .events = POLLOUT};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_EQ(pfd.revents, 0);
  ASSERT_THAT(write(p.wfd.get(), "p", 1), SyscallSucceedsWithValue(1));
  char buf[2] = {};
  EXPECT_THAT(read(p.rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
  EXPECT_EQ(absl::string_view(buf, 2), "sp");
}

// A large stream write leaves a pipe that can be resized to its page-rounded
// queued byte count.
TEST(StreamPipeTest, LargeWriteCanResizeToCurrentSize) {
  struct {
    const char* name;
    int pages;
    size_t initial_size;
    size_t read_size;
    size_t write_size;
    bool from_file;
  } const cases[] = {
      {"write with one free buffer", 2, kPageSize, kPageSize - 1, 2 * kPageSize,
       false},
      {"splice with one free buffer", 2, kPageSize, kPageSize - 1,
       2 * kPageSize, true},
      {"write after reading from the last buffer", 1, 2, 1, kPageSize + 1,
       false},
  };
  for (auto const& c : cases) {
    SCOPED_TRACE(c.name);
    int fds[2];
    ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor rfd(fds[0]);
    FileDescriptor wfd(fds[1]);
    int const pipe_size = c.pages * kPageSize;
    ASSERT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, pipe_size),
                SyscallSucceedsWithValue(pipe_size));
    std::vector<char> initial(c.initial_size, 'x');
    ASSERT_THAT(write(wfd.get(), initial.data(), initial.size()),
                SyscallSucceedsWithValue(initial.size()));
    std::vector<char> drained(c.read_size);
    ASSERT_THAT(read(rfd.get(), drained.data(), drained.size()),
                SyscallSucceedsWithValue(drained.size()));

    ssize_t written = -1;
    if (c.from_file) {
      TempPath const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
          GetAbsoluteTestTmpdir(), std::string(c.write_size, 'x'),
          TempPath::kDefaultFileMode));
      FileDescriptor const in =
          ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDONLY));
      written = splice(in.get(), nullptr, wfd.get(), nullptr, c.write_size,
                       SPLICE_F_NONBLOCK);
    } else {
      std::vector<char> data(c.write_size, 'y');
      written = write(wfd.get(), data.data(), data.size());
    }
    EXPECT_THAT(written, SyscallSucceeds());
    if (written < 0) {
      continue;
    }
    if (c.from_file) {
      EXPECT_EQ(written, kPageSize);
    }

    int queued = -1;
    ASSERT_THAT(ioctl(rfd.get(), FIONREAD, &queued), SyscallSucceeds());
    EXPECT_EQ(queued, c.initial_size - c.read_size + written);
    int const rounded = (queued + kPageSize - 1) / kPageSize * kPageSize;
    EXPECT_THAT(fcntl(wfd.get(), F_SETPIPE_SZ, rounded), SyscallSucceeds());
  }
}

// A stream write after a splice of a whole buffer succeeds even when more
// buffers remain in the source.
TEST(StreamPipeTest, WriteAfterSpliceOfWholeBuffer) {
  int src_fds[2];
  ASSERT_THAT(pipe2(src_fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor src_rfd(src_fds[0]);
  FileDescriptor src_wfd(src_fds[1]);
  size_t const size = 3 * kPageSize / 4;
  std::vector<char> data(size, 'x');
  ASSERT_THAT(write(src_wfd.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_THAT(write(src_wfd.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(data.size()));

  int dst_fds[2];
  ASSERT_THAT(pipe2(dst_fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor dst_rfd(dst_fds[0]);
  FileDescriptor dst_wfd(dst_fds[1]);
  ASSERT_THAT(fcntl(dst_wfd.get(), F_SETPIPE_SZ, kPageSize),
              SyscallSucceedsWithValue(kPageSize));
  ASSERT_THAT(splice(src_rfd.get(), nullptr, dst_wfd.get(), nullptr, size,
                     SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(size));
  EXPECT_THAT(write(dst_wfd.get(), "y", 1), SyscallSucceedsWithValue(1));
}

// A nonblocking splice or tee from an empty source whose writer has closed
// reports end of input.
TEST(PacketPipeTest, TransferFromEmptyClosedSourceReturnsZero) {
  for (PipeTransfer const& t : PipeTransfers()) {
    SCOPED_TRACE(t.name);
    int src_fds[2];
    ASSERT_THAT(pipe2(src_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor src_rfd(src_fds[0]);
    FileDescriptor src_wfd(src_fds[1]);
    src_wfd.reset();
    int dst_fds[2];
    ASSERT_THAT(pipe2(dst_fds, O_NONBLOCK), SyscallSucceeds());
    FileDescriptor dst_rfd(dst_fds[0]);
    FileDescriptor dst_wfd(dst_fds[1]);

    EXPECT_THAT(t.fn(src_rfd.get(), dst_wfd.get(), 1, SPLICE_F_NONBLOCK),
                SyscallSucceedsWithValue(0));
  }
}

// A nonblocking splice or tee of a packet into a pipe that has readers and no
// free buffer fails with EAGAIN.
TEST(PacketPipeTest, TransferIntoFullPipeFailsWithEagain) {
  for (PipeTransfer const& t : PipeTransfers()) {
    SCOPED_TRACE(t.name);
    PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_NO_ERRNO(FillWithPackets(dst));
    ASSERT_THAT(write(src.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));

    EXPECT_THAT(t.fn(src.rfd.get(), dst.wfd.get(), 2, SPLICE_F_NONBLOCK),
                SyscallFailsWithErrno(EAGAIN));
    char buf[16] = {};
    EXPECT_THAT(read(src.rfd.get(), buf, sizeof(buf)),
                SyscallSucceedsWithValue(2));
  }
}

// A splice or tee of a packet into a pipe that has no readers and no free
// buffer fails with EPIPE.
TEST(PacketPipeTest, TransferIntoFullPipeWithoutReadersFailsWithEpipe) {
  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGPIPE));
  for (PipeTransfer const& t : PipeTransfers()) {
    SCOPED_TRACE(t.name);
    PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_NO_ERRNO(FillWithPackets(dst));
    ASSERT_THAT(write(src.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));
    dst.rfd.reset();

    EXPECT_THAT(t.fn(src.rfd.get(), dst.wfd.get(), 2, SPLICE_F_NONBLOCK),
                SyscallFailsWithErrno(EPIPE));
  }
}

// A blocking splice or tee of a packet into a pipe that has no free buffer
// waits until a read frees one, then moves the packet.
TEST(PacketPipeTest, TransferIntoFullPipeWaitsForAFreeBuffer) {
  // SIGUSR1 interrupts a transfer that does not end in time.
  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGUSR1));
  for (PipeTransfer const& t : PipeTransfers()) {
    SCOPED_TRACE(t.name);
    PacketPipe src = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());
    ASSERT_NO_ERRNO(FillWithPackets(dst));
    ASSERT_THAT(write(src.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));
    ASSERT_THAT(fcntl(src.rfd.get(), F_SETFL, 0), SyscallSucceeds());
    ASSERT_THAT(fcntl(dst.wfd.get(), F_SETFL, O_DIRECT), SyscallSucceeds());

    std::atomic<pid_t> transfer_tid(0);
    ssize_t transferred = 0;
    int transfer_errno = 0;
    absl::Notification transfer_done;
    ScopedThread transfer([&] {
      transfer_tid.store(gettid());
      transferred = t.fn(src.rfd.get(), dst.wfd.get(), 2, 0);
      transfer_errno = errno;
      transfer_done.Notify();
    });

    // After publishing its TID, the thread can only sleep in the transfer.
    EXPECT_TRUE(WaitUntilSleeping(transfer_tid));
    char buf[16] = {};
    EXPECT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
                SyscallSucceedsWithValue(1));
    if (!transfer_done.WaitForNotificationWithTimeout(absl::Seconds(10))) {
      ADD_FAILURE() << "the transfer did not end after a read freed a buffer";
      // Interrupt the transfer so that the thread can be joined.
      ASSERT_THAT(syscall(SYS_tgkill, getpid(), transfer_tid.load(), SIGUSR1),
                  SyscallSucceeds());
      transfer_done.WaitForNotification();
    }
    transfer.Join();
    EXPECT_EQ(transferred, 2) << "errno " << transfer_errno;
  }
}

// A splice that moves only part of a buffer leaves the moved part a buffer
// that later writes don't append to, so writes to a packet pipe after it are
// packets.
TEST(PacketPipeTest, SpliceOfPartOfABufferIsNotMergeable) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor src_rfd(fds[0]);
  FileDescriptor src_wfd(fds[1]);
  ASSERT_THAT(write(src_wfd.get(), "xyz", 3), SyscallSucceedsWithValue(3));
  PacketPipe dst = ASSERT_NO_ERRNO_AND_VALUE(NewPacketPipe());

  ASSERT_THAT(splice(src_rfd.get(), nullptr, dst.wfd.get(), nullptr, 2,
                     SPLICE_F_NONBLOCK),
              SyscallSucceedsWithValue(2));
  ASSERT_THAT(write(dst.wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));

  // A read returns the stream bytes before the packet and the part of the
  // packet that fits, and discards the rest of the packet.
  char buf[3] = {};
  ASSERT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(3));
  EXPECT_EQ(absl::string_view(buf, 3), "xya");
  EXPECT_THAT(read(dst.rfd.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

// A splice from a file puts the data in buffers that later writes don't
// append to, so writes to a packet pipe after it are packets. That holds
// whether the pipe was made with O_DIRECT or gets it after the splice.
TEST(PacketPipeTest, SpliceFromFileIsNotMergeable) {
  TempPath const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), "xyz", TempPath::kDefaultFileMode));
  for (bool const direct_after_splice : {false, true}) {
    SCOPED_TRACE(direct_after_splice ? "O_DIRECT after splice"
                                     : "O_DIRECT at pipe2");
    int fds[2];
    ASSERT_THAT(pipe2(fds, O_NONBLOCK | (direct_after_splice ? 0 : O_DIRECT)),
                SyscallSucceeds());
    FileDescriptor rfd(fds[0]);
    FileDescriptor wfd(fds[1]);
    FileDescriptor const in =
        ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDONLY));

    ASSERT_THAT(
        splice(in.get(), nullptr, wfd.get(), nullptr, 3, SPLICE_F_NONBLOCK),
        SyscallSucceedsWithValue(3));
    if (direct_after_splice) {
      ASSERT_THAT(fcntl(wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
                  SyscallSucceeds());
    }
    ASSERT_THAT(write(wfd.get(), "ab", 2), SyscallSucceedsWithValue(2));

    // A read returns the stream bytes before the packet and the part of the
    // packet that fits, and discards the rest of the packet.
    char buf[4] = {};
    ASSERT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(4));
    EXPECT_EQ(absl::string_view(buf, 4), "xyza");
    EXPECT_THAT(read(rfd.get(), buf, sizeof(buf)),
                SyscallFailsWithErrno(EAGAIN));
  }
}

// fcntl(F_SETFL) can turn packet mode on for a pipe made without O_DIRECT.
TEST(PacketPipeTest, SetFlDirect) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor rfd(fds[0]);
  FileDescriptor wfd(fds[1]);
  ASSERT_THAT(fcntl(wfd.get(), F_SETFL, O_NONBLOCK | O_DIRECT),
              SyscallSucceeds());
  EXPECT_THAT(fcntl(wfd.get(), F_GETFL),
              SyscallSucceedsWithValue(O_WRONLY | O_NONBLOCK | O_DIRECT));

  ASSERT_THAT(write(wfd.get(), "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(write(wfd.get(), "de", 2), SyscallSucceedsWithValue(2));
  char buf[16] = {};
  EXPECT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(3));
  EXPECT_THAT(read(rfd.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
}

// Tests that opening named pipes with O_TRUNC shouldn't cause an error, but
// calls to (f)truncate should.
TEST(NamedPipeTest, Truncate) {
  const std::string tmp_path = NewTempAbsPath();
  SKIP_IF(mkfifo(tmp_path.c_str(), 0644) != 0);

  ASSERT_THAT(open(tmp_path.c_str(), O_NONBLOCK | O_RDONLY), SyscallSucceeds());
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(tmp_path.c_str(), O_RDWR | O_NONBLOCK | O_TRUNC));

  ASSERT_THAT(truncate(tmp_path.c_str(), 0), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(ftruncate(fd.get(), 0), SyscallFailsWithErrno(EINVAL));
}

TEST_P(PipeTest, Seek) {
  SKIP_IF(!CreateBlocking());

  for (int i = 0; i < 4; i++) {
    // Saving after each failed lseek() is too expensive for the testing
    // benefit, especially in a loop.
    {
      DisableSave ds;
      // Attempt absolute seeks.
      EXPECT_THAT(lseek(rfd_.get(), 0, SEEK_SET),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(rfd_.get(), 4, SEEK_SET),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(wfd_.get(), 0, SEEK_SET),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(wfd_.get(), 4, SEEK_SET),
                  SyscallFailsWithErrno(ESPIPE));

      // Attempt relative seeks.
      EXPECT_THAT(lseek(rfd_.get(), 0, SEEK_CUR),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(rfd_.get(), 4, SEEK_CUR),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(wfd_.get(), 0, SEEK_CUR),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(wfd_.get(), 4, SEEK_CUR),
                  SyscallFailsWithErrno(ESPIPE));

      // Attempt end-of-file seeks.
      EXPECT_THAT(lseek(rfd_.get(), 0, SEEK_CUR),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(rfd_.get(), -4, SEEK_END),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(wfd_.get(), 0, SEEK_CUR),
                  SyscallFailsWithErrno(ESPIPE));
      EXPECT_THAT(lseek(wfd_.get(), -4, SEEK_END),
                  SyscallFailsWithErrno(ESPIPE));
    }
    MaybeSave();

    // Add some more data to the pipe.
    int buf = kTestValue;
    ASSERT_THAT(write(wfd_.get(), &buf, sizeof(buf)),
                SyscallSucceedsWithValue(sizeof(buf)));
  }
}

#ifndef ANDROID
// Android does not support preadv or pwritev in r22.

TEST_P(PipeTest, OffsetCalls) {
  SKIP_IF(!CreateBlocking());

  int buf;
  EXPECT_THAT(pread(wfd_.get(), &buf, sizeof(buf), 0),
              SyscallFailsWithErrno(ESPIPE));
  EXPECT_THAT(pwrite(rfd_.get(), &buf, sizeof(buf), 0),
              SyscallFailsWithErrno(ESPIPE));

  struct iovec iov;
  iov.iov_base = &buf;
  iov.iov_len = sizeof(buf);
  EXPECT_THAT(preadv(wfd_.get(), &iov, 1, 0), SyscallFailsWithErrno(ESPIPE));
  EXPECT_THAT(pwritev(rfd_.get(), &iov, 1, 0), SyscallFailsWithErrno(ESPIPE));
}

#endif  // ANDROID

TEST_P(PipeTest, WriterSideCloses) {
  SKIP_IF(!CreateBlocking());

  ScopedThread t([this]() {
    int buf = ~kTestValue;
    ASSERT_THAT(read(rfd_.get(), &buf, sizeof(buf)),
                SyscallSucceedsWithValue(sizeof(buf)));
    EXPECT_EQ(buf, kTestValue);
    // This will return when the close() completes.
    ASSERT_THAT(read(rfd_.get(), &buf, sizeof(buf)), SyscallSucceeds());
    // This will return straight away.
    ASSERT_THAT(read(rfd_.get(), &buf, sizeof(buf)),
                SyscallSucceedsWithValue(0));
  });

  // Sleep a bit so the thread can block.
  absl::SleepFor(syncDelay);

  // Write to unblock.
  int buf = kTestValue;
  ASSERT_THAT(write(wfd_.get(), &buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Sleep a bit so the thread can block again.
  absl::SleepFor(syncDelay);

  // Allow the thread to complete.
  ASSERT_THAT(close(wfd_.release()), SyscallSucceeds());
  t.Join();
}

TEST_P(PipeTest, WriterSideClosesReadDataFirst) {
  SKIP_IF(!CreateBlocking());

  int wbuf = kTestValue;
  ASSERT_THAT(write(wfd_.get(), &wbuf, sizeof(wbuf)),
              SyscallSucceedsWithValue(sizeof(wbuf)));
  ASSERT_THAT(close(wfd_.release()), SyscallSucceeds());

  int rbuf;
  ASSERT_THAT(read(rfd_.get(), &rbuf, sizeof(rbuf)),
              SyscallSucceedsWithValue(sizeof(rbuf)));
  EXPECT_EQ(wbuf, rbuf);
  EXPECT_THAT(read(rfd_.get(), &rbuf, sizeof(rbuf)),
              SyscallSucceedsWithValue(0));
}

TEST_P(PipeTest, ReaderSideCloses) {
  SKIP_IF(!CreateBlocking());

  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGPIPE));

  ASSERT_THAT(close(rfd_.release()), SyscallSucceeds());
  int buf = kTestValue;
  EXPECT_THAT(write(wfd_.get(), &buf, sizeof(buf)),
              SyscallFailsWithErrno(EPIPE));

  WaitForSignalDelivery(1);
  ASSERT_EQ(global_num_signals_received, 1);
}

TEST_P(PipeTest, CloseTwice) {
  SKIP_IF(!CreateBlocking());

  int reader = rfd_.release();
  int writer = wfd_.release();
  ASSERT_THAT(close(reader), SyscallSucceeds());
  ASSERT_THAT(close(writer), SyscallSucceeds());
  EXPECT_THAT(close(reader), SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(close(writer), SyscallFailsWithErrno(EBADF));
}

// Blocking write returns EPIPE when read end is closed if nothing has been
// written.
TEST_P(PipeTest, BlockWriteClosed) {
  SKIP_IF(!CreateBlocking());

  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGPIPE));

  absl::Notification notify;
  ScopedThread t([this, &notify]() {
    std::vector<char> buf(Size());
    // Exactly fill the pipe buffer.
    ASSERT_THAT(WriteFd(wfd_.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(buf.size()));

    notify.Notify();

    // Attempt to write one more byte. Blocks.
    // N.B. Don't use WriteFd, we don't want a retry.
    EXPECT_THAT(write(wfd_.get(), buf.data(), 1), SyscallFailsWithErrno(EPIPE));
  });

  notify.WaitForNotification();
  ASSERT_THAT(close(rfd_.release()), SyscallSucceeds());

  WaitForSignalDelivery(1);
  ASSERT_EQ(global_num_signals_received, 1);

  t.Join();
}

// Blocking write returns EPIPE when read end is closed even if something has
// been written.
TEST_P(PipeTest, BlockPartialWriteClosed) {
  SKIP_IF(!CreateBlocking());

  const auto signal_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(RegisterSignalHandler(SIGPIPE));

  ScopedThread t([this]() {
    const int pipe_size = Size();
    std::vector<char> buf(2 * pipe_size);

    // Write more than fits in the buffer. Blocks then returns partial write
    // when the other end is closed. The next call returns EPIPE.
    ASSERT_THAT(write(wfd_.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(pipe_size));
    EXPECT_THAT(write(wfd_.get(), buf.data(), buf.size()),
                SyscallFailsWithErrno(EPIPE));
  });

  // Leave time for write to become blocked.
  absl::SleepFor(syncDelay);

  // Unblock the above.
  ASSERT_THAT(close(rfd_.release()), SyscallSucceeds());

  WaitForSignalDelivery(2);
  ASSERT_EQ(global_num_signals_received, 2);

  t.Join();
}

TEST_P(PipeTest, ReadFromClosedFd) {
  SKIP_IF(!CreateBlocking());

  absl::Notification notify;
  ScopedThread t([this, &notify]() {
    notify.Notify();
    int buf;
    ASSERT_THAT(read(rfd_.get(), &buf, sizeof(buf)),
                SyscallSucceedsWithValue(sizeof(buf)));
    ASSERT_EQ(kTestValue, buf);
  });
  notify.WaitForNotification();

  // Make sure that the thread gets to read().
  absl::SleepFor(syncDelay);

  {
    // We cannot save/restore here as the read end of pipe is closed but there
    // is ongoing read() above. We will not be able to restart the read()
    // successfully in restore run since the read fd is closed.
    const DisableSave ds;
    ASSERT_THAT(close(rfd_.release()), SyscallSucceeds());
    int buf = kTestValue;
    ASSERT_THAT(write(wfd_.get(), &buf, sizeof(buf)),
                SyscallSucceedsWithValue(sizeof(buf)));
    t.Join();
  }
}

TEST_P(PipeTest, FionRead) {
  SKIP_IF(!CreateBlocking());

  int n;
  ASSERT_THAT(ioctl(rfd_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);
  ASSERT_THAT(ioctl(wfd_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  std::vector<char> buf(Size());
  ASSERT_THAT(write(wfd_.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(buf.size()));

  EXPECT_THAT(ioctl(rfd_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, buf.size());
  EXPECT_THAT(ioctl(wfd_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, buf.size());
}

// Test that opening an empty anonymous pipe RDONLY via /proc/self/fd/N does not
// block waiting for a writer.
TEST_P(PipeTest, OpenViaProcSelfFD) {
  SKIP_IF(!CreateBlocking());
  SKIP_IF(IsNamedPipe());

  // Close the write end of the pipe.
  ASSERT_THAT(close(wfd_.release()), SyscallSucceeds());

  // Open other side via /proc/self/fd.  It should not block.
  FileDescriptor proc_self_fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(absl::StrCat("/proc/self/fd/", rfd_.get()), O_RDONLY));
}

// Test that opening and reading from an anonymous pipe (with existing writes)
// RDONLY via /proc/self/fd/N returns the existing data.
TEST_P(PipeTest, OpenViaProcSelfFDWithWrites) {
  SKIP_IF(!CreateBlocking());
  SKIP_IF(IsNamedPipe());

  // Write to the pipe and then close the write fd.
  int wbuf = kTestValue;
  ASSERT_THAT(write(wfd_.get(), &wbuf, sizeof(wbuf)),
              SyscallSucceedsWithValue(sizeof(wbuf)));
  ASSERT_THAT(close(wfd_.release()), SyscallSucceeds());

  // Open read side via /proc/self/fd, and read from it.
  FileDescriptor proc_self_fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(absl::StrCat("/proc/self/fd/", rfd_.get()), O_RDONLY));
  int rbuf;
  ASSERT_THAT(read(proc_self_fd.get(), &rbuf, sizeof(rbuf)),
              SyscallSucceedsWithValue(sizeof(rbuf)));
  EXPECT_EQ(wbuf, rbuf);
}

// Test that accesses of /proc/<PID>/fd correctly decrement the refcount.
TEST_P(PipeTest, ProcFDReleasesFile) {
  SKIP_IF(!CreateBlocking());

  // Stat the pipe FD, which shouldn't alter the refcount.
  struct stat wst;
  ASSERT_THAT(lstat(absl::StrCat("/proc/self/fd/", wfd_.get()).c_str(), &wst),
              SyscallSucceeds());

  // Close the write end and ensure that read indicates EOF.
  wfd_.reset();
  char buf;
  ASSERT_THAT(read(rfd_.get(), &buf, 1), SyscallSucceedsWithValue(0));
}

// Same for /proc/<PID>/fdinfo.
TEST_P(PipeTest, ProcFDInfoReleasesFile) {
  SKIP_IF(!CreateBlocking());

  // Stat the pipe FD, which shouldn't alter the refcount.
  struct stat wst;
  ASSERT_THAT(
      lstat(absl::StrCat("/proc/self/fdinfo/", wfd_.get()).c_str(), &wst),
      SyscallSucceeds());

  // Close the write end and ensure that read indicates EOF.
  wfd_.reset();
  char buf;
  ASSERT_THAT(read(rfd_.get(), &buf, 1), SyscallSucceedsWithValue(0));
}

TEST_P(PipeTest, SizeChange) {
  SKIP_IF(!CreateBlocking());

  // Set the minimum possible size.
  ASSERT_THAT(fcntl(rfd_.get(), F_SETPIPE_SZ, 0), SyscallSucceeds());
  int min = Size();
  EXPECT_GT(min, 0);  // Should be rounded up.

  // Set from the read end.
  ASSERT_THAT(fcntl(rfd_.get(), F_SETPIPE_SZ, min + 1), SyscallSucceeds());
  int med = Size();
  EXPECT_GT(med, min);  // Should have grown, may be rounded.

  // Set from the write end.
  ASSERT_THAT(fcntl(wfd_.get(), F_SETPIPE_SZ, med + 1), SyscallSucceeds());
  int max = Size();
  EXPECT_GT(max, med);  // Ditto.
}

TEST_P(PipeTest, SizeChangeMax) {
  SKIP_IF(!CreateBlocking());

  // Assert there's some maximum.
  EXPECT_THAT(fcntl(rfd_.get(), F_SETPIPE_SZ, 0x7fffffffffffffff),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(fcntl(wfd_.get(), F_SETPIPE_SZ, 0x7fffffffffffffff),
              SyscallFailsWithErrno(EINVAL));
}

TEST_P(PipeTest, SizeChangeFull) {
  SKIP_IF(!CreateBlocking());

  // Resize the pipe to 2 pages, fill it, and try to shrink it to 1 page.
  // We use explicit sizes instead of relative adjustments from the default
  // because:
  // 1. On systems with 64KB pages, the default 16-page pipe is already at the
  //    1MB maximum size limit, so attempting to grow it first would fail.
  // 2. The "smallbuffer" test configuration initializes pipes to 1 page (the
  //    absolute kernel minimum), so we cannot shrink it below its initial size
  //    to trigger EBUSY.
  ASSERT_THAT(fcntl(wfd_.get(), F_SETPIPE_SZ, 2 * kPageSize),
              SyscallSucceeds());
  std::vector<char> buf(Size());
  ASSERT_THAT(write(wfd_.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(buf.size()));
  EXPECT_THAT(fcntl(wfd_.get(), F_SETPIPE_SZ, kPageSize),
              SyscallFailsWithErrno(EBUSY));
}

TEST_P(PipeTest, Streaming) {
  SKIP_IF(!CreateBlocking());

  // We make too many calls to go through full save cycles.
  DisableSave ds;

  // Size() requires 2 syscalls, call it once and remember the value.
  const size_t pipe_size = Size();
  const size_t streamed_bytes = 4 * pipe_size;

  absl::Notification notify;
  ScopedThread t([&, this]() {
    std::vector<char> buf(1024);
    // Don't start until it's full.
    notify.WaitForNotification();
    size_t total = 0;
    while (total < streamed_bytes) {
      ASSERT_THAT(read(rfd_.get(), buf.data(), buf.size()),
                  SyscallSucceedsWithValue(buf.size()));
      total += buf.size();
    }
  });

  // Write 4 bytes * pipe_size. It will fill up the pipe once, notify the reader
  // to start. Then we write pipe size worth 3 more times to ensure the reader
  // can follow along.
  //
  // The size of each write (which is determined by buf.size()) must be smaller
  // than the size of the pipe (which, in the "smallbuffer" configuration, is 1
  // page) for the check for notify.Notify() below to be correct.
  std::vector<char> buf(1024);
  RandomizeBuffer(buf.data(), buf.size());
  size_t total = 0;
  while (total < streamed_bytes) {
    ASSERT_THAT(write(wfd_.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(buf.size()));
    total += buf.size();

    // Is the next write about to fill up the buffer? Wake up the reader once.
    if (total < pipe_size && (total + buf.size()) >= pipe_size) {
      notify.Notify();
    }
  }
}

TEST_P(PipeTest, ZeroSize) {
  SKIP_IF(!CreateBlocking());

  ASSERT_THAT(write(wfd_.get(), nullptr, 0), SyscallSucceedsWithValue(0));
  ASSERT_THAT(read(rfd_.get(), nullptr, 0), SyscallSucceedsWithValue(0));
}

// Test that we can open more FDs than the max default value without crashing.
TEST_P(PipeTest, PipeFdCount) {
  SKIP_IF(!CreateBlocking());

  // We make too many calls to go through full save cycles.
  DisableSave ds;
  constexpr size_t kMaxFd = 66000;
  std::vector<int> fds;

  while (true) {
    int pipefd[2];
    ASSERT_THAT(pipe2(pipefd, 0), SyscallSucceeds());
    ASSERT_NE(pipefd[0], pipefd[1]);
    fds.push_back(pipefd[0]);
    fds.push_back(pipefd[1]);
    if (static_cast<size_t>(pipefd[1]) > kMaxFd) {
      break;
    }
  }

  for (const auto fd : fds) {
    close(fd);
  }
}

std::string PipeCreatorName(::testing::TestParamInfo<PipeCreator> info) {
  return info.param.name_;  // Use the name specified.
}

INSTANTIATE_TEST_SUITE_P(
    Pipes, PipeTest,
    ::testing::Values(
        PipeCreator{
            "pipe",
            [](int fds[2], bool* is_blocking, bool* is_namedpipe) {
              ASSERT_THAT(pipe(fds), SyscallSucceeds());
              *is_blocking = true;
              *is_namedpipe = false;
            },
        },
        PipeCreator{
            "pipe2blocking",
            [](int fds[2], bool* is_blocking, bool* is_namedpipe) {
              ASSERT_THAT(pipe2(fds, 0), SyscallSucceeds());
              *is_blocking = true;
              *is_namedpipe = false;
            },
        },
        PipeCreator{
            "pipe2nonblocking",
            [](int fds[2], bool* is_blocking, bool* is_namedpipe) {
              ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
              *is_blocking = false;
              *is_namedpipe = false;
            },
        },
        PipeCreator{
            "smallbuffer",
            [](int fds[2], bool* is_blocking, bool* is_namedpipe) {
              // Set to the minimum available size (will round up).
              ASSERT_THAT(pipe(fds), SyscallSucceeds());
              ASSERT_THAT(fcntl(fds[0], F_SETPIPE_SZ, 0), SyscallSucceeds());
              *is_blocking = true;
              *is_namedpipe = false;
            },
        },
        PipeCreator{
            "namednonblocking",
            [](int fds[2], bool* is_blocking, bool* is_namedpipe) {
              // Create a new file-based pipe (non-blocking).
              std::string path;
              {
                auto file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
                path = file.path();
              }
              SKIP_IF(mkfifo(path.c_str(), 0644) != 0);
              fds[0] = open(path.c_str(), O_NONBLOCK | O_RDONLY);
              fds[1] = open(path.c_str(), O_NONBLOCK | O_WRONLY);
              MaybeSave();
              *is_blocking = false;
              *is_namedpipe = true;
            },
        },
        PipeCreator{
            "namedblocking",
            [](int fds[2], bool* is_blocking, bool* is_namedpipe) {
              // Create a new file-based pipe (blocking).
              std::string path;
              {
                auto file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
                path = file.path();
              }
              SKIP_IF(mkfifo(path.c_str(), 0644) != 0);
              ScopedThread t(
                  [&path, &fds]() { fds[1] = open(path.c_str(), O_WRONLY); });
              fds[0] = open(path.c_str(), O_RDONLY);
              t.Join();
              MaybeSave();
              *is_blocking = true;
              *is_namedpipe = true;
            },
        }),
    PipeCreatorName);

}  // namespace
}  // namespace testing
}  // namespace gvisor
