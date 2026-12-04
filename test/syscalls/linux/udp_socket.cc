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

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/icmp6.h>
#include <netinet/ip_icmp.h>
#include <sched.h>
#include <stdlib.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"

#ifdef __linux__
#include <linux/capability.h>
#include <linux/errqueue.h>
#include <linux/filter.h>
#include <linux/if.h>
#include <linux/netlink.h>
#include <netinet/ip.h>
#include <sys/epoll.h>

#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#else
#include <net/if.h>
#endif  // __linux__
#include <netinet/in.h>
#include <netinet/udp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "absl/strings/str_format.h"
#ifndef SIOCGSTAMP
#include <linux/sockios.h>
#endif

#include "gtest/gtest.h"
#include "absl/base/macros.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/ip_socket_test_util.h"
#include "test/syscalls/linux/unix_domain_socket_test_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef SOL_UDPLITE
#define SOL_UDPLITE 136
#endif
#ifndef UDP_NO_CHECK6_TX
#define UDP_NO_CHECK6_TX 101
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif

namespace {

int IcmpTimeoutMillis() {
  // Fuchsia's CI infra is susceptible to timing jumps. Set a negative timeout
  // so that poll will block indefinitely, which effectively delegates the
  // timeout to infra.
  return GvisorPlatform() == Platform::kFuchsia ? -1 : 1000;
}

// Fixture for tests parameterized by the address family to use (AF_INET and
// AF_INET6) when creating sockets.
class UdpSocketTest : public ::testing::TestWithParam<int> {
 protected:
  // Creates two sockets that will be used by test cases.
  void SetUp() override;

  // Binds the socket bind_ to the loopback and updates bind_addr_.
  PosixError BindLoopback();

  // Binds the socket bind_ to Any and updates bind_addr_.
  PosixError BindAny();

  // Binds given socket to address addr and updates.
  PosixError BindSocket(int socket, struct sockaddr* addr);

  // Return initialized Any address to port 0.
  struct sockaddr_storage InetAnyAddr();

  // Return initialized Loopback address to port 0.
  struct sockaddr_storage InetLoopbackAddr();

  // Disconnects socket sockfd.
  void Disconnect(int sockfd);

  // Socket used by Bind methods
  FileDescriptor bind_;

  // Second socket used for tests.
  FileDescriptor sock_;

  // Address for bind_ socket.
  struct sockaddr* bind_addr_;

  // Initialized to the length based on GetParam().
  socklen_t addrlen_;

  // Storage for bind_addr_.
  struct sockaddr_storage bind_addr_storage_;

 private:
  // Helper to initialize addrlen_ for the test case.
  socklen_t GetAddrLength();
};

// Blocks until POLLIN is signaled on fd.
void BlockUntilPollin(int fd) {
  constexpr int kInfiniteTimeout = -1;
  pollfd pfd = {
      .fd = fd,
      .events = POLLIN,
  };
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kInfiniteTimeout),
              SyscallSucceedsWithValue(1));
  ASSERT_EQ(pfd.revents, POLLIN);
}

// Gets a pointer to the port component of the given address.
uint16_t* Port(struct sockaddr_storage* addr) {
  switch (addr->ss_family) {
    case AF_INET: {
      auto sin = reinterpret_cast<struct sockaddr_in*>(addr);
      return &sin->sin_port;
    }
    case AF_INET6: {
      auto sin6 = reinterpret_cast<struct sockaddr_in6*>(addr);
      return &sin6->sin6_port;
    }
  }

  return nullptr;
}

// Sets addr port to "port".
void SetPort(struct sockaddr_storage* addr, uint16_t port) {
  switch (addr->ss_family) {
    case AF_INET: {
      auto sin = reinterpret_cast<struct sockaddr_in*>(addr);
      sin->sin_port = port;
      break;
    }
    case AF_INET6: {
      auto sin6 = reinterpret_cast<struct sockaddr_in6*>(addr);
      sin6->sin6_port = port;
      break;
    }
  }
}

void UdpSocketTest::SetUp() {
  addrlen_ = GetAddrLength();

  bind_ =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
  memset(&bind_addr_storage_, 0, sizeof(bind_addr_storage_));
  bind_addr_ = AsSockAddr(&bind_addr_storage_);

  sock_ =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
}

PosixError UdpSocketTest::BindLoopback() {
  bind_addr_storage_ = InetLoopbackAddr();
  struct sockaddr* bind_addr_ = AsSockAddr(&bind_addr_storage_);
  return BindSocket(bind_.get(), bind_addr_);
}

PosixError UdpSocketTest::BindAny() {
  bind_addr_storage_ = InetAnyAddr();
  struct sockaddr* bind_addr_ = AsSockAddr(&bind_addr_storage_);
  return BindSocket(bind_.get(), bind_addr_);
}

PosixError UdpSocketTest::BindSocket(int socket, struct sockaddr* addr) {
  socklen_t len = sizeof(bind_addr_storage_);

  // Bind, then check that we get the right address.
  RETURN_ERROR_IF_SYSCALL_FAIL(bind(socket, addr, addrlen_));

  RETURN_ERROR_IF_SYSCALL_FAIL(getsockname(socket, addr, &len));

  if (addrlen_ != len) {
    return PosixError(
        EINVAL,
        absl::StrFormat("getsockname len: %u expected: %u", len, addrlen_));
  }
  return PosixError(0);
}

socklen_t UdpSocketTest::GetAddrLength() {
  struct sockaddr_storage addr;
  if (GetParam() == AF_INET) {
    auto sin = reinterpret_cast<struct sockaddr_in*>(&addr);
    return sizeof(*sin);
  }

  auto sin6 = reinterpret_cast<struct sockaddr_in6*>(&addr);
  return sizeof(*sin6);
}

sockaddr_storage UdpSocketTest::InetAnyAddr() {
  struct sockaddr_storage addr;
  memset(&addr, 0, sizeof(addr));
  AsSockAddr(&addr)->sa_family = GetParam();

  if (GetParam() == AF_INET) {
    auto sin = reinterpret_cast<struct sockaddr_in*>(&addr);
    sin->sin_addr.s_addr = htonl(INADDR_ANY);
    sin->sin_port = htons(0);
    return addr;
  }

  auto sin6 = reinterpret_cast<struct sockaddr_in6*>(&addr);
  sin6->sin6_addr = IN6ADDR_ANY_INIT;
  sin6->sin6_port = htons(0);
  return addr;
}

sockaddr_storage UdpSocketTest::InetLoopbackAddr() {
  return gvisor::testing::InetLoopbackAddr(GetParam());
}

void UdpSocketTest::Disconnect(int sockfd) {
  sockaddr_storage addr_storage = InetAnyAddr();
  sockaddr* addr = AsSockAddr(&addr_storage);
  socklen_t addrlen = sizeof(addr_storage);

  addr->sa_family = AF_UNSPEC;
  ASSERT_THAT(connect(sockfd, addr, addrlen), SyscallSucceeds());

  // Check that after disconnect the socket is bound to the ANY address.
  EXPECT_THAT(getsockname(sockfd, addr, &addrlen), SyscallSucceeds());
  if (GetParam() == AF_INET) {
    auto addr_out = reinterpret_cast<struct sockaddr_in*>(addr);
    EXPECT_EQ(addrlen, sizeof(*addr_out));
    EXPECT_EQ(addr_out->sin_addr.s_addr, htonl(INADDR_ANY));
  } else {
    auto addr_out = reinterpret_cast<struct sockaddr_in6*>(addr);
    EXPECT_EQ(addrlen, sizeof(*addr_out));
    struct in6_addr loopback = IN6ADDR_ANY_INIT;

    EXPECT_EQ(memcmp(&addr_out->sin6_addr, &loopback, sizeof(in6_addr)), 0);
  }
}

TEST_P(UdpSocketTest, Creation) {
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
  EXPECT_THAT(close(sock.release()), SyscallSucceeds());

  sock = ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, 0));
  EXPECT_THAT(close(sock.release()), SyscallSucceeds());

  ASSERT_THAT(socket(GetParam(), SOCK_STREAM, IPPROTO_UDP), SyscallFails());
}

TEST_P(UdpSocketTest, Getsockname) {
  // Check that we're not bound.
  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(bind_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  struct sockaddr_storage any = InetAnyAddr();
  EXPECT_EQ(memcmp(&addr, AsSockAddr(&any), addrlen_), 0);

  ASSERT_NO_ERRNO(BindLoopback());

  EXPECT_THAT(getsockname(bind_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_EQ(memcmp(&addr, bind_addr_, addrlen_), 0);
}

TEST_P(UdpSocketTest, Getpeername) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Check that we're not connected.
  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallFailsWithErrno(ENOTCONN));

  // Connect, then check that we get the right address.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_EQ(memcmp(&addr, bind_addr_, addrlen_), 0);
}

TEST_P(UdpSocketTest, SendNotConnected) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Do send & write, they must fail.
  char buf[512] = {};
  EXPECT_THAT(send(sock_.get(), buf, sizeof(buf), 0),
              SyscallFailsWithErrno(EDESTADDRREQ));

  EXPECT_THAT(write(sock_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EDESTADDRREQ));

  // Use sendto.
  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Check that we're bound now.
  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_NE(*Port(&addr), 0);
}

TEST_P(UdpSocketTest, ConnectBinds) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Connect the socket.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Check that we're bound now.
  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_NE(*Port(&addr), 0);
}

TEST_P(UdpSocketTest, ReceiveNotBound) {
  char buf[512] = {};
  EXPECT_THAT(recv(sock_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

TEST_P(UdpSocketTest, Bind) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Try to bind again.
  EXPECT_THAT(bind(bind_.get(), bind_addr_, addrlen_),
              SyscallFailsWithErrno(EINVAL));

  // Check that we're still bound to the original address.
  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(bind_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_EQ(memcmp(&addr, bind_addr_, addrlen_), 0);
}

TEST_P(UdpSocketTest, BindInUse) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Try to bind again.
  EXPECT_THAT(bind(sock_.get(), bind_addr_, addrlen_),
              SyscallFailsWithErrno(EADDRINUSE));
}

TEST_P(UdpSocketTest, ConnectWriteToInvalidPort) {
  // Discover a free unused port by creating a new UDP socket, binding it
  // recording the just bound port and closing it. This is not guaranteed as it
  // can still race with other port UDP sockets trying to bind a port at the
  // same time.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  socklen_t addrlen = sizeof(addr_storage);
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
  ASSERT_THAT(bind(s.get(), addr, addrlen), SyscallSucceeds());
  ASSERT_THAT(getsockname(s.get(), addr, &addrlen), SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_NE(*Port(&addr_storage), 0);
  // Connect to the same address. This won't send data yet but will ensure that
  // the local port chosen for the connecting socket is different from the
  // remote port, since it is still in use.
  ASSERT_THAT(connect(sock_.get(), addr, addrlen_), SyscallSucceeds());

  // Now free the destination port and then send a packet to it. This should
  // generate an ECONNREFUSED error.
  ASSERT_THAT(close(s.release()), SyscallSucceeds());
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));
  // Send from sock_ to an unbound port.
  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, addr, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Poll to make sure we get the ICMP error back.
  struct pollfd pfd = {sock_.get(), POLLERR, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, IcmpTimeoutMillis()),
              SyscallSucceedsWithValue(1));

  // Now verify that we got an ICMP error back of ECONNREFUSED.
  int err;
  socklen_t optlen = sizeof(err);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_SOCKET, SO_ERROR, &err, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(err, ECONNREFUSED);
  ASSERT_EQ(optlen, sizeof(err));
}

TEST_P(UdpSocketTest, ConnectSimultaneousWriteToInvalidPort) {
  // Discover a free unused port by creating a new UDP socket, binding it
  // recording the just bound port and closing it. This is not guaranteed as it
  // can still race with other port UDP sockets trying to bind a port at the
  // same time.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  socklen_t addrlen = sizeof(addr_storage);
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
  ASSERT_THAT(bind(s.get(), addr, addrlen), SyscallSucceeds());
  ASSERT_THAT(getsockname(s.get(), addr, &addrlen), SyscallSucceeds());
  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_NE(*Port(&addr_storage), 0);
  ASSERT_THAT(close(s.release()), SyscallSucceeds());

  // Now connect to the port that we just released.
  //
  // Duplicate the socket file descriptor to prevent a TSan data race.
  // TSan flags concurrent socket operations on the identical host FD
  // (from the concurrent sendto() in the main thread) as a data race,
  // so use a separate FD pointing to the same underlying socket.
  int dup_fd = dup(sock_.get());
  ASSERT_GE(dup_fd, 0);
  ScopedThread t([&, dup_fd] {
    ASSERT_THAT(connect(dup_fd, addr, addrlen_), SyscallSucceeds());
    close(dup_fd);
  });

  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));
  // Send from sock_ to an unbound port.
  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, addr, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));
  t.Join();
}

TEST_P(UdpSocketTest, ReceiveAfterConnect) {
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Send from sock_ to bind_
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));
  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Receive the data.
  char received[sizeof(buf)] = {};
  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(sizeof(received)));
  EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);
}

TEST_P(UdpSocketTest, ReceiveAfterDisconnect) {
  ASSERT_NO_ERRNO(BindLoopback());

  for (int i = 0; i < 2; i++) {
    // Connect sock_ to bound address.
    ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

    struct sockaddr_storage addr;
    socklen_t addrlen = sizeof(addr);
    EXPECT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
    EXPECT_EQ(addrlen, addrlen_);

    // Send from sock to bind_.
    char buf[512] = {};
    RandomizeBuffer(buf, sizeof(buf));

    ASSERT_THAT(
        sendto(bind_.get(), buf, sizeof(buf), 0, AsSockAddr(&addr), addrlen),
        SyscallSucceedsWithValue(sizeof(buf)));

    // Receive the data.
    char received[sizeof(buf)] = {};
    EXPECT_THAT(recv(sock_.get(), received, sizeof(received), 0),
                SyscallSucceedsWithValue(sizeof(received)));
    EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);

    // Disconnect sock_.
    struct sockaddr unspec = {};
    unspec.sa_family = AF_UNSPEC;
    ASSERT_THAT(connect(sock_.get(), &unspec, sizeof(unspec.sa_family)),
                SyscallSucceeds());
  }
}

TEST_P(UdpSocketTest, Connect) {
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Check that we're connected to the right peer.
  struct sockaddr_storage peer;
  socklen_t peerlen = sizeof(peer);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&peer), &peerlen),
              SyscallSucceeds());
  EXPECT_EQ(peerlen, addrlen_);
  EXPECT_EQ(memcmp(&peer, bind_addr_, addrlen_), 0);

  // Try to bind after connect.
  struct sockaddr_storage any = InetAnyAddr();
  EXPECT_THAT(bind(sock_.get(), AsSockAddr(&any), addrlen_),
              SyscallFailsWithErrno(EINVAL));

  struct sockaddr_storage bind2_storage = InetLoopbackAddr();
  struct sockaddr* bind2_addr = AsSockAddr(&bind2_storage);
  FileDescriptor bind2 =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
  ASSERT_NO_ERRNO(BindSocket(bind2.get(), bind2_addr));

  // Try to connect again.
  EXPECT_THAT(connect(sock_.get(), bind2_addr, addrlen_), SyscallSucceeds());

  // Check that peer name changed.
  peerlen = sizeof(peer);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&peer), &peerlen),
              SyscallSucceeds());
  EXPECT_EQ(peerlen, addrlen_);
  EXPECT_EQ(memcmp(&peer, bind2_addr, addrlen_), 0);
}

TEST_P(UdpSocketTest, ConnectAnyZero) {
  struct sockaddr_storage any = InetAnyAddr();
  EXPECT_THAT(connect(sock_.get(), AsSockAddr(&any), addrlen_),
              SyscallSucceeds());

  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(UdpSocketTest, ConnectAnyWithPort) {
  ASSERT_NO_ERRNO(BindAny());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
}

TEST_P(UdpSocketTest, DisconnectAfterConnectAny) {
  struct sockaddr_storage any = InetAnyAddr();
  EXPECT_THAT(connect(sock_.get(), AsSockAddr(&any), addrlen_),
              SyscallSucceeds());

  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallFailsWithErrno(ENOTCONN));

  Disconnect(sock_.get());
}

TEST_P(UdpSocketTest, DisconnectAfterConnectAnyWithPort) {
  ASSERT_NO_ERRNO(BindAny());
  EXPECT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  ASSERT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_EQ(*Port(&bind_addr_storage_), *Port(&addr));

  Disconnect(sock_.get());
}

TEST_P(UdpSocketTest, DisconnectAfterBind) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind to the next available port near bind_.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  bool bound = false;
  uint16_t base_port = ntohs(*Port(&bind_addr_storage_));
  for (int i = 1; i <= 10; ++i) {
    SetPort(&addr_storage, base_port - i);
    if (BindSocket(sock_.get(), addr).ok()) {
      bound = true;
      break;
    }
  }
  ASSERT_TRUE(bound);

  // Connect the socket.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  struct sockaddr_storage unspec = {};
  unspec.ss_family = AF_UNSPEC;
  EXPECT_THAT(
      connect(sock_.get(), AsSockAddr(&unspec), sizeof(unspec.ss_family)),
      SyscallSucceeds());

  // Check that we're still bound.
  socklen_t addrlen = sizeof(unspec);
  EXPECT_THAT(getsockname(sock_.get(), AsSockAddr(&unspec), &addrlen),
              SyscallSucceeds());

  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_EQ(memcmp(addr, &unspec, addrlen_), 0);

  addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), addr, &addrlen),
              SyscallFailsWithErrno(ENOTCONN));
}

void ConnectThenDisconnect(const FileDescriptor& sock,
                           const sockaddr* bind_addr,
                           const socklen_t expected_addrlen) {
  // Connect the bound socket.
  ASSERT_THAT(connect(sock.get(), bind_addr, expected_addrlen),
              SyscallSucceeds());

  // Disconnect.
  {
    sockaddr_storage unspec = {.ss_family = AF_UNSPEC};
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&unspec), sizeof(unspec)),
                SyscallSucceeds());
  }
  {
    // Check that we're not in a bound state.
    sockaddr_storage addr;
    socklen_t addrlen = sizeof(addr);
    ASSERT_THAT(getsockname(sock.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
    ASSERT_EQ(addrlen, expected_addrlen);
    // Everything should be the zero value except the address family.
    sockaddr_storage expected = {
        .ss_family = bind_addr->sa_family,
    };
    EXPECT_EQ(memcmp(&expected, &addr, expected_addrlen), 0);
  }

  {
    // We are not connected so we have no peer.
    sockaddr_storage addr;
    socklen_t addrlen = sizeof(addr);
    EXPECT_THAT(getpeername(sock.get(), AsSockAddr(&addr), &addrlen),
                SyscallFailsWithErrno(ENOTCONN));
  }
}

TEST_P(UdpSocketTest, DisconnectAfterBindToUnspecAndConnect) {
  ASSERT_NO_ERRNO(BindLoopback());

  sockaddr_storage unspec = {.ss_family = AF_UNSPEC};
  int bind_res = bind(sock_.get(), AsSockAddr(&unspec), sizeof(unspec));
  if ((!IsRunningOnGvisor() || IsRunningWithHostinet()) &&
      GetParam() == AF_INET) {
    // Linux allows this for undocumented compatibility reasons:
    // https://github.com/torvalds/linux/commit/29c486df6a208432b370bd4be99ae1369ede28d8.
    //
    // TODO(https://gvisor.dev/issue/6575): Match Linux's behaviour.
    ASSERT_THAT(bind_res, SyscallSucceeds());
  } else {
    ASSERT_THAT(bind_res, SyscallFailsWithErrno(EAFNOSUPPORT));
  }

  ASSERT_NO_FATAL_FAILURE(ConnectThenDisconnect(sock_, bind_addr_, addrlen_));
}

TEST_P(UdpSocketTest, DisconnectAfterConnectWithoutBind) {
  ASSERT_NO_ERRNO(BindLoopback());

  ASSERT_NO_FATAL_FAILURE(ConnectThenDisconnect(sock_, bind_addr_, addrlen_));
}

TEST_P(UdpSocketTest, BindToAnyConnnectToLocalhost) {
  ASSERT_NO_ERRNO(BindAny());

  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  SetPort(&addr_storage, *Port(&bind_addr_storage_) - 1);
  socklen_t addrlen = sizeof(addr);

  // Connect the socket.
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  EXPECT_THAT(getsockname(bind_.get(), addr, &addrlen), SyscallSucceeds());

  // If the socket is bound to ANY and connected to a loopback address,
  // getsockname() has to return the loopback address.
  if (GetParam() == AF_INET) {
    auto addr_out = reinterpret_cast<struct sockaddr_in*>(addr);
    EXPECT_EQ(addrlen, sizeof(*addr_out));
    EXPECT_EQ(addr_out->sin_addr.s_addr, htonl(INADDR_LOOPBACK));
  } else {
    auto addr_out = reinterpret_cast<struct sockaddr_in6*>(addr);
    struct in6_addr loopback = IN6ADDR_LOOPBACK_INIT;
    EXPECT_EQ(addrlen, sizeof(*addr_out));
    EXPECT_EQ(memcmp(&addr_out->sin6_addr, &loopback, sizeof(in6_addr)), 0);
  }
}

TEST_P(UdpSocketTest, DisconnectAfterBindToAny) {
  ASSERT_NO_ERRNO(BindLoopback());

  struct sockaddr_storage any_storage = InetAnyAddr();
  struct sockaddr* any = AsSockAddr(&any_storage);
  SetPort(&any_storage, *Port(&bind_addr_storage_) - 1);

  ASSERT_NO_ERRNO(BindSocket(sock_.get(), any));

  // Connect the socket.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  Disconnect(sock_.get());

  // Check that we're still bound.
  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  EXPECT_EQ(addrlen, addrlen_);
  EXPECT_EQ(memcmp(&addr, any, addrlen), 0);

  addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&addr), &addrlen),
              SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(UdpSocketTest, Disconnect) {
  ASSERT_NO_ERRNO(BindLoopback());

  struct sockaddr_storage any_storage = InetAnyAddr();
  struct sockaddr* any = AsSockAddr(&any_storage);
  SetPort(&any_storage, *Port(&bind_addr_storage_) - 1);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), any));

  for (int i = 0; i < 2; i++) {
    // Try to connect again.
    EXPECT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

    // Check that we're connected to the right peer.
    struct sockaddr_storage peer;
    socklen_t peerlen = sizeof(peer);
    EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&peer), &peerlen),
                SyscallSucceeds());
    EXPECT_EQ(peerlen, addrlen_);
    EXPECT_EQ(memcmp(&peer, bind_addr_, addrlen_), 0);

    // Try to disconnect.
    struct sockaddr_storage addr = {};
    addr.ss_family = AF_UNSPEC;
    EXPECT_THAT(connect(sock_.get(), AsSockAddr(&addr), sizeof(addr.ss_family)),
                SyscallSucceeds());

    peerlen = sizeof(peer);
    EXPECT_THAT(getpeername(sock_.get(), AsSockAddr(&peer), &peerlen),
                SyscallFailsWithErrno(ENOTCONN));

    // Check that we're still bound.
    socklen_t addrlen = sizeof(addr);
    EXPECT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
    EXPECT_EQ(addrlen, addrlen_);
    EXPECT_EQ(*Port(&addr), *Port(&any_storage));
  }
}

TEST_P(UdpSocketTest, ConnectBadAddress) {
  struct sockaddr addr = {};
  addr.sa_family = GetParam();
  ASSERT_THAT(connect(sock_.get(), &addr, sizeof(addr.sa_family)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_P(UdpSocketTest, SendToAddressOtherThanConnected) {
  ASSERT_NO_ERRNO(BindLoopback());

  struct sockaddr_storage addr_storage = InetAnyAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  SetPort(&addr_storage, *Port(&bind_addr_storage_) - 1);

  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Send to a different destination than we're connected to.
  char buf[512] = {};
  EXPECT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, addr, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));
}

TEST_P(UdpSocketTest, ConnectAndSendNoReceiver) {
  ASSERT_NO_ERRNO(BindLoopback());
  // Connect to loopback:bind_addr_ which should *hopefully* not be bound by an
  // UDP socket. There is no easy way to ensure that the UDP port is not bound
  // by another conncurrently running test. *This is potentially flaky*.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Close the socket after connecting to the bound address to make sure `sock_`
  // doesn't get auto-bound to the same port.
  ASSERT_THAT(close(bind_.release()), SyscallSucceeds());

  char buf[512] = {};
  EXPECT_THAT(send(sock_.get(), buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Poll to make sure we get the ICMP error back before issuing more writes.
  struct pollfd pfd = {sock_.get(), POLLERR, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, IcmpTimeoutMillis()),
              SyscallSucceedsWithValue(1));

  // Next write should fail with ECONNREFUSED due to the ICMP error generated in
  // response to the previous write.
  ASSERT_THAT(send(sock_.get(), buf, sizeof(buf), 0),
              SyscallFailsWithErrno(ECONNREFUSED));

  // The next write should succeed again since the last write call would have
  // retrieved and cleared the socket error.
  ASSERT_THAT(send(sock_.get(), buf, sizeof(buf), 0), SyscallSucceeds());

  // Poll to make sure we get the ICMP error back before issuing more writes.
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, IcmpTimeoutMillis()),
              SyscallSucceedsWithValue(1));

  // Next write should fail with ECONNREFUSED due to the ICMP error generated in
  // response to the previous write.
  ASSERT_THAT(send(sock_.get(), buf, sizeof(buf), 0),
              SyscallFailsWithErrno(ECONNREFUSED));
}

#ifdef __linux__
TEST_P(UdpSocketTest, RecvErrorConnRefusedOtherAFSockOpt) {
  int got;
  socklen_t got_len = sizeof(got);
  if (GetParam() == AF_INET) {
    EXPECT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_RECVERR, &kSockOptOn,
                           sizeof(kSockOptOn)),
                SyscallFailsWithErrno(ENOPROTOOPT));
    EXPECT_THAT(getsockopt(sock_.get(), SOL_IPV6, IPV6_RECVERR, &got, &got_len),
                SyscallFailsWithErrno(ENOTSUP));
    ASSERT_THAT(got_len, sizeof(got));
    return;
  }
  ASSERT_THAT(setsockopt(sock_.get(), SOL_IP, IP_RECVERR, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  {
    EXPECT_THAT(getsockopt(sock_.get(), SOL_IP, IP_RECVERR, &got, &got_len),
                SyscallSucceeds());
    ASSERT_THAT(got_len, sizeof(got));
    EXPECT_THAT(got, kSockOptOn);
  }

  // We will simulate an ICMP error and verify that we don't receive that error
  // via recvmsg(MSG_ERRQUEUE) since we set another address family's RECVERR
  // flag.
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  // Close the bind socket to release the port so that we get an ICMP error
  // when sending packets to it.
  ASSERT_THAT(close(bind_.release()), SyscallSucceeds());

  // Send to an unbound port which should trigger a port unreachable error.
  char buf[1] = {};
  EXPECT_THAT(send(sock_.get(), buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Should not have the error since we did not set the right socket option.
  msghdr msg = {};
  EXPECT_THAT(recvmsg(sock_.get(), &msg, MSG_ERRQUEUE),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(UdpSocketTest, RecvErrorConnRefused) {
  // We will simulate an ICMP error and verify that we do receive that error via
  // recvmsg(MSG_ERRQUEUE).
  ASSERT_NO_ERRNO(BindLoopback());
  // Close the socket to release the port so that we get an ICMP error.
  ASSERT_THAT(close(bind_.release()), SyscallSucceeds());

  // Set IP_RECVERR socket option to enable error queueing.
  int v = kSockOptOn;
  socklen_t optlen = sizeof(v);
  int opt_level = SOL_IP;
  int opt_type = IP_RECVERR;
  if (GetParam() == AF_INET6) {
    opt_level = SOL_IPV6;
    opt_type = IPV6_RECVERR;
  }
  ASSERT_THAT(setsockopt(sock_.get(), opt_level, opt_type, &v, optlen),
              SyscallSucceeds());
  {
    int got;
    socklen_t got_len = sizeof(got);
    EXPECT_THAT(getsockopt(sock_.get(), opt_level, opt_type, &got, &got_len),
                SyscallSucceeds());
    ASSERT_THAT(got_len, sizeof(got));
    EXPECT_THAT(got, kSockOptOn);
  }

  // Connect to loopback:bind_addr_ which should *hopefully* not be bound by an
  // UDP socket. There is no easy way to ensure that the UDP port is not bound
  // by another conncurrently running test. *This is potentially flaky*.
  const int kBufLen = 300;
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  char buf[kBufLen] = {};
  RandomizeBuffer(buf, sizeof(buf));
  // Send from sock_ to an unbound port. This should cause ECONNREFUSED.
  EXPECT_THAT(send(sock_.get(), buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Dequeue error using recvmsg(MSG_ERRQUEUE).
  char got[kBufLen] = {};
  struct iovec iov;
  iov.iov_base = reinterpret_cast<void*>(got);
  iov.iov_len = kBufLen;

  size_t control_buf_len = CMSG_SPACE(sizeof(sock_extended_err) + addrlen_);
  std::vector<char> control_buf(control_buf_len);
  struct sockaddr_storage remote;
  memset(&remote, 0, sizeof(remote));
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_flags = 0;
  msg.msg_control = control_buf.data();
  msg.msg_controllen = control_buf_len;
  msg.msg_name = reinterpret_cast<void*>(&remote);
  msg.msg_namelen = addrlen_;
  struct pollfd pfd = {.fd = sock_.get(), .events = POLLIN};
  int ready = poll(&pfd, 1, 1000);
  ASSERT_TRUE(ready > 0 && (pfd.revents & POLLERR));
  ASSERT_THAT(recvmsg(sock_.get(), &msg, MSG_ERRQUEUE),
              SyscallSucceedsWithValue(kBufLen));

  // Check the contents of msg.
  EXPECT_EQ(memcmp(got, buf, sizeof(buf)), 0);  // iovec check
  EXPECT_NE(msg.msg_flags & MSG_ERRQUEUE, 0);
  EXPECT_EQ(memcmp(&remote, bind_addr_, addrlen_), 0);

  // Check the contents of the control message.
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  ASSERT_NE(cmsg, nullptr);
  EXPECT_EQ(CMSG_NXTHDR(&msg, cmsg), nullptr);
  EXPECT_EQ(cmsg->cmsg_level, opt_level);
  EXPECT_EQ(cmsg->cmsg_type, opt_type);

  // Check the contents of socket error.
  struct sock_extended_err* sock_err =
      (struct sock_extended_err*)CMSG_DATA(cmsg);
  EXPECT_EQ(sock_err->ee_errno, ECONNREFUSED);
  if (GetParam() == AF_INET) {
    EXPECT_EQ(sock_err->ee_origin, SO_EE_ORIGIN_ICMP);
    EXPECT_EQ(sock_err->ee_type, ICMP_DEST_UNREACH);
    EXPECT_EQ(sock_err->ee_code, ICMP_PORT_UNREACH);
  } else {
    EXPECT_EQ(sock_err->ee_origin, SO_EE_ORIGIN_ICMP6);
    EXPECT_EQ(sock_err->ee_type, ICMP6_DST_UNREACH);
    EXPECT_EQ(sock_err->ee_code, ICMP6_DST_UNREACH_NOPORT);
  }

  // Now verify that the socket error was cleared by recvmsg(MSG_ERRQUEUE).
  int err;
  optlen = sizeof(err);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_SOCKET, SO_ERROR, &err, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(err, 0);
  ASSERT_EQ(optlen, sizeof(err));
}
#endif  // __linux__

TEST_P(UdpSocketTest, ZerolengthWriteAllowed) {
  // TODO(gvisor.dev/issue/1202): Hostinet does not support zero length writes.
  SKIP_IF(IsRunningWithHostinet());

  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Connect `bind_` to `sock_`.
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  char buf[3] = {};
  // Send zero length packet from bind_ to sock_.
  ASSERT_THAT(write(bind_.get(), buf, 0), SyscallSucceedsWithValue(0));

  struct pollfd pfd = {sock_.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout*/ 1000),
              SyscallSucceedsWithValue(1));

  // Receive the packet.
  char received[3] = {};
  EXPECT_THAT(read(sock_.get(), received, sizeof(received)),
              SyscallSucceedsWithValue(0));
}

TEST_P(UdpSocketTest, ZerolengthWriteAllowedNonBlockRead) {
  // TODO(gvisor.dev/issue/1202): Hostinet does not support zero length writes.
  SKIP_IF(IsRunningWithHostinet());

  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Connect `bind_` to `sock_`.
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  // Set sock to non-blocking.
  int opts = 0;
  ASSERT_THAT(opts = fcntl(sock_.get(), F_GETFL), SyscallSucceeds());
  ASSERT_THAT(fcntl(sock_.get(), F_SETFL, opts | O_NONBLOCK),
              SyscallSucceeds());

  char buf[3] = {};
  // Send zero length packet from bind_ to sock_.
  ASSERT_THAT(write(bind_.get(), buf, 0), SyscallSucceedsWithValue(0));

  struct pollfd pfd = {sock_.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
              SyscallSucceedsWithValue(1));

  // Receive the packet.
  char received[3] = {};
  EXPECT_THAT(read(sock_.get(), received, sizeof(received)),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(read(sock_.get(), received, sizeof(received)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(UdpSocketTest, SendAndReceiveNotConnected) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Send some data to bind_.
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));

  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Receive the data.
  char received[sizeof(buf)] = {};
  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(sizeof(received)));
  EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);
}

TEST_P(UdpSocketTest, SendAndReceiveConnected) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Connect `bind_` to `sock_`.
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  // Send some data from sock to bind_.
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));

  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Receive the data.
  char received[sizeof(buf)] = {};
  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(sizeof(received)));
  EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);
}

TEST_P(UdpSocketTest, ReceiveFromNotConnected) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Connect `bind_` to itself.
  ASSERT_THAT(connect(bind_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Send some data from sock to bind_.
  char buf[512] = {};
  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Check that the data isn't received because it was sent from a different
  // address than we're connected.
  EXPECT_THAT(recv(bind_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

TEST_P(UdpSocketTest, ReceiveBeforeConnect) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Send some data from sock to bind_.
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));

  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Wait for the data to arrive.
  ASSERT_NO_FATAL_FAILURE(BlockUntilPollin(bind_.get()));

  // Connect `bind_` to itself.
  ASSERT_THAT(connect(bind_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Receive the data. It works because it was sent before the connect.
  char received[sizeof(buf)] = {};
  EXPECT_THAT(
      RecvTimeout(bind_.get(), received, sizeof(received), 1 /*timeout*/),
      IsPosixErrorOkAndHolds(sizeof(received)));
  EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);

  // Send again. This time it should not be received.
  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  EXPECT_THAT(recv(bind_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

TEST_P(UdpSocketTest, ReceiveFrom) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Connect `bind_` to `sock_`.
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  // Send some data from sock to bind_.
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));

  ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, bind_addr_, addrlen_),
              SyscallSucceedsWithValue(sizeof(buf)));

  // Receive the data and sender address.
  char received[sizeof(buf)] = {};
  struct sockaddr_storage addr2;
  socklen_t addr2len = sizeof(addr2);
  EXPECT_THAT(recvfrom(bind_.get(), received, sizeof(received), 0,
                       AsSockAddr(&addr2), &addr2len),
              SyscallSucceedsWithValue(sizeof(received)));
  EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);
  EXPECT_EQ(addr2len, addrlen_);
  EXPECT_EQ(memcmp(addr, &addr2, addrlen_), 0);
}

TEST_P(UdpSocketTest, Listen) {
  ASSERT_THAT(listen(sock_.get(), SOMAXCONN),
              SyscallFailsWithErrno(EOPNOTSUPP));
}

TEST_P(UdpSocketTest, Accept) {
  ASSERT_THAT(accept(sock_.get(), nullptr, nullptr),
              SyscallFailsWithErrno(EOPNOTSUPP));
}

// This test validates that a read shutdown with pending data allows the read
// to proceed with the data before returning EAGAIN.
TEST_P(UdpSocketTest, ReadShutdownNonblockPendingData) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  // Connect `bind_` to `sock_`.
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  // Connect `sock_` to `bind_addr_`.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Verify that we get EWOULDBLOCK when there is nothing to read.
  char received[512] = {};
  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  const char* buf = "abc";
  EXPECT_THAT(write(sock_.get(), buf, 3), SyscallSucceedsWithValue(3));

  int opts = 0;
  ASSERT_THAT(opts = fcntl(bind_.get(), F_GETFL), SyscallSucceeds());
  ASSERT_THAT(fcntl(bind_.get(), F_SETFL, opts | O_NONBLOCK),
              SyscallSucceeds());
  ASSERT_THAT(opts = fcntl(bind_.get(), F_GETFL), SyscallSucceeds());
  ASSERT_NE(opts & O_NONBLOCK, 0);

  // Wait for the data to arrive.
  ASSERT_NO_FATAL_FAILURE(BlockUntilPollin(bind_.get()));

  EXPECT_THAT(shutdown(bind_.get(), SHUT_RD), SyscallSucceeds());

  // We should get the data even though read has been shutdown.
  EXPECT_THAT(RecvTimeout(bind_.get(), received, 2 /*buf_size*/, 1 /*timeout*/),
              IsPosixErrorOkAndHolds(2));

  // Because we read less than the entire packet length, since it's a packet
  // based socket any subsequent reads should return EWOULDBLOCK.
  EXPECT_THAT(recv(bind_.get(), received, 1, 0),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

// This test is validating that even after a socket is shutdown if it's
// reconnected it will reset the shutdown state.
TEST_P(UdpSocketTest, ReadShutdownSameSocketResetsShutdownState) {
  char received[512] = {};
  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  EXPECT_THAT(shutdown(bind_.get(), SHUT_RD), SyscallFailsWithErrno(ENOTCONN));

  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  // Connect the socket, then try to shutdown again.
  ASSERT_NO_ERRNO(BindLoopback());

  // Connect `bind_` to itself since we know the port number is valid.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  SetPort(&addr_storage, *Port(&bind_addr_storage_));
  ASSERT_THAT(connect(bind_.get(), addr, addrlen_), SyscallSucceeds());

  EXPECT_THAT(recv(bind_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

TEST_P(UdpSocketTest, ReadShutdown) {
  // TODO(gvisor.dev/issue/1202): Calling recv() after shutdown without
  // MSG_DONTWAIT blocks indefinitely.
  SKIP_IF(IsRunningWithHostinet());

  ASSERT_NO_ERRNO(BindLoopback());

  char received[512] = {};
  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  EXPECT_THAT(shutdown(sock_.get(), SHUT_RD), SyscallFailsWithErrno(ENOTCONN));

  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  // Connect the socket, then try to shutdown again.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  EXPECT_THAT(shutdown(sock_.get(), SHUT_RD), SyscallSucceeds());

  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(0));
}

TEST_P(UdpSocketTest, ReadShutdownDifferentThread) {
  // TODO(gvisor.dev/issue/1202): Calling recv() after shutdown without
  // MSG_DONTWAIT blocks indefinitely.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());

  char received[512] = {};
  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  // Connect the socket, then shutdown from another thread.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), MSG_DONTWAIT),
              SyscallFailsWithErrno(EWOULDBLOCK));

  ScopedThread t([&] {
    absl::SleepFor(absl::Milliseconds(200));
    EXPECT_THAT(shutdown(sock_.get(), SHUT_RD), SyscallSucceeds());
  });
  EXPECT_THAT(RetryEINTR(recv)(sock_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(0));
  t.Join();

  EXPECT_THAT(RetryEINTR(recv)(sock_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(0));
}

TEST_P(UdpSocketTest, WriteShutdown) {
  ASSERT_NO_ERRNO(BindLoopback());
  EXPECT_THAT(shutdown(sock_.get(), SHUT_WR), SyscallFailsWithErrno(ENOTCONN));
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  EXPECT_THAT(shutdown(sock_.get(), SHUT_WR), SyscallSucceeds());
}

TEST_P(UdpSocketTest, SynchronousReceive) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Send some data to bind_ from another thread.
  char buf[512] = {};
  RandomizeBuffer(buf, sizeof(buf));

  // Receive the data prior to actually starting the other thread.
  char received[512] = {};
  EXPECT_THAT(
      RetryEINTR(recv)(bind_.get(), received, sizeof(received), MSG_DONTWAIT),
      SyscallFailsWithErrno(EWOULDBLOCK));

  // Start the thread.
  ScopedThread t([&] {
    absl::SleepFor(absl::Milliseconds(200));
    ASSERT_THAT(sendto(sock_.get(), buf, sizeof(buf), 0, this->bind_addr_,
                       this->addrlen_),
                SyscallSucceedsWithValue(sizeof(buf)));
  });

  EXPECT_THAT(RetryEINTR(recv)(bind_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(512));
  EXPECT_EQ(memcmp(buf, received, sizeof(buf)), 0);
}

TEST_P(UdpSocketTest, BoundaryPreserved_SendRecv) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Send 3 packets from sock to bind_.
  constexpr int psize = 100;
  char buf[3 * psize] = {};
  RandomizeBuffer(buf, sizeof(buf));

  for (int i = 0; i < 3; ++i) {
    ASSERT_THAT(
        sendto(sock_.get(), buf + i * psize, psize, 0, bind_addr_, addrlen_),
        SyscallSucceedsWithValue(psize));
  }

  // Receive the data as 3 separate packets.
  std::vector<std::string> rcvd_pkts;
  for (int i = 0; i < 3; ++i) {
    char recv_buf[psize] = {};
    ASSERT_THAT(recv(bind_.get(), recv_buf, psize, 0),
                SyscallSucceedsWithValue(psize));
    rcvd_pkts.push_back(std::string(recv_buf, psize));
  }
  // Note: the packets might be received in a different order.
  for (int i = 0; i < 3; ++i) {
    std::string sent_packet(buf + i * psize, psize);
    EXPECT_THAT(rcvd_pkts, ::testing::Contains(sent_packet));
  }
}

TEST_P(UdpSocketTest, BoundaryPreserved_WritevReadv) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Direct writes from sock to bind_.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // Send 2 packets from sock to bind_, where each packet's data consists of
  // 2 discontiguous iovecs.
  constexpr size_t kPieceSize = 100;
  char buf[4 * kPieceSize] = {};
  RandomizeBuffer(buf, sizeof(buf));

  for (int i = 0; i < 2; i++) {
    struct iovec iov[2];
    for (int j = 0; j < 2; j++) {
      iov[j].iov_base = reinterpret_cast<void*>(
          reinterpret_cast<uintptr_t>(buf) + (i + 2 * j) * kPieceSize);
      iov[j].iov_len = kPieceSize;
    }
    ASSERT_THAT(writev(sock_.get(), iov, 2),
                SyscallSucceedsWithValue(2 * kPieceSize));
  }

  // Receive the data as 2 separate packets.
  char received[6 * kPieceSize] = {};
  memset(received, 0, sizeof(received));
  for (int i = 0; i < 2; i++) {
    struct iovec iov[3];
    for (int j = 0; j < 3; j++) {
      iov[j].iov_base = reinterpret_cast<void*>(
          reinterpret_cast<uintptr_t>(received) + (i + 2 * j) * kPieceSize);
      iov[j].iov_len = kPieceSize;
    }
    ASSERT_THAT(readv(bind_.get(), iov, 3),
                SyscallSucceedsWithValue(2 * kPieceSize));
  }

  std::string sent_pkt0 = std::string(buf, kPieceSize) +
                          std::string(buf + 2 * kPieceSize, kPieceSize);
  std::string sent_pkt1 = std::string(buf + kPieceSize, kPieceSize) +
                          std::string(buf + 3 * kPieceSize, kPieceSize);
  std::string rcvd_pkt0 = std::string(received, kPieceSize) +
                          std::string(received + 2 * kPieceSize, kPieceSize);
  std::string rcvd_pkt1 = std::string(received + kPieceSize, kPieceSize) +
                          std::string(received + 3 * kPieceSize, kPieceSize);
  EXPECT_THAT(std::vector<std::string>({rcvd_pkt0, rcvd_pkt1}),
              ::testing::UnorderedElementsAre(sent_pkt0, sent_pkt1));
}

TEST_P(UdpSocketTest, BoundaryPreserved_SendMsgRecvMsg) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Send 2 packets from sock to bind_, where each packet's data consists of
  // 2 discontiguous iovecs.
  constexpr size_t kPieceSize = 100;
  char buf[4 * kPieceSize] = {};
  RandomizeBuffer(buf, sizeof(buf));

  for (int i = 0; i < 2; i++) {
    struct iovec iov[2];
    for (int j = 0; j < 2; j++) {
      iov[j].iov_base = reinterpret_cast<void*>(
          reinterpret_cast<uintptr_t>(buf) + (i + 2 * j) * kPieceSize);
      iov[j].iov_len = kPieceSize;
    }
    struct msghdr msg = {};
    msg.msg_name = bind_addr_;
    msg.msg_namelen = addrlen_;
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;
    ASSERT_THAT(sendmsg(sock_.get(), &msg, 0),
                SyscallSucceedsWithValue(2 * kPieceSize));
  }

  // Receive the data as 2 separate packets.
  char received[6 * kPieceSize] = {};
  memset(received, 0, sizeof(received));
  for (int i = 0; i < 2; i++) {
    struct iovec iov[3];
    for (int j = 0; j < 3; j++) {
      iov[j].iov_base = reinterpret_cast<void*>(
          reinterpret_cast<uintptr_t>(received) + (i + 2 * j) * kPieceSize);
      iov[j].iov_len = kPieceSize;
    }
    struct msghdr msg = {};
    msg.msg_iov = iov;
    msg.msg_iovlen = 3;
    ASSERT_THAT(recvmsg(bind_.get(), &msg, 0),
                SyscallSucceedsWithValue(2 * kPieceSize));
  }

  std::string sent_pkt0 = std::string(buf, kPieceSize) +
                          std::string(buf + 2 * kPieceSize, kPieceSize);
  std::string sent_pkt1 = std::string(buf + kPieceSize, kPieceSize) +
                          std::string(buf + 3 * kPieceSize, kPieceSize);
  std::string rcvd_pkt0 = std::string(received, kPieceSize) +
                          std::string(received + 2 * kPieceSize, kPieceSize);
  std::string rcvd_pkt1 = std::string(received + kPieceSize, kPieceSize) +
                          std::string(received + 3 * kPieceSize, kPieceSize);
  EXPECT_THAT(std::vector<std::string>({rcvd_pkt0, rcvd_pkt1}),
              ::testing::UnorderedElementsAre(sent_pkt0, sent_pkt1));
}

TEST_P(UdpSocketTest, FIONREADShutdown) {
  ASSERT_NO_ERRNO(BindLoopback());

  int n = -1;
  EXPECT_THAT(ioctl(sock_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  // A UDP socket must be connected before it can be shutdown.
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  n = -1;
  EXPECT_THAT(ioctl(sock_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  EXPECT_THAT(shutdown(sock_.get(), SHUT_RD), SyscallSucceeds());

  n = -1;
  EXPECT_THAT(ioctl(sock_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);
}

TEST_P(UdpSocketTest, FIONREADWriteShutdown) {
  int n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  ASSERT_NO_ERRNO(BindLoopback());

  // A UDP socket must be connected before it can be shutdown.
  ASSERT_THAT(connect(bind_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  const char str[] = "abc";
  ASSERT_THAT(send(bind_.get(), str, sizeof(str), 0),
              SyscallSucceedsWithValue(sizeof(str)));

  struct pollfd pfd = {bind_.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
              SyscallSucceedsWithValue(1));

  n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, sizeof(str));

  EXPECT_THAT(shutdown(bind_.get(), SHUT_RD), SyscallSucceeds());

  n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, sizeof(str));
}

// NOTE: Do not use `FIONREAD` as test name because it will be replaced by the
// corresponding macro and become `0x541B`.
TEST_P(UdpSocketTest, Fionread) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Check that the bound socket with an empty buffer reports an empty first
  // packet.
  int n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  // Send 3 packets from sock to bind_.
  constexpr int psize = 100;
  char buf[3 * psize] = {};
  RandomizeBuffer(buf, sizeof(buf));

  struct pollfd pfd = {bind_.get(), POLLIN, 0};
  for (int i = 0; i < 3; ++i) {
    ASSERT_THAT(
        sendto(sock_.get(), buf + i * psize, psize, 0, bind_addr_, addrlen_),
        SyscallSucceedsWithValue(psize));

    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
                SyscallSucceedsWithValue(1));

    // Check that regardless of how many packets are in the queue, the size
    // reported is that of a single packet.
    n = -1;
    EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
    EXPECT_EQ(n, psize);
  }
}

TEST_P(UdpSocketTest, FIONREADZeroLengthPacket) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Check that the bound socket with an empty buffer reports an empty first
  // packet.
  int n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  // Send 3 packets from sock to bind_.
  constexpr int psize = 100;
  char buf[3 * psize] = {};
  RandomizeBuffer(buf, sizeof(buf));

  struct pollfd pfd = {bind_.get(), POLLIN, 0};
  for (int i = 0; i < 3; ++i) {
    ASSERT_THAT(
        sendto(sock_.get(), buf + i * psize, 0, 0, bind_addr_, addrlen_),
        SyscallSucceedsWithValue(0));

    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
                SyscallSucceedsWithValue(1));

    // Check that regardless of how many packets are in the queue, the size
    // reported is that of a single packet.
    n = -1;
    EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
    EXPECT_EQ(n, 0);
  }
}

TEST_P(UdpSocketTest, FIONREADZeroLengthWriteShutdown) {
  int n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  ASSERT_NO_ERRNO(BindLoopback());

  // A UDP socket must be connected before it can be shutdown.
  ASSERT_THAT(connect(bind_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  const char str[] = "abc";
  ASSERT_THAT(send(bind_.get(), str, 0, 0), SyscallSucceedsWithValue(0));

  n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);

  EXPECT_THAT(shutdown(bind_.get(), SHUT_RD), SyscallSucceeds());

  n = -1;
  EXPECT_THAT(ioctl(bind_.get(), FIONREAD, &n), SyscallSucceedsWithValue(0));
  EXPECT_EQ(n, 0);
}

TEST_P(UdpSocketTest, SoNoCheckOffByDefault) {
  int v = -1;
  socklen_t optlen = sizeof(v);
  ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_NO_CHECK, &v, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(v, kSockOptOff);
  ASSERT_EQ(optlen, sizeof(v));
}

TEST_P(UdpSocketTest, SoNoCheck) {
  int v = kSockOptOn;
  socklen_t optlen = sizeof(v);
  ASSERT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_NO_CHECK, &v, optlen),
              SyscallSucceeds());
  v = -1;
  ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_NO_CHECK, &v, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(v, kSockOptOn);
  ASSERT_EQ(optlen, sizeof(v));

  v = kSockOptOff;
  ASSERT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_NO_CHECK, &v, optlen),
              SyscallSucceeds());
  v = -1;
  ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_NO_CHECK, &v, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(v, kSockOptOff);
  ASSERT_EQ(optlen, sizeof(v));
}

#ifdef __linux__
TEST_P(UdpSocketTest, ErrorQueue) {
  char cmsgbuf[CMSG_SPACE(sizeof(sock_extended_err))] = {};
  msghdr msg = {};
  memset(&msg, 0, sizeof(msg));
  iovec iov;
  memset(&iov, 0, sizeof(iov));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsgbuf;
  msg.msg_controllen = sizeof(cmsgbuf);

  // recv*(MSG_ERRQUEUE) never blocks, even without MSG_DONTWAIT.
  EXPECT_THAT(RetryEINTR(recvmsg)(bind_.get(), &msg, MSG_ERRQUEUE),
              SyscallFailsWithErrno(EAGAIN));
}
#endif  // __linux__

TEST_P(UdpSocketTest, SoTimestampOffByDefault) {
  int v = -1;
  socklen_t optlen = sizeof(v);
  ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_TIMESTAMP, &v, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(v, kSockOptOff);
  ASSERT_EQ(optlen, sizeof(v));
}

TEST_P(UdpSocketTest, SoTimestamp) {
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  int v = 1;
  ASSERT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_TIMESTAMP, &v, sizeof(v)),
              SyscallSucceeds());

  char buf[3] = {};
  // Send zero length packet from sock to bind_.
  ASSERT_THAT(RetryEINTR(write)(sock_.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));

  struct pollfd pfd = {bind_.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
              SyscallSucceedsWithValue(1));

  char cmsgbuf[CMSG_SPACE(sizeof(struct timeval))] = {};
  msghdr msg = {};
  memset(&msg, 0, sizeof(msg));
  iovec iov;
  memset(&iov, 0, sizeof(iov));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsgbuf;
  msg.msg_controllen = sizeof(cmsgbuf);

  ASSERT_THAT(RetryEINTR(recvmsg)(bind_.get(), &msg, 0),
              SyscallSucceedsWithValue(0));

  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  ASSERT_NE(cmsg, nullptr);
  ASSERT_EQ(cmsg->cmsg_level, SOL_SOCKET);
  ASSERT_EQ(cmsg->cmsg_type, SO_TIMESTAMP);
  ASSERT_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(struct timeval)));

  struct timeval tv = {};
  memcpy(&tv, CMSG_DATA(cmsg), sizeof(struct timeval));

  ASSERT_TRUE(tv.tv_sec != 0 || tv.tv_usec != 0);

  // TODO(gvisor.dev/issue/1202): ioctl(SIOCGSTAMP) is not supported by
  // hostinet.
  if (!IsRunningWithHostinet()) {
    // There should be nothing to get via ioctl.
    ASSERT_THAT(ioctl(bind_.get(), SIOCGSTAMP, &tv),
                SyscallFailsWithErrno(ENOENT));
  }
}

TEST_P(UdpSocketTest, WriteShutdownNotConnected) {
  EXPECT_THAT(shutdown(bind_.get(), SHUT_WR), SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(UdpSocketTest, TimestampIoctl) {
  // TODO(gvisor.dev/issue/1202): ioctl() is not supported by hostinet.
  SKIP_IF(IsRunningWithHostinet());

  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  char buf[3] = {};
  // Send packet from sock to bind_.
  ASSERT_THAT(RetryEINTR(write)(sock_.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));

  struct pollfd pfd = {bind_.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
              SyscallSucceedsWithValue(1));

  // There should be no control messages.
  char recv_buf[sizeof(buf)] = {};
  ASSERT_NO_FATAL_FAILURE(RecvNoCmsg(bind_.get(), recv_buf, sizeof(recv_buf)));

  // A nonzero timeval should be available via ioctl.
  struct timeval tv = {};
  ASSERT_THAT(ioctl(bind_.get(), SIOCGSTAMP, &tv), SyscallSucceeds());
  ASSERT_TRUE(tv.tv_sec != 0 || tv.tv_usec != 0);
}

TEST_P(UdpSocketTest, TimestampIoctlNothingRead) {
  // TODO(gvisor.dev/issue/1202): ioctl() is not supported by hostinet.
  SKIP_IF(IsRunningWithHostinet());

  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  struct timeval tv = {};
  ASSERT_THAT(ioctl(sock_.get(), SIOCGSTAMP, &tv),
              SyscallFailsWithErrno(ENOENT));
}

// Test that the timestamp accessed via SIOCGSTAMP is still accessible after
// SO_TIMESTAMP is enabled and used to retrieve a timestamp.
TEST_P(UdpSocketTest, TimestampIoctlPersistence) {
  // TODO(gvisor.dev/issue/1202): ioctl() and SO_TIMESTAMP socket option are not
  // supported by hostinet.
  SKIP_IF(IsRunningWithHostinet());

  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  char buf[3] = {};
  // Send packet from sock to bind_.
  ASSERT_THAT(RetryEINTR(write)(sock_.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));
  ASSERT_THAT(RetryEINTR(write)(sock_.get(), buf, 0),
              SyscallSucceedsWithValue(0));

  struct pollfd pfd = {bind_.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
              SyscallSucceedsWithValue(1));

  // There should be no control messages.
  char recv_buf[sizeof(buf)] = {};
  ASSERT_NO_FATAL_FAILURE(RecvNoCmsg(bind_.get(), recv_buf, sizeof(recv_buf)));

  // A nonzero timeval should be available via ioctl.
  struct timeval tv = {};
  ASSERT_THAT(ioctl(bind_.get(), SIOCGSTAMP, &tv), SyscallSucceeds());
  ASSERT_TRUE(tv.tv_sec != 0 || tv.tv_usec != 0);

  // Enable SO_TIMESTAMP and send a message.
  int v = 1;
  EXPECT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_TIMESTAMP, &v, sizeof(v)),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(write)(sock_.get(), buf, 0),
              SyscallSucceedsWithValue(0));

  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, /*timeout=*/1000),
              SyscallSucceedsWithValue(1));

  // There should be a message for SO_TIMESTAMP.
  char cmsgbuf[CMSG_SPACE(sizeof(struct timeval))] = {};
  msghdr msg = {};
  iovec iov = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsgbuf;
  msg.msg_controllen = sizeof(cmsgbuf);
  ASSERT_THAT(RetryEINTR(recvmsg)(bind_.get(), &msg, 0),
              SyscallSucceedsWithValue(0));
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  ASSERT_NE(cmsg, nullptr);

  // The ioctl should return the exact same values as before.
  struct timeval tv2 = {};
  ASSERT_THAT(ioctl(bind_.get(), SIOCGSTAMP, &tv2), SyscallSucceeds());
  ASSERT_EQ(tv.tv_sec, tv2.tv_sec);
  ASSERT_EQ(tv.tv_usec, tv2.tv_usec);
}

TEST_P(UdpSocketTest, RecvBufLimitsEmptyRcvBuf) {
  // Discover minimum buffer size by setting it to zero.
  constexpr int kRcvBufSz = 0;
  ASSERT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &kRcvBufSz,
                         sizeof(kRcvBufSz)),
              SyscallSucceeds());

  int min = 0;
  socklen_t min_len = sizeof(min);
  ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &min, &min_len),
              SyscallSucceeds());

  // Bind bind_ to loopback.
  ASSERT_NO_ERRNO(BindLoopback());

  {
    // Send data of size min and verify that it's received.
    std::vector<char> buf(min);
    RandomizeBuffer(buf.data(), buf.size());
    ASSERT_THAT(
        sendto(sock_.get(), buf.data(), buf.size(), 0, bind_addr_, addrlen_),
        SyscallSucceedsWithValue(buf.size()));
    std::vector<char> received(buf.size());
    EXPECT_THAT(RecvTimeout(bind_.get(), received.data(), received.size(),
                            1 /*timeout*/),
                IsPosixErrorOkAndHolds(received.size()));
  }

  {
    // Send data of size min + 1 and verify that its received. Both linux and
    // Netstack accept a dgram that exceeds rcvBuf limits if the receive buffer
    // is currently empty.
    std::vector<char> buf(min + 1);
    RandomizeBuffer(buf.data(), buf.size());
    ASSERT_THAT(
        sendto(sock_.get(), buf.data(), buf.size(), 0, bind_addr_, addrlen_),
        SyscallSucceedsWithValue(buf.size()));

    std::vector<char> received(buf.size());
    ASSERT_THAT(RecvTimeout(bind_.get(), received.data(), received.size(),
                            1 /*timeout*/),
                IsPosixErrorOkAndHolds(received.size()));
  }
}

// Test that receive buffer limits are enforced.
TEST_P(UdpSocketTest, RecvBufLimits) {
  // Bind s_ to loopback.
  ASSERT_NO_ERRNO(BindLoopback());

  int min = 0;
  {
    // Discover minimum buffer size by trying to set it to zero.
    constexpr int kRcvBufSz = 0;
    ASSERT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &kRcvBufSz,
                           sizeof(kRcvBufSz)),
                SyscallSucceeds());

    socklen_t min_len = sizeof(min);
    ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &min, &min_len),
                SyscallSucceeds());
  }

  // Now set the limit to min * 2.
  int new_rcv_buf_sz = min * 2;
  ASSERT_THAT(setsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &new_rcv_buf_sz,
                         sizeof(new_rcv_buf_sz)),
              SyscallSucceeds());
  int rcv_buf_sz = 0;
  {
    socklen_t rcv_buf_len = sizeof(rcv_buf_sz);
    ASSERT_THAT(getsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &rcv_buf_sz,
                           &rcv_buf_len),
                SyscallSucceeds());
  }

  constexpr int max_to_send = 10;  // Enough to definitely fill min * 2.
  std::vector<char> buf(min);
  RandomizeBuffer(buf.data(), buf.size());

  // Send to sock_.
  int sent = 0;
  for (int i = 0; i < max_to_send; ++i) {
    size_t sentBytes =
        sendto(sock_.get(), buf.data(), buf.size(), 0, bind_addr_, addrlen_);
    if (sentBytes == buf.size()) {
      sent++;
    } else {
      break;
    }
  }

  // Receive from bind_.
  int recvd = 0;
  bool received_eagain = false;
  for (int i = 0; i < sent; ++i) {
    std::vector<char> received(buf.size());
    PosixErrorOr<int> ret = RecvTimeout(bind_.get(), received.data(),
                                        received.size(), 1 /*timeout*/);
    if (ret.ok()) {
      EXPECT_EQ(ret.ValueOrDie(), buf.size());
      EXPECT_EQ(memcmp(buf.data(), received.data(), buf.size()), 0);
      recvd++;
    } else {
      EXPECT_EQ(ret.error().errno_value(), EAGAIN);
      received_eagain = true;
      break;
    }
  }

  EXPECT_GT(recvd, 1);
  EXPECT_LT(recvd, sent);
  EXPECT_TRUE(received_eagain);
}

#ifdef __linux__

// TODO(gvisor.dev/2746): Support SO_ATTACH_FILTER/SO_DETACH_FILTER.
// gVisor currently silently ignores attaching a filter.
TEST_P(UdpSocketTest, SetSocketDetachFilter) {
  // Program generated using sudo tcpdump -i lo udp and port 1234 -dd
  struct sock_filter code[] = {
      {0x28, 0, 0, 0x0000000c},  {0x15, 0, 6, 0x000086dd},
      {0x30, 0, 0, 0x00000014},  {0x15, 0, 15, 0x00000011},
      {0x28, 0, 0, 0x00000036},  {0x15, 12, 0, 0x000004d2},
      {0x28, 0, 0, 0x00000038},  {0x15, 10, 11, 0x000004d2},
      {0x15, 0, 10, 0x00000800}, {0x30, 0, 0, 0x00000017},
      {0x15, 0, 8, 0x00000011},  {0x28, 0, 0, 0x00000014},
      {0x45, 6, 0, 0x00001fff},  {0xb1, 0, 0, 0x0000000e},
      {0x48, 0, 0, 0x0000000e},  {0x15, 2, 0, 0x000004d2},
      {0x48, 0, 0, 0x00000010},  {0x15, 0, 1, 0x000004d2},
      {0x6, 0, 0, 0x00040000},   {0x6, 0, 0, 0x00000000},
  };
  struct sock_fprog bpf = {
      .len = std::size(code),
      .filter = code,
  };
  ASSERT_THAT(
      setsockopt(sock_.get(), SOL_SOCKET, SO_ATTACH_FILTER, &bpf, sizeof(bpf)),
      SyscallSucceeds());

  constexpr int val = 0;
  ASSERT_THAT(
      setsockopt(sock_.get(), SOL_SOCKET, SO_DETACH_FILTER, &val, sizeof(val)),
      SyscallSucceeds());
}

#endif  // __linux__

TEST_P(UdpSocketTest, SetSocketDetachFilterNoInstalledFilter) {
  // TODO(gvisor.dev/2746): Support SO_ATTACH_FILTER/SO_DETACH_FILTER.
  SKIP_IF(IsRunningOnGvisor());
  constexpr int val = 0;
  ASSERT_THAT(
      setsockopt(sock_.get(), SOL_SOCKET, SO_DETACH_FILTER, &val, sizeof(val)),
      SyscallFailsWithErrno(ENOENT));
}

TEST_P(UdpSocketTest, GetSocketDetachFilter) {
  int val = 0;
  socklen_t val_len = sizeof(val);
  ASSERT_THAT(
      getsockopt(sock_.get(), SOL_SOCKET, SO_DETACH_FILTER, &val, &val_len),
      SyscallFailsWithErrno(ENOPROTOOPT));
}

TEST_P(UdpSocketTest, SendToZeroPort) {
  char buf[8] = {};
  struct sockaddr_storage addr = InetLoopbackAddr();

  // Sending to an invalid port should fail.
  SetPort(&addr, 0);
  EXPECT_THAT(
      sendto(sock_.get(), buf, sizeof(buf), 0, AsSockAddr(&addr), sizeof(addr)),
      SyscallFailsWithErrno(EINVAL));

  SetPort(&addr, 1234);
  EXPECT_THAT(
      sendto(sock_.get(), buf, sizeof(buf), 0, AsSockAddr(&addr), sizeof(addr)),
      SyscallSucceedsWithValue(sizeof(buf)));
}

TEST_P(UdpSocketTest, ConnectToZeroPortUnbound) {
  struct sockaddr_storage addr = InetLoopbackAddr();
  SetPort(&addr, 0);
  ASSERT_THAT(connect(sock_.get(), AsSockAddr(&addr), addrlen_),
              SyscallSucceeds());
}

TEST_P(UdpSocketTest, ConnectToZeroPortBound) {
  struct sockaddr_storage addr = InetLoopbackAddr();
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), AsSockAddr(&addr)));

  SetPort(&addr, 0);
  ASSERT_THAT(connect(sock_.get(), AsSockAddr(&addr), addrlen_),
              SyscallSucceeds());
  socklen_t len = sizeof(sockaddr_storage);
  ASSERT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &len),
              SyscallSucceeds());
  ASSERT_EQ(len, addrlen_);
}

TEST_P(UdpSocketTest, ConnectToZeroPortConnected) {
  struct sockaddr_storage addr = InetLoopbackAddr();
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), AsSockAddr(&addr)));

  // Connect to an address with non-zero port should succeed.
  ASSERT_THAT(connect(sock_.get(), AsSockAddr(&addr), addrlen_),
              SyscallSucceeds());
  sockaddr_storage peername;
  socklen_t peerlen = sizeof(peername);
  ASSERT_THAT(getpeername(sock_.get(), AsSockAddr(&peername), &peerlen),
              SyscallSucceeds());
  ASSERT_EQ(peerlen, addrlen_);
  ASSERT_EQ(memcmp(&peername, &addr, addrlen_), 0);

  // However connect() to an address with port 0 will make the following
  // getpeername() fail.
  SetPort(&addr, 0);
  ASSERT_THAT(connect(sock_.get(), AsSockAddr(&addr), addrlen_),
              SyscallSucceeds());
  ASSERT_THAT(getpeername(sock_.get(), AsSockAddr(&peername), &peerlen),
              SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(UdpSocketTest, SetPMTUD) {
  // IP_PMTUDISC_WANT should be default.
  int got = -1;
  socklen_t length = sizeof(got);
  ASSERT_THAT(getsockopt(bind_.get(), SOL_IP, IP_MTU_DISCOVER, &got, &length),
              SyscallSucceeds());
  EXPECT_EQ(got, IP_PMTUDISC_WANT);

  // Set and verify each valid PMTUD strategy.
  int strategies[] = {IP_PMTUDISC_DONT, IP_PMTUDISC_WANT, IP_PMTUDISC_DO,
                      IP_PMTUDISC_PROBE};
  for (int strategy : strategies) {
    ASSERT_THAT(
        setsockopt(bind_.get(), SOL_IP, IP_MTU_DISCOVER, &strategy, length),
        SyscallSucceeds());
    ASSERT_THAT(getsockopt(bind_.get(), SOL_IP, IP_MTU_DISCOVER, &got, &length),
                SyscallSucceeds());
    EXPECT_EQ(got, strategy);
  }

  // Invalid value should fail.
  int invalid = 99;
  EXPECT_THAT(
      setsockopt(bind_.get(), SOL_IP, IP_MTU_DISCOVER, &invalid, length),
      SyscallFails());
}

#ifdef __linux__
// Reads the next error on fd's error queue without blocking. Returns EAGAIN or
// EWOULDBLOCK when the queue is empty.
PosixError DequeueError(int fd) {
  char data[1];
  struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
  char control[CMSG_SPACE(sizeof(sock_extended_err) +
                          sizeof(struct sockaddr_in6))];
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      RetryEINTR(recvmsg)(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT));
  return NoError();
}

// Returns whether err is the error of a non-blocking read with nothing to read.
bool IsWouldBlock(const PosixError& err) {
  return err.errno_value() == EAGAIN || err.errno_value() == EWOULDBLOCK;
}

// Reads every error queued on fd and returns how many there were. Returns any
// error other than EAGAIN or EWOULDBLOCK that a read fails with.
PosixErrorOr<int> ReadErrors(int fd) {
  for (int n = 0;; n++) {
    const PosixError err = DequeueError(fd);
    if (IsWouldBlock(err)) {
      return n;
    }
    RETURN_IF_ERRNO(err);
  }
}

// Sets IP_RECVERR or IPV6_RECVERR, as fits family, on fd.
PosixError SetRecvErr(int fd, int family) {
  int one = 1;
  RETURN_ERROR_IF_SYSCALL_FAIL(setsockopt(
      fd, family == AF_INET ? SOL_IP : SOL_IPV6,
      family == AF_INET ? IP_RECVERR : IPV6_RECVERR, &one, sizeof(one)));
  return NoError();
}

// SmallReceiveBufferPair is an AF_INET6 UDP socket with a 4096-byte SO_RCVBUF
// and IPV6_RECVERR set, and a peer. The two are connected to each other over
// loopback. The error queue tests use IPv6, whose oversized writes queue an
// EMSGSIZE error.
struct SmallReceiveBufferPair {
  FileDescriptor sock;
  FileDescriptor peer;
};

// Returns a new SmallReceiveBufferPair.
PosixErrorOr<SmallReceiveBufferPair> NewSmallReceiveBufferPair() {
  SmallReceiveBufferPair p;
  ASSIGN_OR_RETURN_ERRNO(p.sock, Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  ASSIGN_OR_RETURN_ERRNO(p.peer, Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 sock_addr = {};
  sock_addr.sin6_family = AF_INET6;
  sock_addr.sin6_addr = in6addr_loopback;
  struct sockaddr_in6 peer_addr = sock_addr;
  RETURN_ERROR_IF_SYSCALL_FAIL(
      bind(p.sock.get(), AsSockAddr(&sock_addr), sizeof(sock_addr)));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      bind(p.peer.get(), AsSockAddr(&peer_addr), sizeof(peer_addr)));
  socklen_t len = sizeof(sock_addr);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      getsockname(p.sock.get(), AsSockAddr(&sock_addr), &len));
  len = sizeof(peer_addr);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      getsockname(p.peer.get(), AsSockAddr(&peer_addr), &len));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      connect(p.sock.get(), AsSockAddr(&peer_addr), sizeof(peer_addr)));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      connect(p.peer.get(), AsSockAddr(&sock_addr), sizeof(sock_addr)));
  int rcvbuf = 4096;
  RETURN_ERROR_IF_SYSCALL_FAIL(
      setsockopt(p.sock.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)));
  RETURN_IF_ERRNO(SetRecvErr(p.sock.get(), AF_INET6));
  return p;
}

// Makes count writes on p.sock too large for one IPv6 packet. Each queues an
// EMSGSIZE error while the receive buffer has room.
PosixError QueueOversizedWriteErrors(const SmallReceiveBufferPair& p,
                                     int count) {
  std::vector<char> data(65536);
  for (int i = 0; i < count; i++) {
    const ssize_t n = send(p.sock.get(), data.data(), data.size(), 0);
    if (n >= 0) {
      return PosixError(EINVAL, "oversized write succeeded");
    }
    if (errno != EMSGSIZE) {
      return PosixError(errno, "oversized write did not fail with EMSGSIZE");
    }
  }
  return NoError();
}

// Sends count datagrams of len bytes from p.peer to p.sock.
PosixError SendDatagrams(const SmallReceiveBufferPair& p, int count,
                         size_t len) {
  std::vector<char> data(len);
  for (int i = 0; i < count; i++) {
    RETURN_ERROR_IF_SYSCALL_FAIL(send(p.peer.get(), data.data(), len, 0));
  }
  return NoError();
}

// Reads every datagram waiting on fd and returns how many there were. Returns
// any error other than EAGAIN or EWOULDBLOCK that a read fails with.
PosixErrorOr<int> ReadDatagrams(int fd) {
  char buf[1];
  for (int n = 0;; n++) {
    if (RetryEINTR(recv)(fd, buf, sizeof(buf), MSG_DONTWAIT) >= 0) {
      continue;
    }
    const PosixError err(errno, "recv");
    if (IsWouldBlock(err)) {
      return n;
    }
    return err;
  }
}

// The error queue takes errors only while they fit in the receive buffer, as
// sock_queue_err_skb() drops an error that would reach SO_RCVBUF, and has room
// again once they are read.
TEST(UdpErrorQueueTest, StopsAtTheReceiveBuffer) {
  SmallReceiveBufferPair p =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  constexpr int kWrites = 1000;
  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(p, kWrites));
  const int queued = ASSERT_NO_ERRNO_AND_VALUE(ReadErrors(p.sock.get()));
  EXPECT_GT(queued, 0);
  EXPECT_LT(queued, kWrites);

  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(p, 1));
  EXPECT_NO_ERRNO(DequeueError(p.sock.get()));
}

// Received datagrams and queued errors share the receive buffer, as Linux
// charges both to sk_rmem_alloc. Waiting datagrams leave room for fewer
// errors than an empty receive queue.
TEST(UdpErrorQueueTest, QueuedDatagramsLeaveLessRoomForErrors) {
  SmallReceiveBufferPair empty =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(empty, 1000));
  const int fit_beside_no_datagrams =
      ASSERT_NO_ERRNO_AND_VALUE(ReadErrors(empty.sock.get()));

  SmallReceiveBufferPair full =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(SendDatagrams(full, 100, 1000));
  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(full, 1000));
  EXPECT_THAT(ReadErrors(full.sock.get()),
              IsPosixErrorOkAndHolds(::testing::Lt(fit_beside_no_datagrams)));
}

// Received datagrams and queued errors share the receive buffer, as Linux
// charges both to sk_rmem_alloc. Queued errors leave room for fewer datagrams
// than an empty error queue.
TEST(UdpErrorQueueTest, QueuedErrorsLeaveLessRoomForDatagrams) {
  SmallReceiveBufferPair empty =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(SendDatagrams(empty, 100, 10));
  const int fit_beside_no_errors =
      ASSERT_NO_ERRNO_AND_VALUE(ReadDatagrams(empty.sock.get()));

  SmallReceiveBufferPair full =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(full, 1000));
  ASSERT_NO_ERRNO(SendDatagrams(full, 100, 10));
  EXPECT_THAT(ReadDatagrams(full.sock.get()),
              IsPosixErrorOkAndHolds(::testing::Lt(fit_beside_no_errors)));
}

// Returns an AF_INET UDP socket with a 4096-byte SO_RCVBUF and IP_RECVERR set,
// connected to a loopback port that no socket is bound to, so that each
// datagram it sends draws an ICMP port unreachable error.
PosixErrorOr<FileDescriptor> NewSmallReceiveBufferSocketToUnboundPort() {
  FileDescriptor sock;
  ASSIGN_OR_RETURN_ERRNO(sock, Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  FileDescriptor unbound;
  ASSIGN_OR_RETURN_ERRNO(unbound, Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      bind(unbound.get(), AsSockAddr(&addr), sizeof(addr)));
  socklen_t len = sizeof(addr);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      getsockname(unbound.get(), AsSockAddr(&addr), &len));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      connect(sock.get(), AsSockAddr(&addr), sizeof(addr)));
  struct sockaddr_in sock_addr = {};
  socklen_t sock_addr_len = sizeof(sock_addr);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      getsockname(sock.get(), AsSockAddr(&sock_addr), &sock_addr_len));
  if (sock_addr.sin_port == addr.sin_port) {
    return PosixError(EINVAL, "sender and destination ports match");
  }
  unbound.reset();
  int rcvbuf = 4096;
  RETURN_ERROR_IF_SYSCALL_FAIL(
      setsockopt(sock.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)));
  RETURN_IF_ERRNO(SetRecvErr(sock.get(), AF_INET));
  return sock;
}

// Sends count datagrams of len bytes on fd, which is connected to an unbound
// port, and waits after each until its ICMP error sets SO_ERROR, which reading
// SO_ERROR clears. Returns ETIMEDOUT when an error takes over 10 seconds.
PosixError SendDrawingIcmpErrors(int fd, int count, size_t len) {
  std::vector<char> data(len);
  for (int i = 0; i < count; i++) {
    RETURN_ERROR_IF_SYSCALL_FAIL(send(fd, data.data(), data.size(), 0));
    const absl::Time deadline = absl::Now() + absl::Seconds(10);
    for (;;) {
      int err = 0;
      socklen_t optlen = sizeof(err);
      RETURN_ERROR_IF_SYSCALL_FAIL(
          getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &optlen));
      if (err == ECONNREFUSED) {
        break;
      }
      if (err != 0) {
        return PosixError(err, "SO_ERROR");
      }
      if (absl::Now() > deadline) {
        return PosixError(ETIMEDOUT, "no ICMP error");
      }
      absl::SleepFor(absl::Milliseconds(1));
    }
  }
  return NoError();
}

// An ICMP error charges the receive buffer for the datagram it quotes, as
// Linux charges the truesize of the ICMP packet, so fewer errors that quote
// large datagrams fit than local errors, which quote nothing.
TEST(UdpErrorQueueTest, QuotedDatagramsLeaveRoomForFewerErrors) {
  SmallReceiveBufferPair local =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(local, 1000));
  const int local_errors =
      ASSERT_NO_ERRNO_AND_VALUE(ReadErrors(local.sock.get()));

  const FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferSocketToUnboundPort());
  // Each error quotes as much of its 1000-byte datagram as fits in a 576-byte
  // ICMP packet. Twice as many errors are drawn as local errors fit.
  ASSERT_NO_ERRNO(SendDrawingIcmpErrors(sock.get(), 2 * local_errors, 1000));
  const int icmp_errors = ASSERT_NO_ERRNO_AND_VALUE(ReadErrors(sock.get()));
  EXPECT_GT(icmp_errors, 0);
  EXPECT_LT(icmp_errors, local_errors);
}

// poll reports POLLERR while the error queue holds an error, as
// datagram_poll() does.
TEST(UdpErrorQueueTest, QueuedErrorRaisesPollErr) {
  SmallReceiveBufferPair p =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  struct Case {
    const char* name;
    int queue_writes;
    bool read_errors;
    bool want_pollerr;
  };
  const Case cases[] = {
      {"empty queue", 0, false, false},
      {"queued error", 1, false, true},
      {"error read", 0, true, false},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ASSERT_NO_ERRNO(QueueOversizedWriteErrors(p, c.queue_writes));
    if (c.read_errors) {
      ASSERT_THAT(ReadErrors(p.sock.get()), IsPosixErrorOkAndHolds(1));
    }
    struct pollfd pfd = {.fd = p.sock.get(), .events = POLLIN | POLLOUT};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
    EXPECT_EQ((pfd.revents & POLLERR) != 0, c.want_pollerr)
        << "revents " << pfd.revents;
  }
}

// Turning IPV6_RECVERR off empties the error queue and frees the receive
// buffer that its errors held, as Linux purges sk_error_queue then. poll stops
// reporting POLLERR, and datagrams have the whole receive buffer again.
TEST(UdpErrorQueueTest, RecvErrOffFreesTheReceiveBuffer) {
  SmallReceiveBufferPair empty =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(SendDatagrams(empty, 100, 10));
  const int fit_beside_no_errors =
      ASSERT_NO_ERRNO_AND_VALUE(ReadDatagrams(empty.sock.get()));

  SmallReceiveBufferPair p =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  ASSERT_NO_ERRNO(QueueOversizedWriteErrors(p, 1000));
  int zero = 0;
  ASSERT_THAT(
      setsockopt(p.sock.get(), SOL_IPV6, IPV6_RECVERR, &zero, sizeof(zero)),
      SyscallSucceeds());
  struct pollfd pfd = {.fd = p.sock.get(), .events = POLLIN | POLLOUT};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents & POLLERR, 0) << "revents " << pfd.revents;
  ASSERT_NO_ERRNO(SendDatagrams(p, 100, 10));
  EXPECT_THAT(ReadDatagrams(p.sock.get()),
              IsPosixErrorOkAndHolds(fit_beside_no_errors));
}

// An edge-triggered epoll reports EPOLLERR again when another error is queued
// behind an unread error, and when a read leaves another error queued. Each
// wait consumes the preceding notification, so each expected event needs a new
// edge.
TEST(UdpErrorQueueTest, ErrorQueueChangesRaiseEdgeTriggeredEpollErr) {
  // hostinet passes the host socket's events to epoll asynchronously, so an
  // edge-triggered epoll can report an event in a later wait than Linux does.
  SKIP_IF(IsRunningWithHostinet());
  // Restore marks every epoll interest ready, so an edge-triggered epoll
  // reports a queued error again after a save.
  const DisableSave ds;
  SmallReceiveBufferPair p =
      ASSERT_NO_ERRNO_AND_VALUE(NewSmallReceiveBufferPair());
  const int epfd = epoll_create1(EPOLL_CLOEXEC);
  ASSERT_THAT(epfd, SyscallSucceeds());
  const FileDescriptor epoll_fd(epfd);
  struct epoll_event event = {.events = EPOLLIN | EPOLLET};
  ASSERT_THAT(epoll_ctl(epoll_fd.get(), EPOLL_CTL_ADD, p.sock.get(), &event),
              SyscallSucceeds());

  struct Step {
    const char* name;
    int queue_writes;
    int read_errors;
    bool want_epollerr;
  };
  const Step steps[] = {
      {"first error queued", 1, 0, true},
      {"second error queued while the first remains", 1, 0, true},
      {"no event since the last wait", 0, 0, false},
      {"one of two errors read", 0, 1, true},
      {"no event since the read", 0, 0, false},
      {"last error read", 0, 1, false},
  };
  for (const Step& s : steps) {
    SCOPED_TRACE(s.name);
    ASSERT_NO_ERRNO(QueueOversizedWriteErrors(p, s.queue_writes));
    for (int i = 0; i < s.read_errors; i++) {
      ASSERT_NO_ERRNO(DequeueError(p.sock.get()));
    }
    struct epoll_event got = {};
    const int n = RetryEINTR(epoll_wait)(epoll_fd.get(), &got, 1, 0);
    ASSERT_THAT(n, SyscallSucceeds());
    EXPECT_EQ(n == 1 && (got.events & EPOLLERR) != 0, s.want_epollerr)
        << n << " events " << got.events;
  }
}
#endif  // __linux__

#ifdef __linux__
// Sends len bytes counting up from 0 on fd with a UDP_SEGMENT control
// message of gso_size, and returns what sendmsg returns.
ssize_t SendWithSegmentSize(int fd, size_t len, uint16_t gso_size) {
  std::vector<char> data(len);
  for (size_t i = 0; i < len; i++) {
    data[i] = static_cast<char>(i);
  }
  struct iovec iov = {.iov_base = data.data(), .iov_len = data.size()};
  char control[CMSG_SPACE(sizeof(uint16_t))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_UDP;
  cmsg->cmsg_type = UDP_SEGMENT;
  cmsg->cmsg_len = CMSG_LEN(sizeof(uint16_t));
  memcpy(CMSG_DATA(cmsg), &gso_size, sizeof(gso_size));
  return sendmsg(fd, &msg, 0);
}

// Receives the next datagram on fd and checks that it is the want bytes that
// start at offset in the counting payload SendWithSegmentSize sends.
void ExpectDatagram(int fd, size_t offset, size_t want) {
  std::vector<char> buf(want + 1);
  ASSERT_THAT(RecvTimeout(fd, buf.data(), buf.size(), 1 /*timeout*/),
              IsPosixErrorOkAndHolds(want));
  for (size_t i = 0; i < want; i++) {
    ASSERT_EQ(buf[i], static_cast<char>(offset + i)) << "byte " << i;
  }
}

TEST_P(UdpSocketTest, SegmentOptionIsZeroByDefault) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  int v = -1;
  socklen_t optlen = sizeof(v);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &v, &optlen),
              SyscallSucceeds());
  EXPECT_EQ(v, 0);
}

TEST_P(UdpSocketTest, SegmentOptionRoundTrips) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  for (int level : {SOL_UDP, SOL_UDPLITE}) {
    SCOPED_TRACE(level);
    int v = 1200;
    ASSERT_THAT(setsockopt(sock_.get(), level, UDP_SEGMENT, &v, sizeof(v)),
                SyscallSucceeds());
    int got = 0;
    socklen_t optlen = sizeof(got);
    int otherLevel = level == SOL_UDP ? SOL_UDPLITE : SOL_UDP;
    ASSERT_THAT(getsockopt(sock_.get(), otherLevel, UDP_SEGMENT, &got, &optlen),
                SyscallSucceeds());
    EXPECT_EQ(got, v);
  }
}

// setsockopt with an optlen shorter than an int fails with EINVAL. hostinet
// sockets, which do not implement UDP_SEGMENT, check it too.
TEST_P(UdpSocketTest, SegmentOptionRefusesShortOptlen) {
  int v = 100;
  for (int level : {SOL_UDP, SOL_UDPLITE}) {
    for (socklen_t optlen : {0, 2}) {
      EXPECT_THAT(setsockopt(sock_.get(), level, UDP_SEGMENT, &v, optlen),
                  SyscallFailsWithErrno(EINVAL))
          << level << " " << optlen;
    }
  }
}

TEST_P(UdpSocketTest, SegmentOptionRefusesValuesOutsideU16) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  for (int v : {-1, 65536}) {
    EXPECT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &v, sizeof(v)),
                SyscallFailsWithErrno(EINVAL))
        << v;
  }
}

// getsockopt with an optlen shorter than an int copies out that many bytes of
// the value and reports that length.
TEST_P(UdpSocketTest, SegmentOptionTruncatesToShortOptlen) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  int v = 1200;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &v, sizeof(v)),
              SyscallSucceeds());
  uint16_t got = 0;
  socklen_t optlen = sizeof(got);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &got, &optlen),
              SyscallSucceeds());
  EXPECT_EQ(optlen, sizeof(got));
  EXPECT_EQ(got, 1200);
}

TEST_P(UdpSocketTest, SegmentOptionSplitsSends) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  for (int level : {SOL_UDP, SOL_UDPLITE}) {
    SCOPED_TRACE(level);
    int v = 100;
    ASSERT_THAT(setsockopt(sock_.get(), level, UDP_SEGMENT, &v, sizeof(v)),
                SyscallSucceeds());

    std::vector<char> data(250);
    for (size_t i = 0; i < data.size(); i++) {
      data[i] = static_cast<char>(i);
    }
    ASSERT_THAT(send(sock_.get(), data.data(), data.size(), 0),
                SyscallSucceedsWithValue(data.size()));

    ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, 100));
    ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 100, 100));
    ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 200, 50));
  }
}

TEST_P(UdpSocketTest, SegmentOptionPreservesEmptyDatagram) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int v = 100;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &v, sizeof(v)),
              SyscallSucceeds());
  char byte = 'x';
  ASSERT_THAT(send(sock_.get(), &byte, 0, 0), SyscallSucceedsWithValue(0));
  ASSERT_THAT(send(sock_.get(), &byte, 1, 0), SyscallSucceedsWithValue(1));
  char received = 0;
  ASSERT_THAT(RecvTimeout(bind_.get(), &received, 1, 1 /* timeout */),
              IsPosixErrorOkAndHolds(0));
  ASSERT_THAT(RecvTimeout(bind_.get(), &received, 1, 1 /* timeout */),
              IsPosixErrorOkAndHolds(1));
  EXPECT_EQ(received, byte);
}

TEST_P(UdpSocketTest, SegmentControlMessageSplitsSends) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  ASSERT_THAT(SendWithSegmentSize(sock_.get(), 300, 100),
              SyscallSucceedsWithValue(300));

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, 100));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 100, 100));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 200, 100));
  char buf[1];
  EXPECT_THAT(RetryEINTR(recv)(bind_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(UdpSocketTest, SegmentControlMessagePreservesEmptyDatagram) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  ASSERT_THAT(SendWithSegmentSize(sock_.get(), 0, 100),
              SyscallSucceedsWithValue(0));
  char byte = 'x';
  ASSERT_THAT(send(sock_.get(), &byte, 1, 0), SyscallSucceedsWithValue(1));
  char received = 0;
  ASSERT_THAT(RecvTimeout(bind_.get(), &received, 1, 1 /* timeout */),
              IsPosixErrorOkAndHolds(0));
  ASSERT_THAT(RecvTimeout(bind_.get(), &received, 1, 1 /* timeout */),
              IsPosixErrorOkAndHolds(1));
  EXPECT_EQ(received, 'x');
}

TEST_P(UdpSocketTest, SegmentSendNoLargerThanTheSegmentIsOneDatagram) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  ASSERT_THAT(SendWithSegmentSize(sock_.get(), 100, 100),
              SyscallSucceedsWithValue(100));

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, 100));
  char buf[1];
  EXPECT_THAT(RetryEINTR(recv)(bind_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(UdpSocketTest, SegmentControlMessageOverridesOption) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int v = 100;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &v, sizeof(v)),
              SyscallSucceeds());

  ASSERT_THAT(SendWithSegmentSize(sock_.get(), 250, 0),
              SyscallSucceedsWithValue(250));

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, 250));
}

TEST_P(UdpSocketTest, SegmentSendSplitsIntoManySegments) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // 64 segments is the smallest UDP_MAX_SEGMENTS Linux has had.
  ASSERT_THAT(SendWithSegmentSize(sock_.get(), 64 * 10, 10),
              SyscallSucceedsWithValue(64 * 10));
  for (size_t i = 0; i < 64; i++) {
    ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), i * 10, 10));
  }
}

TEST_P(UdpSocketTest, SegmentSendRefusesMoreThanMaxSegments) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // 129 segments exceeds every UDP_MAX_SEGMENTS Linux has had.
  EXPECT_THAT(SendWithSegmentSize(sock_.get(), 129 * 10, 10),
              SyscallFailsWithErrno(EINVAL));
}

TEST_P(UdpSocketTest, SegmentFillsTheMtuBesideItsHeaders) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "An IPv4 segment that fills the loopback MTU exceeds the "
                    "largest IPv4 UDP payload";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int rcvbuf = 1 << 20;
  ASSERT_THAT(
      setsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)),
      SyscallSucceeds());
  struct ifreq ifr = {};
  strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
  ASSERT_THAT(ioctl(sock_.get(), SIOCGIFMTU, &ifr), SyscallSucceeds());

  // The largest segment leaves room for the 40-byte IPv6 and 8-byte UDP
  // headers within the MTU.
  ASSERT_LE(ifr.ifr_mtu, 65535 + 48);
  const uint16_t gso_size = ifr.ifr_mtu - 48;
  ASSERT_THAT(SendWithSegmentSize(sock_.get(), gso_size + 1, gso_size),
              SyscallSucceedsWithValue(gso_size + 1));

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, gso_size));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), gso_size, 1));
}

TEST_P(UdpSocketTest, SegmentLargerThanTheMtuFails) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "An IPv4 segment that fills the loopback MTU exceeds the "
                    "largest IPv4 UDP payload";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  struct ifreq ifr = {};
  strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
  ASSERT_THAT(ioctl(sock_.get(), SIOCGIFMTU, &ifr), SyscallSucceeds());
  ASSERT_LE(ifr.ifr_mtu, 65535 + 47);

  // One byte more than fits beside the 40-byte IPv6 and 8-byte UDP headers.
  // Linux before 6.14 and stable kernels without the later segment-size fix
  // fail with EINVAL.
  const uint16_t gso_size = ifr.ifr_mtu - 47;
  EXPECT_THAT(SendWithSegmentSize(sock_.get(), gso_size + 1, gso_size),
              SyscallFailsWithErrno(IsRunningOnGvisor()
                                        ? ::testing::Matcher<int>(EMSGSIZE)
                                        : ::testing::AnyOf(EMSGSIZE, EINVAL)));
}

// A send no larger than what fits beside its headers leaves as one datagram
// when its segment size is larger than the MTU allows, as Linux 6.14 checks
// the smaller of the send and the segment size against the MTU.
TEST_P(UdpSocketTest, ShortSendWithSegmentLargerThanTheMtuIsOneDatagram) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "An IPv4 segment that fills the loopback MTU exceeds the "
                    "largest IPv4 UDP payload";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int rcvbuf = 1 << 20;
  ASSERT_THAT(
      setsockopt(bind_.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)),
      SyscallSucceeds());
  struct ifreq ifr = {};
  strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
  ASSERT_THAT(ioctl(sock_.get(), SIOCGIFMTU, &ifr), SyscallSucceeds());
  ASSERT_LE(ifr.ifr_mtu, 65535 + 47);

  // The send fills the MTU beside the 40-byte IPv6 and 8-byte UDP headers, and
  // the segment size is one byte larger. Linux before 6.14 and stable kernels
  // without the later segment-size fix fail with EINVAL.
  const size_t len = ifr.ifr_mtu - 48;
  const ssize_t n = SendWithSegmentSize(sock_.get(), len, len + 1);
  if (n < 0 && errno == EINVAL && !IsRunningOnGvisor()) {
    GTEST_SKIP() << "This kernel checks the segment size against the MTU";
  }
  ASSERT_THAT(n, SyscallSucceedsWithValue(len));

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, len));
  char buf[1];
  EXPECT_THAT(RetryEINTR(recv)(bind_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(UdpSocketTest, SegmentOptionSplitsWrites) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int v = 100;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &v, sizeof(v)),
              SyscallSucceeds());

  std::vector<char> data(150);
  for (size_t i = 0; i < data.size(); i++) {
    data[i] = static_cast<char>(i);
  }
  ASSERT_THAT(write(sock_.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(data.size()));

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 0, 100));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(bind_.get(), 100, 50));
}

TEST_P(UdpSocketTest, MalformedUdpControlMessageFails) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // UDP_GRO is a receive option, so it is unknown as a control message.
  constexpr int kUdpGro = 104;
  struct Case {
    const char* name;
    int type;
    size_t data_len;
  };
  const Case cases[] = {
      {"no data", UDP_SEGMENT, 0},
      {"one byte", UDP_SEGMENT, 1},
      {"int", UDP_SEGMENT, sizeof(int)},
      {"eight bytes", UDP_SEGMENT, 8},
      {"unknown type", kUdpGro, sizeof(uint16_t)},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    char data[200] = {};
    struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
    char control[CMSG_SPACE(8)] = {};
    struct msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = CMSG_SPACE(c.data_len);
    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_UDP;
    cmsg->cmsg_type = c.type;
    cmsg->cmsg_len = CMSG_LEN(c.data_len);
    uint64_t gso_size = 100;
    memcpy(CMSG_DATA(cmsg), &gso_size, c.data_len);
    EXPECT_THAT(sendmsg(sock_.get(), &msg, 0), SyscallFailsWithErrno(EINVAL));
  }
}

TEST_P(UdpSocketTest, SegmentSendRefusesNoCheckOverIPv4) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET) {
    GTEST_SKIP() << "SO_NO_CHECK only affects UDP_SEGMENT over IPv4";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int v = 1;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_SOCKET, SO_NO_CHECK, &v, sizeof(v)),
              SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &gso_size,
                         sizeof(gso_size)),
              SyscallSucceeds());

  char data[300] = {};
  EXPECT_THAT(send(sock_.get(), data, sizeof(data), 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST_P(UdpSocketTest, SegmentSendRefusesNoCheck6Tx) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "UDP_NO_CHECK6_TX only affects UDP_SEGMENT over IPv6";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  for (int level : {SOL_UDP, SOL_UDPLITE}) {
    SCOPED_TRACE(level);
    int v = 1;
    ASSERT_THAT(setsockopt(sock_.get(), level, UDP_NO_CHECK6_TX, &v, sizeof(v)),
                SyscallSucceeds());
    int gso_size = 100;
    ASSERT_THAT(setsockopt(sock_.get(), level, UDP_SEGMENT, &gso_size,
                           sizeof(gso_size)),
                SyscallSucceeds());

    char data[300] = {};
    EXPECT_THAT(send(sock_.get(), data, sizeof(data), 0),
                SyscallFailsWithErrno(EINVAL));
    gso_size = 0;
    ASSERT_THAT(setsockopt(sock_.get(), level, UDP_SEGMENT, &gso_size,
                           sizeof(gso_size)),
                SyscallSucceeds());
    EXPECT_THAT(SendWithSegmentSize(sock_.get(), sizeof(data), 100),
                SyscallFailsWithErrno(EINVAL));
    int got = 0;
    socklen_t gotLen = sizeof(got);
    int otherLevel = level == SOL_UDP ? SOL_UDPLITE : SOL_UDP;
    ASSERT_THAT(
        getsockopt(sock_.get(), otherLevel, UDP_NO_CHECK6_TX, &got, &gotLen),
        SyscallSucceeds());
    EXPECT_EQ(got, 1);
    char received[1];
    EXPECT_THAT(recv(bind_.get(), received, sizeof(received), MSG_DONTWAIT),
                SyscallFailsWithErrno(EWOULDBLOCK));
  }
}

TEST_P(UdpSocketTest, NoCheck6TxIsIndependentFromSoNoCheck) {
  int v = 1;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &v, sizeof(v)),
              SyscallSucceeds());
  int got = -1;
  socklen_t gotLen = sizeof(got);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &got, &gotLen),
              SyscallSucceeds());
  EXPECT_EQ(got, 1);
  got = -1;
  gotLen = sizeof(got);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_SOCKET, SO_NO_CHECK, &got, &gotLen),
              SyscallSucceeds());
  EXPECT_EQ(got, 0);
  ASSERT_THAT(setsockopt(sock_.get(), SOL_SOCKET, SO_NO_CHECK, &v, sizeof(v)),
              SyscallSucceeds());
  got = -1;
  gotLen = sizeof(got);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &got, &gotLen),
              SyscallSucceeds());
  EXPECT_EQ(got, 1);
  v = 0;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &v, sizeof(v)),
              SyscallSucceeds());
  got = -1;
  gotLen = sizeof(got);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_SOCKET, SO_NO_CHECK, &got, &gotLen),
              SyscallSucceeds());
  EXPECT_EQ(got, 1);
  got = -1;
  gotLen = sizeof(got);
  ASSERT_THAT(getsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &got, &gotLen),
              SyscallSucceeds());
  EXPECT_EQ(got, 0);
}

TEST_P(UdpSocketTest, NoCheck6TxRoundTripsAcrossUdpLite) {
  for (int level : {SOL_UDP, SOL_UDPLITE}) {
    SCOPED_TRACE(level);
    int otherLevel = level == SOL_UDP ? SOL_UDPLITE : SOL_UDP;
    int v = 1;
    ASSERT_THAT(setsockopt(sock_.get(), level, UDP_NO_CHECK6_TX, &v, sizeof(v)),
                SyscallSucceeds());
    int got = -1;
    socklen_t gotLen = sizeof(got);
    ASSERT_THAT(
        getsockopt(sock_.get(), otherLevel, UDP_NO_CHECK6_TX, &got, &gotLen),
        SyscallSucceeds());
    EXPECT_EQ(got, 1);
    v = 0;
    ASSERT_THAT(
        setsockopt(sock_.get(), otherLevel, UDP_NO_CHECK6_TX, &v, sizeof(v)),
        SyscallSucceeds());
    got = -1;
    gotLen = sizeof(got);
    ASSERT_THAT(getsockopt(sock_.get(), level, UDP_NO_CHECK6_TX, &got, &gotLen),
                SyscallSucceeds());
    EXPECT_EQ(got, 0);
  }
}

TEST_P(UdpSocketTest, NoCheck6TxOrdinarySendRequiresReceiverChecksum) {
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "UDP_NO_CHECK6_TX only applies to IPv6";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int noCheck = 1;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &noCheck,
                         sizeof(noCheck)),
              SyscallSucceeds());
  char suppressed = 'A';
  ASSERT_THAT(write(sock_.get(), &suppressed, 1), SyscallSucceedsWithValue(1));
  noCheck = 0;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &noCheck,
                         sizeof(noCheck)),
              SyscallSucceeds());
  char ordinary = 'B';
  ASSERT_THAT(write(sock_.get(), &ordinary, 1), SyscallSucceedsWithValue(1));
  char received = 0;
  ASSERT_THAT(RecvTimeout(bind_.get(), &received, 1, 1),
              IsPosixErrorOkAndHolds(1));
  EXPECT_EQ(received, 'B');
}

TEST_P(UdpSocketTest, NoCheck6TxGetSockoptTruncates) {
  int v = 1;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &v, sizeof(v)),
              SyscallSucceeds());
  for (socklen_t len = 0; len <= sizeof(v); len++) {
    SCOPED_TRACE(len);
    unsigned char got[sizeof(v)];
    unsigned char expected[sizeof(v)];
    memset(got, 0x5a, sizeof(got));
    memset(expected, 0x5a, sizeof(expected));
    for (socklen_t i = 0; i < len; i++) {
      expected[i] = i == 0 ? 1 : 0;
    }
    socklen_t gotLen = len;
    ASSERT_THAT(
        getsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, got, &gotLen),
        SyscallSucceeds());
    EXPECT_EQ(gotLen, len);
    EXPECT_EQ(memcmp(got, expected, sizeof(got)), 0);
  }
}

TEST_P(UdpSocketTest, SegmentSendAllowsSoNoCheckOverIPv6) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "SO_NO_CHECK does not disable UDP_SEGMENT over IPv6";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int noCheck6 = 0;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_UDP, UDP_NO_CHECK6_TX, &noCheck6,
                         sizeof(noCheck6)),
              SyscallSucceeds());
  int noCheck = 1;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_SOCKET, SO_NO_CHECK, &noCheck,
                         sizeof(noCheck)),
              SyscallSucceeds());
  int gsoSize = 100;
  ASSERT_THAT(
      setsockopt(sock_.get(), SOL_UDP, UDP_SEGMENT, &gsoSize, sizeof(gsoSize)),
      SyscallSucceeds());
  char data[300] = {};
  for (size_t i = 0; i < sizeof(data); i++) {
    data[i] = static_cast<char>(i);
  }
  ASSERT_THAT(send(sock_.get(), data, sizeof(data), 0),
              SyscallSucceedsWithValue(sizeof(data)));
  ExpectDatagram(bind_.get(), 0, 100);
  ExpectDatagram(bind_.get(), 100, 100);
  ExpectDatagram(bind_.get(), 200, 100);
}

TEST_P(UdpSocketTest, SegmentProbeRejectsOversizedIPv6) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "IP_PMTUDISC_PROBE validates the IPv6 header size";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  int pmtud = IP_PMTUDISC_PROBE;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  EXPECT_THAT(SendWithSegmentSize(sock_.get(), 65490, 65489),
              SyscallFailsWithErrno(EMSGSIZE));
}

TEST_P(UdpSocketTest, PMTUDiscoverOptionsAreFamilyIndependent) {
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "Dual-family PMTU options require an AF_INET6 socket";
  }
  struct Case {
    int first_level;
    int first_value;
    int second_level;
    int second_value;
  };
  const Case cases[] = {
      {SOL_IP, IP_PMTUDISC_DO, SOL_IPV6, IP_PMTUDISC_DONT},
      {SOL_IPV6, IP_PMTUDISC_DO, SOL_IP, IP_PMTUDISC_DONT},
      {SOL_IP, IP_PMTUDISC_PROBE, SOL_IPV6, IP_PMTUDISC_DONT},
      {SOL_IPV6, IP_PMTUDISC_PROBE, SOL_IP, IP_PMTUDISC_DO},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(::testing::Message()
                 << "first level " << c.first_level << " value "
                 << c.first_value << ", second level " << c.second_level
                 << " value " << c.second_value);
    const int first_name =
        c.first_level == SOL_IP ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER;
    const int second_name =
        c.second_level == SOL_IP ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER;
    ASSERT_THAT(setsockopt(sock_.get(), c.first_level, first_name,
                           &c.first_value, sizeof(c.first_value)),
                SyscallSucceeds());
    ASSERT_THAT(setsockopt(sock_.get(), c.second_level, second_name,
                           &c.second_value, sizeof(c.second_value)),
                SyscallSucceeds());
    for (const auto& option :
         {std::pair<int, int>{c.first_level, c.first_value},
          std::pair<int, int>{c.second_level, c.second_value}}) {
      const int name =
          option.first == SOL_IP ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER;
      int got = -1;
      socklen_t got_len = sizeof(got);
      EXPECT_THAT(getsockopt(sock_.get(), option.first, name, &got, &got_len),
                  SyscallSucceeds());
      EXPECT_EQ(got, option.second) << "level " << option.first;
    }
  }
}

TEST_P(UdpSocketTest, IPv6PMTUDiscoverRejectsShortAndInvalidValues) {
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "IPV6_MTU_DISCOVER requires an AF_INET6 socket";
  }
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  for (socklen_t len = 1; len < sizeof(pmtud); ++len) {
    SCOPED_TRACE(len);
    int short_value = IP_PMTUDISC_PROBE;
    EXPECT_THAT(
        setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &short_value, len),
        SyscallFailsWithErrno(EINVAL));
    int got = -1;
    socklen_t got_len = sizeof(got);
    ASSERT_THAT(
        getsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &got, &got_len),
        SyscallSucceeds());
    EXPECT_EQ(got, IP_PMTUDISC_DO);
  }
  int invalid = 99;
  EXPECT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &invalid,
                         sizeof(invalid)),
              SyscallFailsWithErrno(EINVAL));
  int got = -1;
  socklen_t got_len = sizeof(got);
  ASSERT_THAT(
      getsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &got, &got_len),
      SyscallSucceeds());
  EXPECT_EQ(got, IP_PMTUDISC_DO);
}

TEST_P(UdpSocketTest, IPv6PMTUDiscoverLengthBoundaries) {
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "IPV6_MTU_DISCOVER requires an AF_INET6 socket";
  }
  int initial = IP_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &initial,
                         sizeof(initial)),
              SyscallSucceeds());
  for (const socklen_t len : {0, 1, 2, 4, 8}) {
    SCOPED_TRACE(len);
    int values[2] = {IP_PMTUDISC_DO, IP_PMTUDISC_PROBE};
    if (len < sizeof(values[0])) {
      EXPECT_THAT(
          setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, values, len),
          SyscallFailsWithErrno(EINVAL));
    } else {
      EXPECT_THAT(
          setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, values, len),
          SyscallSucceeds());
    }
    int got = -1;
    socklen_t got_len = sizeof(got);
    ASSERT_THAT(
        getsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &got, &got_len),
        SyscallSucceeds());
    EXPECT_EQ(got, IP_PMTUDISC_DO);
  }
  uint16_t truncated = 0;
  socklen_t truncated_len = sizeof(truncated);
  EXPECT_THAT(getsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &truncated,
                         &truncated_len),
              SyscallSucceeds());
  EXPECT_EQ(truncated_len, sizeof(truncated));
  EXPECT_EQ(truncated, static_cast<uint16_t>(IP_PMTUDISC_DO));
}

TEST_P(UdpSocketTest, IPv6PMTUDiscoverInterfaceAndOmit) {
  SKIP_IF(IsRunningWithHostinet());
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "IPV6_MTU_DISCOVER requires an AF_INET6 socket";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  for (const int value : {IP_PMTUDISC_INTERFACE, IP_PMTUDISC_OMIT}) {
    SCOPED_TRACE(value);
    int pmtud = IP_PMTUDISC_DO;
    ASSERT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                           sizeof(pmtud)),
                SyscallSucceeds());
    pmtud = value;
    ASSERT_THAT(setsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                           sizeof(pmtud)),
                SyscallSucceeds());
    int got = -1;
    socklen_t got_len = sizeof(got);
    ASSERT_THAT(
        getsockopt(sock_.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &got, &got_len),
        SyscallSucceeds());
    EXPECT_EQ(got, value);
    char payload = 'A';
    ASSERT_THAT(send(sock_.get(), &payload, sizeof(payload), 0),
                SyscallSucceedsWithValue(sizeof(payload)));
    char received = 0;
    ASSERT_THAT(RecvTimeout(bind_.get(), &received, sizeof(received), 1),
                IsPosixErrorOkAndHolds(sizeof(received)));
    EXPECT_EQ(received, payload);
  }
}

TEST_P(UdpSocketTest, SegmentSendLargerThanOneIPPacketFails) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  // The largest write is the payload of one IP packet beside the 8-byte UDP
  // header, and over IPv4 the 20-byte IPv4 header too. 2000-byte segments
  // split it into at most 33, within the 64 that Linux before 6.9 allows.
  const size_t max = GetParam() == AF_INET ? 65507 : 65527;
  EXPECT_THAT(SendWithSegmentSize(sock_.get(), max + 1, 2000),
              SyscallFailsWithErrno(EMSGSIZE));
  EXPECT_THAT(SendWithSegmentSize(sock_.get(), max, 2000),
              SyscallSucceedsWithValue(max));
}

TEST_P(UdpSocketTest, SegmentOptionIsUnavailableWithHostinet) {
  // hostinet sockets do not pass a UDP_SEGMENT control message to the host.
  SKIP_IF(!IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  for (int level : {SOL_UDP, SOL_UDPLITE}) {
    SCOPED_TRACE(level);
    int v = 100;
    EXPECT_THAT(setsockopt(sock_.get(), level, UDP_SEGMENT, &v, sizeof(v)),
                SyscallFailsWithErrno(ENOPROTOOPT));
    socklen_t optlen = sizeof(v);
    EXPECT_THAT(getsockopt(sock_.get(), level, UDP_SEGMENT, &v, &optlen),
                SyscallFailsWithErrno(ENOPROTOOPT));
    EXPECT_THAT(SendWithSegmentSize(sock_.get(), 300, 100),
                SyscallFailsWithErrno(EINVAL));
  }
}
#endif  // __linux__

#ifdef __linux__
// One byte more than the payload of one IP packet of family beside the 8-byte
// UDP header, and over IPv4 the 20-byte IPv4 header too.
size_t OversizedWriteLength(int family) {
  return family == AF_INET ? 65508 : 65528;
}

// QueuedError is an error read from a socket's error queue.
struct QueuedError {
  // level and type are those of the control message holding the error.
  int level;
  int type;
  sock_extended_err err;
  // offender is the address that follows err in the control message.
  sockaddr_storage offender;
  // addr is the address that recvmsg returns in msg_name.
  sockaddr_storage addr;
  // payload is the original datagram returned as ordinary data.
  std::vector<char> payload;
  int flags;
  size_t cmsg_len;
};

// Reads the next error on fd's error queue without blocking and returns it
// decoded with at most control_size control bytes. Returns EAGAIN or
// EWOULDBLOCK when the queue is empty, and EINVAL when the read carries no
// error control message or less than a complete sock_extended_err.
PosixErrorOr<QueuedError> ReadQueuedErrorWithControlSize(int fd,
                                                         size_t control_size) {
  QueuedError q = {};
  char data[512];
  struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
  std::vector<char> control(control_size);
  struct msghdr msg = {};
  msg.msg_name = &q.addr;
  msg.msg_namelen = sizeof(q.addr);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control.data();
  msg.msg_controllen = control.size();
  const ssize_t n = RetryEINTR(recvmsg)(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
  RETURN_ERROR_IF_SYSCALL_FAIL(n);
  q.payload.assign(data, data + n);
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  if (cmsg == nullptr || cmsg->cmsg_len < CMSG_LEN(sizeof(q.err))) {
    return PosixError(EINVAL, "no complete error control message");
  }
  q.level = cmsg->cmsg_level;
  q.type = cmsg->cmsg_type;
  memcpy(&q.err, CMSG_DATA(cmsg), sizeof(q.err));
  memcpy(
      &q.offender, CMSG_DATA(cmsg) + sizeof(q.err),
      std::min(cmsg->cmsg_len - CMSG_LEN(sizeof(q.err)), sizeof(q.offender)));
  q.flags = msg.msg_flags;
  q.cmsg_len = cmsg->cmsg_len;
  return q;
}

PosixErrorOr<QueuedError> ReadQueuedError(int fd) {
  return ReadQueuedErrorWithControlSize(
      fd, CMSG_SPACE(sizeof(sock_extended_err) + sizeof(struct sockaddr_in6)));
}

// RawQueuedError preserves the observable fields and bytes of an error-queue
// receive, including an incomplete control message.
struct RawQueuedError {
  int flags;
  size_t control_len;
  int level;
  int type;
  size_t cmsg_len;
  std::vector<char> control;
};

// Reads an error with control_size control bytes and no name buffer when
// control_size is zero. The raw result is valid even without a complete cmsg.
PosixErrorOr<RawQueuedError> ReadRawQueuedError(int fd, size_t control_size) {
  std::vector<char> control(control_size, 0x5a);
  RawQueuedError q = {.level = -1, .type = -1, .control = control};
  sockaddr_storage addr = {};
  char data[1];
  struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
  struct msghdr msg = {};
  if (control_size != 0) {
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
  }
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = q.control.data();
  msg.msg_controllen = q.control.size();
  RETURN_ERROR_IF_SYSCALL_FAIL(
      RetryEINTR(recvmsg)(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT));
  q.flags = msg.msg_flags;
  q.control_len = msg.msg_controllen;
  if (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr) {
    q.level = cmsg->cmsg_level;
    q.type = cmsg->cmsg_type;
    q.cmsg_len = cmsg->cmsg_len;
  }
  return q;
}

// Creates a socket with a queued ICMP port-unreachable error from its
// loopback peer. AF_INET6 uses a v4-mapped peer. If address is non-null, it is
// the peer's IPv4 address and the sender explicitly binds to it. Each attempt
// uses a newly reserved port because another socket can claim it after its
// reservation closes.
PosixErrorOr<FileDescriptor> NewErrorSocket(
    int family, struct sockaddr_storage* outPeer,
    const struct in_addr* address = nullptr) {
  for (int attempt = 0; attempt < 10; attempt++) {
    struct sockaddr_storage peer = {.ss_family =
                                        static_cast<sa_family_t>(family)};
    socklen_t peerlen = 0;
    if (family == AF_INET) {
      auto* addr = reinterpret_cast<struct sockaddr_in*>(&peer);
      addr->sin_addr.s_addr =
          address == nullptr ? htonl(INADDR_LOOPBACK) : address->s_addr;
      peerlen = sizeof(*addr);
    } else if (family == AF_INET6) {
      auto* addr = reinterpret_cast<struct sockaddr_in6*>(&peer);
      if (inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr->sin6_addr) != 1) {
        return PosixError(EINVAL, "invalid v4-mapped loopback address");
      }
      if (address != nullptr) {
        memcpy(&addr->sin6_addr.s6_addr[12], address, sizeof(*address));
      }
      peerlen = sizeof(*addr);
    } else {
      return PosixError(EINVAL, "unsupported address family");
    }
    FileDescriptor reserved;
    ASSIGN_OR_RETURN_ERRNO(reserved, Socket(family, SOCK_DGRAM, IPPROTO_UDP));
    RETURN_ERROR_IF_SYSCALL_FAIL(
        bind(reserved.get(), AsSockAddr(&peer), peerlen));
    RETURN_ERROR_IF_SYSCALL_FAIL(
        getsockname(reserved.get(), AsSockAddr(&peer), &peerlen));
    FileDescriptor s;
    ASSIGN_OR_RETURN_ERRNO(s, Socket(family, SOCK_DGRAM, IPPROTO_UDP));
    RETURN_IF_ERRNO(SetRecvErr(s.get(), AF_INET));
    if (address != nullptr) {
      struct sockaddr_storage source = peer;
      SetPort(&source, 0);
      RETURN_ERROR_IF_SYSCALL_FAIL(bind(s.get(), AsSockAddr(&source), peerlen));
    }
    RETURN_ERROR_IF_SYSCALL_FAIL(connect(s.get(), AsSockAddr(&peer), peerlen));
    struct sockaddr_storage source = {};
    socklen_t sourceLen = sizeof(source);
    RETURN_ERROR_IF_SYSCALL_FAIL(
        getsockname(s.get(), AsSockAddr(&source), &sourceLen));
    if (*Port(&source) == *Port(&peer)) {
      continue;
    }
    reserved.reset();
    char data[10] = {};
    RETURN_ERROR_IF_SYSCALL_FAIL(send(s.get(), data, sizeof(data), 0));
    struct pollfd pfd = {.fd = s.get(), .events = POLLIN};
    RETURN_ERROR_IF_SYSCALL_FAIL(
        RetryEINTR(poll)(&pfd, 1, IcmpTimeoutMillis()));
    if (pfd.revents & POLLERR) {
      *outPeer = peer;
      return s;
    }
  }
  return PosixError(EAGAIN, "no queued ICMP error");
}

PosixErrorOr<FileDescriptor> NewV4MappedErrorSocket(
    struct sockaddr_in6* outPeer, const struct in_addr* address = nullptr) {
  struct sockaddr_storage peer = {};
  PosixErrorOr<FileDescriptor> s = NewErrorSocket(AF_INET6, &peer, address);
  if (!s.ok()) {
    return s.error();
  }
  memcpy(outPeer, &peer, sizeof(*outPeer));
  return s;
}

// A write too large for one IP packet queues an EMSGSIZE error with
// IP_RECVERR or IPV6_RECVERR set. The error reports the largest packet the
// write could have used. That is the largest IP packet for a UDP_SEGMENT
// write, and otherwise the route MTU, which is the loopback MTU here, capped at
// the largest IP packet.
TEST_P(UdpSocketTest, OversizedWriteQueuesMessageTooLong) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  const bool v4 = GetParam() == AF_INET;
  ASSERT_NO_ERRNO(SetRecvErr(sock_.get(), GetParam()));
  struct ifreq ifr = {};
  strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
  ASSERT_THAT(ioctl(sock_.get(), SIOCGIFMTU, &ifr), SyscallSucceeds());

  // IP_MAX_MTU, or IP6_MAX_MTU with its 40-byte IPv6 header.
  const uint32_t max_packet = v4 ? 65535 : 65575;
  struct Case {
    const char* name;
    uint16_t gso_size;
    uint32_t want_info;
  };
  const Case cases[] = {
      {"segmented", 2000, max_packet},
      {"unsegmented", 0,
       std::min(static_cast<uint32_t>(ifr.ifr_mtu), max_packet)},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_THAT(SendWithSegmentSize(
                    sock_.get(), OversizedWriteLength(GetParam()), c.gso_size),
                SyscallFailsWithErrno(EMSGSIZE));

    QueuedError q = ASSERT_NO_ERRNO_AND_VALUE(ReadQueuedError(sock_.get()));
    EXPECT_EQ(q.level, v4 ? SOL_IP : SOL_IPV6);
    EXPECT_EQ(q.type, v4 ? IP_RECVERR : IPV6_RECVERR);
    EXPECT_EQ(q.err.ee_errno, EMSGSIZE);
    EXPECT_EQ(q.err.ee_origin, SO_EE_ORIGIN_LOCAL);
    EXPECT_EQ(q.err.ee_info, c.want_info);
  }
}

// The EMSGSIZE error of an oversized write carries the destination address
// that the route resolves, which is the loopback address for a wildcard
// destination, and a port. Over IPv4 the port is the connected port, or 0 on
// an unconnected socket. Over IPv6 it is the destination port.
TEST_P(UdpSocketTest, OversizedWriteErrorCarriesDestination) {
  const bool v4 = GetParam() == AF_INET;
  ASSERT_NO_ERRNO(BindLoopback());
  const uint16_t connected_port = ntohs(*Port(&bind_addr_storage_));
  const std::string loopback = GetAddrStr(bind_addr_);
  // Nothing is sent, so the other port need not be free.
  const uint16_t other_port = connected_port == 4242 ? 4243 : 4242;
  struct sockaddr_storage other = bind_addr_storage_;
  SetPort(&other, htons(other_port));
  struct sockaddr_storage any = InetAnyAddr();
  SetPort(&any, htons(other_port));
  struct Case {
    const char* name;
    bool connect;
    // to is the sendto destination, or nullptr to send to the connected peer.
    const struct sockaddr_storage* to;
    uint16_t want_port;
  };
  const Case cases[] = {
      {"unconnected sendto", false, &other,
       static_cast<uint16_t>(v4 ? 0 : other_port)},
      {"unconnected sendto wildcard", false, &any,
       static_cast<uint16_t>(v4 ? 0 : other_port)},
      {"connected send", true, nullptr, connected_port},
      {"connected sendto", true, &other, v4 ? connected_port : other_port},
  };
  std::vector<char> data(OversizedWriteLength(GetParam()));
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, IPPROTO_UDP));
    ASSERT_NO_ERRNO(SetRecvErr(s.get(), GetParam()));
    if (c.connect) {
      ASSERT_THAT(connect(s.get(), bind_addr_, addrlen_), SyscallSucceeds());
    }
    if (c.to != nullptr) {
      EXPECT_THAT(sendto(s.get(), data.data(), data.size(), 0, AsSockAddr(c.to),
                         addrlen_),
                  SyscallFailsWithErrno(EMSGSIZE));
    } else {
      EXPECT_THAT(send(s.get(), data.data(), data.size(), 0),
                  SyscallFailsWithErrno(EMSGSIZE));
    }

    QueuedError q = ASSERT_NO_ERRNO_AND_VALUE(ReadQueuedError(s.get()));
    EXPECT_EQ(q.err.ee_errno, EMSGSIZE);
    ASSERT_EQ(q.addr.ss_family, GetParam());
    EXPECT_EQ(GetAddrStr(AsSockAddr(&q.addr)), loopback);
    EXPECT_EQ(ntohs(*Port(&q.addr)), c.want_port);
  }
}

// A UDP_SEGMENT write to an unbound loopback port generates one ICMP error for
// the aggregate, including the original payload, before receive segmentation.
TEST_P(UdpSocketTest, SegmentLoopbackErrorIsAggregate) {
  // hostinet sockets do not implement UDP_SEGMENT.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(close(bind_.release()), SyscallSucceeds());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  ASSERT_NO_ERRNO(SetRecvErr(sock_.get(), GetParam()));

  ASSERT_THAT(SendWithSegmentSize(sock_.get(), 300, 100),
              SyscallSucceedsWithValue(300));
  QueuedError q = ASSERT_NO_ERRNO_AND_VALUE(ReadQueuedError(sock_.get()));
  EXPECT_EQ(q.err.ee_errno, ECONNREFUSED);
  ASSERT_EQ(q.payload.size(), 300);
  for (size_t i = 0; i < q.payload.size(); i++) {
    EXPECT_EQ(q.payload[i], static_cast<char>(i)) << "byte " << i;
  }
  EXPECT_EQ(ReadQueuedError(sock_.get()).error().errno_value(), EAGAIN);
}

// A local EMSGSIZE error for a v4-mapped destination uses the AF_INET6 ABI,
// including the socket's IPv6 error control message and mapped sockaddr_in6.
TEST_P(UdpSocketTest, V4MappedLocalMessageTooLongUsesIPv6Format) {
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "Only AF_INET6 sockets have v4-mapped peers";
  }
  struct sockaddr_in6 peer = {.sin6_family = AF_INET6};
  peer.sin6_port = htons(4242);
  ASSERT_EQ(inet_pton(AF_INET6, "::ffff:127.0.0.1", &peer.sin6_addr), 1);
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  ASSERT_NO_ERRNO(SetRecvErr(s.get(), AF_INET));
  ASSERT_THAT(connect(s.get(), AsSockAddr(&peer), sizeof(peer)),
              SyscallSucceeds());
  std::vector<char> data(OversizedWriteLength(AF_INET));
  EXPECT_THAT(send(s.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));

  QueuedError q = ASSERT_NO_ERRNO_AND_VALUE(ReadQueuedError(s.get()));
  EXPECT_EQ(q.level, SOL_IPV6);
  EXPECT_EQ(q.type, IPV6_RECVERR);
  EXPECT_EQ(q.err.ee_errno, EMSGSIZE);
  EXPECT_EQ(q.err.ee_origin, SO_EE_ORIGIN_LOCAL);
  ASSERT_EQ(q.addr.ss_family, AF_INET6);
  auto* addr = reinterpret_cast<struct sockaddr_in6*>(&q.addr);
  EXPECT_EQ(memcmp(&addr->sin6_addr, &peer.sin6_addr, sizeof(in6_addr)), 0);
  EXPECT_EQ(addr->sin6_port, peer.sin6_port);
  EXPECT_EQ(addr->sin6_scope_id, 0);
  auto* offender = reinterpret_cast<struct sockaddr_in6*>(&q.offender);
  EXPECT_EQ(offender->sin6_family, AF_UNSPEC);
  EXPECT_EQ(offender->sin6_port, 0);
  EXPECT_EQ(offender->sin6_flowinfo, 0);
  EXPECT_EQ(memcmp(&offender->sin6_addr, &in6addr_any, sizeof(in6_addr)), 0);
  EXPECT_EQ(offender->sin6_scope_id, 0);
}

// An AF_INET6 socket reports the errors of its IPv4 traffic, which IP_RECVERR
// enables, in IPV6_RECVERR control messages with v4-mapped addresses.
TEST_P(UdpSocketTest, V4MappedErrorsUseIPv6ControlMessages) {
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "Only AF_INET6 sockets have v4-mapped peers";
  }
  struct sockaddr_in6 peer = {.sin6_family = AF_INET6};
  ASSERT_EQ(inet_pton(AF_INET6, "::ffff:127.0.0.1", &peer.sin6_addr), 1);

  struct Case {
    const char* name;
    int want_offender_family;
    size_t control_size;
    bool want_truncated;
  };
  const Case cases[] = {
      {"port unreachable", AF_INET6, 64, false},
      {"truncated port unreachable", AF_INET6, 48, true},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    peer.sin6_port = 0;
    FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(NewV4MappedErrorSocket(&peer));
    QueuedError q = ASSERT_NO_ERRNO_AND_VALUE(
        ReadQueuedErrorWithControlSize(s.get(), c.control_size));
    EXPECT_EQ(q.level, SOL_IPV6);
    EXPECT_EQ(q.type, IPV6_RECVERR);
    EXPECT_EQ(q.err.ee_errno, ECONNREFUSED);
    EXPECT_EQ(q.err.ee_origin, SO_EE_ORIGIN_ICMP);
    EXPECT_EQ(q.offender.ss_family, c.want_offender_family);
    EXPECT_EQ((q.flags & MSG_CTRUNC) != 0, c.want_truncated);
    if (!c.want_truncated && c.want_offender_family == AF_INET6) {
      auto* offender = reinterpret_cast<struct sockaddr_in6*>(&q.offender);
      EXPECT_EQ(memcmp(&offender->sin6_addr, &peer.sin6_addr, sizeof(in6_addr)),
                0);
      EXPECT_EQ(offender->sin6_scope_id, 0);
    }
    ASSERT_EQ(q.addr.ss_family, AF_INET6);
    auto* addr = reinterpret_cast<struct sockaddr_in6*>(&q.addr);
    EXPECT_EQ(memcmp(&addr->sin6_addr, &peer.sin6_addr, sizeof(in6_addr)), 0);
    EXPECT_EQ(addr->sin6_port, peer.sin6_port);
    EXPECT_EQ(addr->sin6_scope_id, 0);
  }
}

// Checks an ICMP error sent between mapped AF_INET6 sockets bound to
// 254.128.0.1. Returns EINVAL if an address or scope ID differs from Linux.
PosixError CheckV4MappedErrorScopeIDsIgnoreIPv4AddressBytes() {
  // Don't do cooperative save/restore because netstack state is not restored.
  const DisableSave ds;
  FileDescriptor nlsk;
  ASSIGN_OR_RETURN_ERRNO(nlsk, NetlinkBoundSocket(NETLINK_ROUTE));
  Link loopback;
  ASSIGN_OR_RETURN_ERRNO(loopback, LoopbackLink());
  RETURN_IF_ERRNO(LinkChangeFlags(loopback.index, IFF_UP, IFF_UP));
  struct in_addr address = {};
  if (inet_pton(AF_INET, "254.128.0.1", &address) != 1) {
    return PosixError(EINVAL, "invalid IPv4 address");
  }
  RETURN_IF_ERRNO(LinkAddLocalAddr(nlsk, loopback.index, AF_INET,
                                   /*prefixlen=*/32, &address,
                                   sizeof(address)));
  Cleanup remove_address = Cleanup([&] {
    TEST_CHECK_NO_ERRNO(LinkDelLocalAddr(nlsk, loopback.index, AF_INET,
                                         /*prefixlen=*/32, &address,
                                         sizeof(address)));
  });

  struct sockaddr_in6 peer = {};
  FileDescriptor s;
  ASSIGN_OR_RETURN_ERRNO(s, NewV4MappedErrorSocket(&peer, &address));
  QueuedError q;
  ASSIGN_OR_RETURN_ERRNO(q, ReadQueuedError(s.get()));
  if (q.addr.ss_family != AF_INET6 || q.offender.ss_family != AF_INET6) {
    return PosixError(EINVAL, "error address is not AF_INET6");
  }
  auto* destination = reinterpret_cast<struct sockaddr_in6*>(&q.addr);
  auto* offender = reinterpret_cast<struct sockaddr_in6*>(&q.offender);
  if (memcmp(&destination->sin6_addr, &peer.sin6_addr, sizeof(in6_addr)) != 0 ||
      memcmp(&offender->sin6_addr, &peer.sin6_addr, sizeof(in6_addr)) != 0) {
    return PosixError(EINVAL, "error address differs from the peer");
  }
  if (destination->sin6_scope_id != 0 || offender->sin6_scope_id != 0) {
    return PosixError(
        EINVAL,
        absl::StrFormat("destination scope ID = %u and offender scope ID = %u, "
                        "want both 0",
                        destination->sin6_scope_id, offender->sin6_scope_id));
  }
  return NoError();
}

constexpr char kScopeIDChildEnv[] = "GVISOR_AF_INET6_SCOPE_COMPLETION";
constexpr char kScopeIDCompletionByte = 0x5a;

// WriteScopeIDCompletion writes the byte that proves the isolated child ran the
// scope-ID checks.
PosixError WriteScopeIDCompletion(int fd) {
  const ssize_t n = RetryEINTR(write)(fd, &kScopeIDCompletionByte,
                                      sizeof(kScopeIDCompletionByte));
  if (n == sizeof(kScopeIDCompletionByte)) {
    return NoError();
  }
  if (n < 0) {
    return PosixError(errno, "completion write failed");
  }
  return PosixError(EIO, "short completion write");
}

// CheckV4MappedErrorScopeIDsInIsolatedChild runs in a new process, opens the
// completion file before entering a new user namespace and checks the error in
// new user and network namespaces.
PosixError CheckV4MappedErrorScopeIDsInIsolatedChild(
    const char* completionPath) {
  FileDescriptor completion;
  ASSIGN_OR_RETURN_ERRNO(completion, Open(completionPath, O_WRONLY | O_TRUNC));
  if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
    return PosixError(errno, "unshare user and network namespaces failed");
  }
  RETURN_IF_ERRNO(CheckV4MappedErrorScopeIDsIgnoreIPv4AddressBytes());
  return WriteScopeIDCompletion(completion.get());
}

// IPv4 destination and offender addresses have no IPv6 scope ID, including
// when their first bytes resemble an IPv6 link-local prefix.
TEST_P(UdpSocketTest, V4MappedErrorScopeIDsIgnoreIPv4AddressBytes) {
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "Only AF_INET6 sockets have v4-mapped peers";
  }
  if (const char* completionPath = getenv(kScopeIDChildEnv)) {
    EXPECT_NO_ERRNO(CheckV4MappedErrorScopeIDsInIsolatedChild(completionPath));
    return;
  }
  if (GvisorPlatform() == Platform::kNative) {
    char completionPath[] = "/tmp/gvisor-af-inet6-scope-XXXXXX";
    FileDescriptor completion(mkstemp(completionPath));
    ASSERT_GE(completion.get(), 0) << strerror(errno);
    Cleanup removeCompletion = Cleanup(
        [&] { EXPECT_THAT(unlink(completionPath), SyscallSucceeds()); });

    const auto* testInfo =
        ::testing::UnitTest::GetInstance()->current_test_info();
    ASSERT_NE(testInfo, nullptr);
    const std::string filter = absl::StrFormat(
        "--gtest_filter=%s.%s", testInfo->test_suite_name(), testInfo->name());
    const std::string childEnv =
        absl::StrFormat("%s=%s", kScopeIDChildEnv, completionPath);
    pid_t child = -1;
    int execveErrno = 0;
    Cleanup killChild = ASSERT_NO_ERRNO_AND_VALUE(
        ForkAndExec("/proc/self/exe", {"/proc/self/exe", filter}, {childEnv},
                    &child, &execveErrno));
    ASSERT_GT(child, 0);
    ASSERT_EQ(execveErrno, 0);

    int status = 0;
    ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));
    killChild.Release();
    ASSERT_EQ(status, 0);

    char result[2];
    ASSERT_THAT(RetryEINTR(pread)(completion.get(), result, sizeof(result), 0),
                SyscallSucceedsWithValue(1));
    EXPECT_EQ(result[0], kScopeIDCompletionByte);
    return;
  }
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  EXPECT_NO_ERRNO(CheckV4MappedErrorScopeIDsIgnoreIPv4AddressBytes());
}

// AF_INET6 error messages retain their metadata prefix and exact ancillary
// lengths at control-buffer boundaries, including no name or control buffer.
TEST_P(UdpSocketTest, V4MappedErrorControlBufferBoundaries) {
  if (GetParam() != AF_INET6) {
    GTEST_SKIP() << "Only AF_INET6 sockets have v4-mapped peers";
  }
  struct sockaddr_in6 peer = {};
  FileDescriptor referenceSocket =
      ASSERT_NO_ERRNO_AND_VALUE(NewV4MappedErrorSocket(&peer));
  RawQueuedError reference =
      ASSERT_NO_ERRNO_AND_VALUE(ReadRawQueuedError(referenceSocket.get(), 64));
  ASSERT_EQ(reference.control_len, 64);
  ASSERT_EQ(reference.cmsg_len, 60);
  for (size_t i = 60; i < reference.control.size(); i++) {
    EXPECT_EQ(reference.control[i], 0x5a) << "offset " << i;
  }

  for (size_t size = 0; size <= 65; size++) {
    SCOPED_TRACE(size);
    FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(NewV4MappedErrorSocket(&peer));
    RawQueuedError q =
        ASSERT_NO_ERRNO_AND_VALUE(ReadRawQueuedError(s.get(), size));
    const size_t wantControlLen =
        size < CMSG_LEN(0) ? 0 : std::min(size, size_t{64});
    const size_t wantCmsgLen =
        size < CMSG_LEN(0) ? 0 : std::min(size, size_t{60});
    EXPECT_EQ(q.control_len, wantControlLen);
    EXPECT_EQ(q.cmsg_len, wantCmsgLen);
    EXPECT_NE(q.flags & MSG_ERRQUEUE, 0);
    EXPECT_NE(q.flags & MSG_TRUNC, 0);
    EXPECT_EQ((q.flags & MSG_CTRUNC) != 0, size < 60);
    if (size < CMSG_LEN(0)) {
      EXPECT_EQ(q.level, -1);
      EXPECT_EQ(q.type, -1);
      continue;
    }
    EXPECT_EQ(q.level, reference.level);
    EXPECT_EQ(q.type, reference.type);
    const size_t errorSize =
        std::min(size - CMSG_LEN(0), sizeof(sock_extended_err));
    ASSERT_LE(CMSG_LEN(0) + errorSize, q.control.size());
    EXPECT_EQ(memcmp(q.control.data() + CMSG_LEN(0),
                     reference.control.data() + CMSG_LEN(0), errorSize),
              0);
    const size_t offenderOffset = CMSG_LEN(0) + sizeof(sock_extended_err);
    const size_t offenderSize =
        size > offenderOffset
            ? std::min(size - offenderOffset, sizeof(sockaddr_in6))
            : 0;
    const size_t familySize = std::min(offenderSize, sizeof(sa_family_t));
    if (familySize != 0) {
      EXPECT_EQ(memcmp(q.control.data() + offenderOffset,
                       reference.control.data() + offenderOffset, familySize),
                0);
    }
    if (offenderSize > sizeof(sa_family_t)) {
      const size_t portOffset = offenderOffset + sizeof(sa_family_t);
      const size_t portSize =
          std::min(offenderSize - sizeof(sa_family_t), sizeof(peer.sin6_port));
      if (portSize == sizeof(peer.sin6_port)) {
        uint16_t offenderPort = 0;
        memcpy(&offenderPort, q.control.data() + portOffset,
               sizeof(offenderPort));
        EXPECT_EQ(offenderPort, 0);
      }
      EXPECT_EQ(memcmp(q.control.data() + portOffset,
                       reference.control.data() + portOffset, portSize),
                0);
    }
    if (offenderSize > sizeof(sa_family_t) + sizeof(peer.sin6_port)) {
      const size_t remainderOffset =
          offenderOffset + sizeof(sa_family_t) + sizeof(peer.sin6_port);
      const size_t remainderSize =
          offenderSize - sizeof(sa_family_t) - sizeof(peer.sin6_port);
      EXPECT_EQ(
          memcmp(q.control.data() + remainderOffset,
                 reference.control.data() + remainderOffset, remainderSize),
          0);
    }
    for (size_t i = 60; i < std::min(size, size_t{64}); i++) {
      EXPECT_EQ(q.control[i], 0x5a) << "offset " << i;
    }
  }
}

TEST_P(UdpSocketTest, IPv4ICMPClearsOffenderPort) {
  if (GetParam() != AF_INET) {
    GTEST_SKIP() << "This checks the AF_INET ICMP offender";
  }
  struct sockaddr_storage peer = {};
  FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(NewErrorSocket(AF_INET, &peer));
  QueuedError q = ASSERT_NO_ERRNO_AND_VALUE(ReadQueuedError(s.get()));
  EXPECT_EQ(q.level, SOL_IP);
  EXPECT_EQ(q.type, IP_RECVERR);
  ASSERT_EQ(q.offender.ss_family, AF_INET);
  auto* offender = reinterpret_cast<struct sockaddr_in*>(&q.offender);
  EXPECT_EQ(offender->sin_port, 0);
}

// A complete AF_INET error control message is already aligned and does not
// grow into unused control-buffer capacity.
TEST_P(UdpSocketTest, IPv4ErrorControlBufferRetainsAlignedLength) {
  if (GetParam() != AF_INET) {
    GTEST_SKIP() << "This checks the AF_INET error layout";
  }
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  ASSERT_NO_ERRNO(SetRecvErr(sock_.get(), AF_INET));
  std::vector<char> data(OversizedWriteLength(AF_INET));
  for (size_t controlSize :
       {size_t{48}, size_t{49}, size_t{50}, size_t{64}, size_t{65}}) {
    SCOPED_TRACE(controlSize);
    EXPECT_THAT(send(sock_.get(), data.data(), data.size(), 0),
                SyscallFailsWithErrno(EMSGSIZE));
    RawQueuedError q =
        ASSERT_NO_ERRNO_AND_VALUE(ReadRawQueuedError(sock_.get(), controlSize));
    EXPECT_EQ(q.control_len, 48);
    EXPECT_EQ(q.cmsg_len, 48);
    EXPECT_EQ(q.flags & MSG_CTRUNC, 0);
  }
}

#endif  // __linux__

// Sends 300 bytes on fd with a SOL_UDP UDP_SEGMENT control message holding
// an int, which a UDP socket refuses, and returns what sendmsg returns.
ssize_t SendWithIntSegmentSize(int fd) {
  char data[300] = {};
  struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
  char control[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_UDP;
  cmsg->cmsg_type = UDP_SEGMENT;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  int gso_size = 100;
  memcpy(CMSG_DATA(cmsg), &gso_size, sizeof(gso_size));
  return sendmsg(fd, &msg, 0);
}

TEST_P(UdpSocketTest, OtherSocketsIgnoreUdpControlMessages) {
  struct Case {
    const char* name;
    SocketPairKind kind;
  };
  const Case cases[] = {
      {"tcp", GetParam() == AF_INET ? IPv4TCPAcceptBindSocketPair(0)
                                    : IPv6TCPAcceptBindSocketPair(0)},
      {"unix stream", UnixDomainSocketPair(SOCK_STREAM)},
      {"unix datagram", UnixDomainSocketPair(SOCK_DGRAM)},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    auto sockets = ASSERT_NO_ERRNO_AND_VALUE(c.kind.Create());
    EXPECT_THAT(SendWithIntSegmentSize(sockets->first_fd()),
                SyscallSucceedsWithValue(300));
  }
}

TEST_P(UdpSocketTest, TcpSocketsHaveNoUdpOptions) {
  auto sockets = ASSERT_NO_ERRNO_AND_VALUE(
      (GetParam() == AF_INET ? IPv4TCPAcceptBindSocketPair(0)
                             : IPv6TCPAcceptBindSocketPair(0))
          .Create());
  struct Case {
    const char* name;
    int optname;
    socklen_t optlen;
  };
  const Case cases[] = {
      {"UDP_SEGMENT", UDP_SEGMENT, sizeof(int)},
      {"UDP_SEGMENT with a short optlen", UDP_SEGMENT, 2},
      {"UDP_CORK", UDP_CORK, sizeof(int)},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    int v = 100;
    EXPECT_THAT(
        setsockopt(sockets->first_fd(), SOL_UDP, c.optname, &v, c.optlen),
        SyscallFailsWithErrno(ENOPROTOOPT));
  }
}

INSTANTIATE_TEST_SUITE_P(AllInetTests, UdpSocketTest,
                         ::testing::Values(AF_INET, AF_INET6));

class UdpSocketControlMessagesTest
    : public ::testing::TestWithParam<gvisor::testing::AddressFamily> {
 protected:
  void SetUp() override {
    switch (GetParam()) {
      case AddressFamily::kIpv4: {
        server_ =
            ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        TestAddress addr = V4Loopback().WithPort(port_);
        ASSERT_THAT(
            bind(server_.get(), reinterpret_cast<const sockaddr*>(&addr.addr),
                 addr.addr_len),
            SyscallSucceeds());

        client_ =
            ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        ASSERT_THAT(connect(client_.get(),
                            reinterpret_cast<const sockaddr*>(&addr.addr),
                            addr.addr_len),
                    SyscallSucceeds());
        break;
      }

      case AddressFamily::kIpv6: {
        server_ = ASSERT_NO_ERRNO_AND_VALUE(
            Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
        TestAddress addr = V6Loopback().WithPort(port_);
        ASSERT_THAT(
            bind(server_.get(), reinterpret_cast<const sockaddr*>(&addr.addr),
                 addr.addr_len),
            SyscallSucceeds());

        client_ = ASSERT_NO_ERRNO_AND_VALUE(
            Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
        ASSERT_THAT(connect(client_.get(),
                            reinterpret_cast<const sockaddr*>(&addr.addr),
                            addr.addr_len),
                    SyscallSucceeds());
        break;
      }

      case AddressFamily::kDualStack: {
        server_ = ASSERT_NO_ERRNO_AND_VALUE(
            Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));

        TestAddress bind_addr = V4MappedLoopback().WithPort(port_);
        ASSERT_THAT(bind(server_.get(),
                         reinterpret_cast<const sockaddr*>(&bind_addr.addr),
                         bind_addr.addr_len),
                    SyscallSucceeds());

        client_ =
            ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        TestAddress connect_addr = V4Loopback().WithPort(port_);
        ASSERT_THAT(
            connect(client_.get(),
                    reinterpret_cast<const sockaddr*>(&connect_addr.addr),
                    connect_addr.addr_len),
            SyscallSucceeds());
        break;
      }

      default:
        FAIL() << "unknown address family: " << static_cast<int>(GetParam());
    }
  }

  int ClientAddressFamily() const {
    if (GetParam() == AddressFamily::kIpv6) {
      return AF_INET6;
    }
    return AF_INET;
  }

  int ServerAddressFamily() const {
    if (GetParam() == AddressFamily::kIpv4) {
      return AF_INET;
    }
    return AF_INET6;
  }

  FileDescriptor server_;
  FileDescriptor client_;

 private:
  static constexpr uint16_t port_ = 1337;
};

TEST_P(UdpSocketControlMessagesTest, SetAndReceiveTOSOrTClass) {
  // TODO(b/267210840): Test is flaky on hostinet.
  SKIP_IF(IsRunningWithHostinet());

  // Enable receiving TOS and maybe TClass on the receiver.
  ASSERT_THAT(setsockopt(server_.get(), SOL_IP, IP_RECVTOS, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  if (ServerAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(server_.get(), SOL_IPV6, IPV6_RECVTCLASS,
                           &kSockOptOn, sizeof(kSockOptOn)),
                SyscallSucceeds());
  }

  // Set custom TOS and maybe TClass on the sender.
  constexpr int kTOS = IPTOS_LOWDELAY;
  constexpr int kTClass = IPTOS_THROUGHPUT;
  ASSERT_NE(kTOS, kTClass);

  ASSERT_THAT(setsockopt(client_.get(), SOL_IP, IP_TOS, &kTOS, sizeof(kTOS)),
              SyscallSucceeds());
  if (ClientAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(client_.get(), SOL_IPV6, IPV6_TCLASS, &kTClass,
                           sizeof(kTClass)),
                SyscallSucceeds());
  }

  constexpr size_t kArbitrarySendSize = 1042;
  constexpr char sent_data[kArbitrarySendSize] = {};
  ASSERT_THAT(RetryEINTR(send)(client_.get(), sent_data, sizeof(sent_data), 0),
              SyscallSucceedsWithValue(sizeof(sent_data)));

  char recv_data[sizeof(sent_data) + 1] = {};
  size_t recv_data_len = sizeof(recv_data);

  if (ClientAddressFamily() == AF_INET) {
    uint8_t tos;
    ASSERT_NO_FATAL_FAILURE(
        RecvTOS(server_.get(), recv_data, &recv_data_len, &tos));
    EXPECT_EQ(static_cast<int>(tos), kTOS);
  } else {
    int tclass;
    ASSERT_NO_FATAL_FAILURE(
        RecvTClass(server_.get(), recv_data, &recv_data_len, &tclass));
    EXPECT_EQ(tclass, kTClass);
  }
  EXPECT_EQ(recv_data_len, sizeof(sent_data));
}

TEST_P(UdpSocketControlMessagesTest, SendAndReceiveTOSorTClass) {
  // TODO(b/146661005): Setting TOS via sendmsg is not supported by netstack.
  SKIP_IF(IsRunningOnGvisor() && !IsRunningWithHostinet());

  // Enable receiving TOS and maybe TClass on the receiver.
  ASSERT_THAT(setsockopt(server_.get(), SOL_IP, IP_RECVTOS, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  if (ServerAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(server_.get(), SOL_IPV6, IPV6_RECVTCLASS,
                           &kSockOptOn, sizeof(kSockOptOn)),
                SyscallSucceeds());
  }

  constexpr uint8_t kSendCmsgValue = IPTOS_LOWDELAY;
  constexpr size_t kArbitrarySendSize = 1024;
  char sent_data[kArbitrarySendSize] = {};
  char recv_data[sizeof(sent_data) + 1] = {};
  size_t recv_data_len = sizeof(recv_data);

  if (ClientAddressFamily() == AF_INET) {
    ASSERT_NO_FATAL_FAILURE(SendTOS(client_.get(), sent_data,
                                    size_t(sizeof(sent_data)), kSendCmsgValue));
    uint8_t tos;
    ASSERT_NO_FATAL_FAILURE(
        RecvTOS(server_.get(), recv_data, &recv_data_len, &tos));
    EXPECT_EQ(static_cast<int>(tos), kSendCmsgValue);
  } else {
    ASSERT_NO_FATAL_FAILURE(SendTClass(
        client_.get(), sent_data, size_t(sizeof(sent_data)), kSendCmsgValue));
    int tclass;
    ASSERT_NO_FATAL_FAILURE(
        RecvTClass(server_.get(), recv_data, &recv_data_len, &tclass));
    EXPECT_EQ(tclass, kSendCmsgValue);
  }
  EXPECT_EQ(recv_data_len, sizeof(sent_data));
}

TEST_P(UdpSocketControlMessagesTest, SetAndReceiveTTLOrHopLimit) {
  // Enable receiving TTL and maybe HOPLIMIT on the receiver.
  ASSERT_THAT(setsockopt(server_.get(), SOL_IP, IP_RECVTTL, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  if (ServerAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(server_.get(), SOL_IPV6, IPV6_RECVHOPLIMIT,
                           &kSockOptOn, sizeof(kSockOptOn)),
                SyscallSucceeds());
  }

  // Set custom TTL and maybe HOPLIMIT on the sender.
  constexpr int kTTL = 21;
  constexpr int kHopLimit = 42;
  ASSERT_NE(kTTL, kHopLimit);

  ASSERT_THAT(setsockopt(client_.get(), SOL_IP, IP_TTL, &kTTL, sizeof(kTTL)),
              SyscallSucceeds());
  if (ClientAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(client_.get(), SOL_IPV6, IPV6_UNICAST_HOPS,
                           &kHopLimit, sizeof(kHopLimit)),
                SyscallSucceeds());
  }

  constexpr size_t kArbitrarySendSize = 1042;
  constexpr char sent_data[kArbitrarySendSize] = {};
  ASSERT_THAT(RetryEINTR(send)(client_.get(), sent_data, sizeof(sent_data), 0),
              SyscallSucceedsWithValue(sizeof(sent_data)));

  char recv_data[sizeof(sent_data)] = {};
  size_t recv_data_len = sizeof(recv_data);

  if (ClientAddressFamily() == AF_INET) {
    int ttl;
    ASSERT_NO_FATAL_FAILURE(
        RecvTTL(server_.get(), recv_data, &recv_data_len, &ttl));
    EXPECT_EQ(ttl, kTTL);
  } else {
    int hoplimit;
    ASSERT_NO_FATAL_FAILURE(
        RecvHopLimit(server_.get(), recv_data, &recv_data_len, &hoplimit));
    EXPECT_EQ(hoplimit, kHopLimit);
  }
  EXPECT_EQ(recv_data_len, sizeof(sent_data));
}

TEST_P(UdpSocketControlMessagesTest, SendAndReceiveTTLOrHopLimit) {
  // Enable receiving TTL and maybe HOPLIMIT on the receiver.
  ASSERT_THAT(setsockopt(server_.get(), SOL_IP, IP_RECVTTL, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  if (ServerAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(server_.get(), SOL_IPV6, IPV6_RECVHOPLIMIT,
                           &kSockOptOn, sizeof(kSockOptOn)),
                SyscallSucceeds());
  }

  constexpr int kSendCmsgValue = 42;
  constexpr size_t kArbitrarySendSize = 1024;
  char sent_data[kArbitrarySendSize] = {};
  char recv_data[sizeof(sent_data) + 1] = {};
  size_t recv_data_len = sizeof(recv_data);

  if (ClientAddressFamily() == AF_INET) {
    ASSERT_NO_FATAL_FAILURE(SendTTL(client_.get(), sent_data,
                                    size_t(sizeof(sent_data)), kSendCmsgValue));
    int ttl;
    ASSERT_NO_FATAL_FAILURE(
        RecvTTL(server_.get(), recv_data, &recv_data_len, &ttl));
    EXPECT_EQ(ttl, kSendCmsgValue);
  } else {
    ASSERT_NO_FATAL_FAILURE(SendHopLimit(
        client_.get(), sent_data, size_t(sizeof(sent_data)), kSendCmsgValue));
    int hoplimit;
    ASSERT_NO_FATAL_FAILURE(
        RecvHopLimit(server_.get(), recv_data, &recv_data_len, &hoplimit));
    EXPECT_EQ(hoplimit, kSendCmsgValue);
  }
  EXPECT_EQ(recv_data_len, sizeof(sent_data));
}

TEST_P(UdpSocketControlMessagesTest, SetAndReceivePktInfo) {
  // Enable receiving IP_PKTINFO and maybe IPV6_PKTINFO on the receiver.
  ASSERT_THAT(setsockopt(server_.get(), SOL_IP, IP_PKTINFO, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  if (ServerAddressFamily() == AF_INET6) {
    ASSERT_THAT(setsockopt(server_.get(), SOL_IPV6, IPV6_RECVPKTINFO,
                           &kSockOptOn, sizeof(kSockOptOn)),
                SyscallSucceeds());
  }

  constexpr size_t kArbitrarySendSize = 1042;
  constexpr char sent_data[kArbitrarySendSize] = {};
  ASSERT_THAT(RetryEINTR(send)(client_.get(), sent_data, sizeof(sent_data), 0),
              SyscallSucceedsWithValue(sizeof(sent_data)));

  char recv_data[sizeof(sent_data) + 1] = {};
  size_t recv_data_len = sizeof(recv_data);
  switch (GetParam()) {
    case AddressFamily::kIpv4: {
      in_pktinfo received_pktinfo;
      ASSERT_NO_FATAL_FAILURE(RecvPktInfo(server_.get(), recv_data,
                                          &recv_data_len, &received_pktinfo));
      EXPECT_EQ(recv_data_len, sizeof(sent_data));
      EXPECT_EQ(received_pktinfo.ipi_ifindex,
                ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()));
      EXPECT_EQ(ntohl(received_pktinfo.ipi_spec_dst.s_addr), INADDR_LOOPBACK);
      EXPECT_EQ(ntohl(received_pktinfo.ipi_addr.s_addr), INADDR_LOOPBACK);
      break;
    }

    case AddressFamily::kIpv6: {
      in6_pktinfo received_pktinfo;
      ASSERT_NO_FATAL_FAILURE(RecvIPv6PktInfo(
          server_.get(), recv_data, &recv_data_len, &received_pktinfo));
      EXPECT_EQ(recv_data_len, sizeof(sent_data));
      EXPECT_EQ(received_pktinfo.ipi6_ifindex,
                ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()));
      ASSERT_EQ(memcmp(&received_pktinfo.ipi6_addr, &in6addr_loopback,
                       sizeof(in6addr_loopback)),
                0);
      break;
    }

    case AddressFamily::kDualStack: {
      // TODO(https://gvisor.dev/issue/7144): On dual stack sockets, Linux can
      // receive both the IPv4 and IPv6 packet info. gVisor should do the same.
      iovec iov = {
          iov.iov_base = recv_data,
          iov.iov_len = recv_data_len,
      };
      // Add an extra byte to confirm we only read what we expected.
      char control[CMSG_SPACE(sizeof(in_pktinfo)) +
                   CMSG_SPACE(sizeof(in6_pktinfo)) + 1] = {};
      msghdr msg = {
          .msg_iov = &iov,
          .msg_iovlen = 1,
          .msg_control = control,
          .msg_controllen = sizeof(control),
      };

      ASSERT_THAT(
          recv_data_len = RetryEINTR(recvmsg)(server_.get(), &msg, /*flags=*/0),
          SyscallSucceeds());
      EXPECT_EQ(recv_data_len, sizeof(sent_data));
      size_t expected_controllen = CMSG_SPACE(sizeof(in_pktinfo));
      if (!IsRunningOnGvisor() || IsRunningWithHostinet()) {
        expected_controllen += CMSG_SPACE(sizeof(in6_pktinfo));
      }
      EXPECT_EQ(msg.msg_controllen, expected_controllen);

      std::pair<in_pktinfo, bool> received_pktinfo;
      std::pair<in6_pktinfo, bool> received_pktinfo6;

      struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
      while (cmsg != nullptr) {
        ASSERT_TRUE(cmsg->cmsg_level == SOL_IP || cmsg->cmsg_level == SOL_IPV6);
        if (cmsg->cmsg_level == SOL_IP) {
          ASSERT_FALSE(received_pktinfo.second);
          ASSERT_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(in_pktinfo)));
          ASSERT_EQ(cmsg->cmsg_type, IP_PKTINFO);
          received_pktinfo.second = true;
          std::copy_n(CMSG_DATA(cmsg), sizeof(received_pktinfo.first),
                      reinterpret_cast<uint8_t*>(&received_pktinfo.first));
        } else {  // SOL_IPV6
          ASSERT_FALSE(received_pktinfo6.second);
          ASSERT_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(in6_pktinfo)));
          ASSERT_EQ(cmsg->cmsg_type, IPV6_PKTINFO);
          received_pktinfo6.second = true;
          std::copy_n(CMSG_DATA(cmsg), sizeof(received_pktinfo6.first),
                      reinterpret_cast<uint8_t*>(&received_pktinfo6.first));
        }
        cmsg = CMSG_NXTHDR(&msg, cmsg);
      }

      ASSERT_TRUE(received_pktinfo.second);
      EXPECT_EQ(received_pktinfo.first.ipi_ifindex,
                ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()));
      EXPECT_EQ(ntohl(received_pktinfo.first.ipi_spec_dst.s_addr),
                INADDR_LOOPBACK);
      EXPECT_EQ(ntohl(received_pktinfo.first.ipi_addr.s_addr), INADDR_LOOPBACK);

      if (!IsRunningOnGvisor() || IsRunningWithHostinet()) {
        ASSERT_TRUE(received_pktinfo6.second);
        EXPECT_EQ(received_pktinfo6.first.ipi6_ifindex,
                  ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()));
        struct in6_addr expected;
        inet_pton(AF_INET6, "::ffff:127.0.0.1", &expected);
        EXPECT_EQ(memcmp(&received_pktinfo6.first.ipi6_addr, &expected,
                         sizeof(expected)),
                  0);
      } else {
        ASSERT_FALSE(received_pktinfo6.second);
      }

      break;
    }
  }
}

TEST_P(UdpSocketTest, SendPacketLargerThanSendBufOnNonBlockingSocket) {
  constexpr int kSendBufSize = 4096;
  ASSERT_THAT(setsockopt(sock_.get(), SOL_SOCKET, SO_SNDBUF, &kSendBufSize,
                         sizeof(kSendBufSize)),
              SyscallSucceeds());

  // Set sock to non-blocking.
  {
    int opts = 0;
    ASSERT_THAT(opts = fcntl(sock_.get(), F_GETFL), SyscallSucceeds());
    ASSERT_THAT(fcntl(sock_.get(), F_SETFL, opts | O_NONBLOCK),
                SyscallSucceeds());
  }

  {
    sockaddr_storage addr = InetLoopbackAddr();
    ASSERT_NO_ERRNO(BindSocket(sock_.get(), AsSockAddr(&addr)));
  }

  sockaddr_storage addr;
  socklen_t len = sizeof(sockaddr_storage);
  ASSERT_THAT(getsockname(sock_.get(), AsSockAddr(&addr), &len),
              SyscallSucceeds());
  ASSERT_EQ(len, addrlen_);

  // We are allowed to send packets as large as we want as long as there is
  // space in the send buffer, even if the new packet will result in more bytes
  // being used than available in the send buffer.
  char buf[kSendBufSize + 1] = {};
  ASSERT_THAT(
      sendto(sock_.get(), buf, sizeof(buf), 0, AsSockAddr(&addr), sizeof(addr)),
      SyscallSucceedsWithValue(sizeof(buf)));

  // The second write may fail with EAGAIN if the previous send is still
  // in-flight.
  ASSERT_THAT(
      sendto(sock_.get(), buf, sizeof(buf), 0, AsSockAddr(&addr), sizeof(addr)),
      AnyOf(SyscallSucceedsWithValue(sizeof(buf)),
            SyscallFailsWithErrno(EAGAIN)));
}

TEST_P(UdpSocketTest, ReadShutdownOnBoundSocket) {
  ASSERT_NO_ERRNO(BindLoopback());

  // Bind `sock_` to loopback.
  struct sockaddr_storage addr_storage = InetLoopbackAddr();
  struct sockaddr* addr = AsSockAddr(&addr_storage);
  ASSERT_NO_ERRNO(BindSocket(sock_.get(), addr));

  int shut_opts[] = {SHUT_RD, SHUT_WR, SHUT_RDWR};
  for (int shut_opt : shut_opts) {
    EXPECT_THAT(shutdown(sock_.get(), shut_opt),
                SyscallFailsWithErrno(ENOTCONN));
  }
}

TEST_P(UdpSocketTest, ReconnectDoesNotClearReadShutdown) {
  // TODO(gvisor.dev/issue/1202): Reconnecting the UDP socket after shutdown
  // fails on hostinet.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  ASSERT_THAT(shutdown(sock_.get(), SHUT_RD), SyscallSucceeds());

  char received[512] = {};
  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(0));

  EXPECT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  EXPECT_THAT(recv(sock_.get(), received, sizeof(received), 0),
              SyscallSucceedsWithValue(0));
}

TEST_P(UdpSocketTest, ReconnectDoesNotClearWriteShutdown) {
  // TODO(gvisor.dev/issue/1202): Reconnecting the UDP socket after shutdown
  // fails on hostinet.
  SKIP_IF(IsRunningWithHostinet());
  ASSERT_NO_ERRNO(BindLoopback());
  ASSERT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());

  const char buf = 'A';
  ASSERT_THAT(send(sock_.get(), &buf, 1, 0), SyscallSucceeds());

  ASSERT_THAT(shutdown(sock_.get(), SHUT_WR), SyscallSucceeds());
  EXPECT_THAT(send(sock_.get(), &buf, 1, 0), SyscallFailsWithErrno(EPIPE));

  EXPECT_THAT(connect(sock_.get(), bind_addr_, addrlen_), SyscallSucceeds());
  EXPECT_THAT(send(sock_.get(), &buf, 1, 0), SyscallFailsWithErrno(EPIPE));
}

INSTANTIATE_TEST_SUITE_P(AllInetTests, UdpSocketControlMessagesTest,
                         ::testing::Values(AddressFamily::kIpv4,
                                           AddressFamily::kIpv6,
                                           AddressFamily::kDualStack));

TEST(UdpInet6SocketTest, ConnectInet4Sockaddr) {
  // glibc getaddrinfo expects the invariant expressed by this test to be held.
  const sockaddr_in connect_sockaddr = {
      .sin_family = AF_INET, .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  auto sock_ =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  ASSERT_THAT(
      connect(sock_.get(),
              reinterpret_cast<const struct sockaddr*>(&connect_sockaddr),
              sizeof(sockaddr_in)),
      SyscallSucceeds());
  sockaddr_storage sockname;
  socklen_t len = sizeof(sockaddr_storage);
  ASSERT_THAT(getsockname(sock_.get(), AsSockAddr(&sockname), &len),
              SyscallSucceeds());
  ASSERT_EQ(sockname.ss_family, AF_INET6);
  ASSERT_EQ(len, sizeof(sockaddr_in6));
  auto sin6 = reinterpret_cast<struct sockaddr_in6*>(&sockname);
  char addr_buf[INET6_ADDRSTRLEN] = {};
  const char* addr;
  ASSERT_NE(addr = inet_ntop(sockname.ss_family, &sockname, addr_buf,
                             sizeof(addr_buf)),
            nullptr);
  ASSERT_TRUE(IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) << addr;
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
