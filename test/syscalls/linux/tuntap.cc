// Copyright 2019 The gVisor Authors.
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
#include <asm-generic/errno.h>
#include <fcntl.h>
#include <linux/capability.h>
// net/if.h must precede linux/if_arp.h to keep interface declarations
// consistent.
// clang-format off
#include <net/if.h>
#include <linux/if.h>
// clang-format on
#include <linux/errqueue.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <ostream>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest-spi.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/iptables.h"
#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr int kIPLen = 4;

constexpr const char kDevNetTun[] = "/dev/net/tun";
constexpr const char kTapName[] = "tap0";
constexpr const char kTunName[] = "tun0";

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif

#define kTapIPAddr htonl(0x0a000001)     /* Inet 10.0.0.1 */
#define kTapPeerIPAddr htonl(0x0a000002) /* Inet 10.0.0.2 */

constexpr const uint8_t kMacA[ETH_ALEN] = {0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
constexpr const uint8_t kMacB[ETH_ALEN] = {0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB};

PosixErrorOr<std::set<std::string>> DumpLinkNames() {
  ASSIGN_OR_RETURN_ERRNO(auto links, DumpLinks());
  std::set<std::string> names;
  for (const auto& link : links) {
    names.emplace(link.name);
  }
  return names;
}

struct ping_ip_pkt {
  iphdr ip;
  icmphdr icmp;
  char payload[64];
} __attribute__((packed));

ping_ip_pkt CreatePingIPPacket(const in_addr_t srcip, const in_addr_t dstip) {
  ping_ip_pkt pkt = {};

  pkt.ip.ihl = 5;
  pkt.ip.version = 4;
  pkt.ip.tos = 0;
  pkt.ip.tot_len = htons(sizeof(struct iphdr) + sizeof(struct icmphdr) +
                         sizeof(pkt.payload));
  pkt.ip.id = 1;
  pkt.ip.frag_off = 1 << 6;  // Do not fragment
  pkt.ip.ttl = 64;
  pkt.ip.protocol = IPPROTO_ICMP;
  pkt.ip.daddr = dstip;
  pkt.ip.saddr = srcip;
  pkt.ip.check = IPChecksum(pkt.ip);

  pkt.icmp.type = ICMP_ECHO;
  pkt.icmp.code = 0;
  pkt.icmp.checksum = 0;
  pkt.icmp.un.echo.sequence = 1;
  pkt.icmp.un.echo.id = 1;

  strncpy(pkt.payload, "abcd", sizeof(pkt.payload));
  pkt.icmp.checksum = ICMPChecksum(pkt.icmp, pkt.payload, sizeof(pkt.payload));

  return pkt;
}

struct pihdr {
  uint16_t pi_flags;
  uint16_t pi_protocol;
} __attribute__((packed));

struct ping_pkt {
  pihdr pi;
  ethhdr eth;
  ping_ip_pkt ip_pkt;
} __attribute__((packed));

ping_pkt CreatePingPacket(const uint8_t srcmac[ETH_ALEN], const in_addr_t srcip,
                          const uint8_t dstmac[ETH_ALEN],
                          const in_addr_t dstip) {
  ping_pkt pkt = {};

  pkt.pi.pi_protocol = htons(ETH_P_IP);

  memcpy(pkt.eth.h_dest, dstmac, sizeof(pkt.eth.h_dest));
  memcpy(pkt.eth.h_source, srcmac, sizeof(pkt.eth.h_source));
  pkt.eth.h_proto = htons(ETH_P_IP);

  pkt.ip_pkt = CreatePingIPPacket(srcip, dstip);

  return pkt;
}

struct arp_pkt {
  pihdr pi;
  struct ethhdr eth;
  struct arphdr arp;
  uint8_t arp_sha[ETH_ALEN];
  uint8_t arp_spa[kIPLen];
  uint8_t arp_tha[ETH_ALEN];
  uint8_t arp_tpa[kIPLen];
} __attribute__((packed));

std::string CreateArpPacket(const uint8_t srcmac[ETH_ALEN],
                            const in_addr_t srcip,
                            const uint8_t dstmac[ETH_ALEN],
                            const in_addr_t dstip) {
  std::string buffer;
  buffer.resize(sizeof(arp_pkt));

  arp_pkt* pkt = reinterpret_cast<arp_pkt*>(&buffer[0]);
  {
    pkt->pi.pi_protocol = htons(ETH_P_ARP);

    memcpy(pkt->eth.h_dest, kMacA, sizeof(pkt->eth.h_dest));
    memcpy(pkt->eth.h_source, kMacB, sizeof(pkt->eth.h_source));
    pkt->eth.h_proto = htons(ETH_P_ARP);

    pkt->arp.ar_hrd = htons(ARPHRD_ETHER);
    pkt->arp.ar_pro = htons(ETH_P_IP);
    pkt->arp.ar_hln = ETH_ALEN;
    pkt->arp.ar_pln = kIPLen;
    pkt->arp.ar_op = htons(ARPOP_REPLY);

    memcpy(pkt->arp_sha, srcmac, sizeof(pkt->arp_sha));
    memcpy(pkt->arp_spa, &srcip, sizeof(pkt->arp_spa));
    memcpy(pkt->arp_tha, dstmac, sizeof(pkt->arp_tha));
    memcpy(pkt->arp_tpa, &dstip, sizeof(pkt->arp_tpa));
  }
  return buffer;
}

struct neighbor_advert_pkt {
  pihdr pi;
  struct ethhdr eth;
  struct ip6_hdr ip6;
  struct icmp6_hdr icmp6;
  struct in6_addr target;
  uint8_t option_type;
  uint8_t option_len;
  uint8_t target_mac[ETH_ALEN];
} __attribute__((packed));

uint16_t ICMPv6Checksum(const struct in6_addr& src, const struct in6_addr& dst,
                        const void* data, size_t len) {
  uint32_t sum = 0;
  auto add = [&sum](const void* bytes, size_t size) {
    const auto* p = static_cast<const uint8_t*>(bytes);
    for (size_t i = 0; i < size; i += 2) {
      sum += static_cast<uint16_t>(p[i]) << 8;
      if (i + 1 < size) {
        sum += p[i + 1];
      }
    }
  };
  add(&src, sizeof(src));
  add(&dst, sizeof(dst));
  const uint32_t payload_len = htonl(len);
  add(&payload_len, sizeof(payload_len));
  const uint8_t next_header[] = {0, 0, 0, IPPROTO_ICMPV6};
  add(next_header, sizeof(next_header));
  add(data, len);
  while (sum >> 16 != 0) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return htons(~sum);
}

std::string CreateNeighborAdvertisement(const struct in6_addr& src,
                                        const struct in6_addr& dst) {
  neighbor_advert_pkt pkt = {};
  pkt.pi.pi_protocol = htons(ETH_P_IPV6);
  memcpy(pkt.eth.h_dest, kMacA, sizeof(pkt.eth.h_dest));
  memcpy(pkt.eth.h_source, kMacB, sizeof(pkt.eth.h_source));
  pkt.eth.h_proto = htons(ETH_P_IPV6);
  pkt.ip6.ip6_vfc = 0x60;
  pkt.ip6.ip6_plen =
      htons(sizeof(pkt) - sizeof(pkt.pi) - sizeof(pkt.eth) - sizeof(pkt.ip6));
  pkt.ip6.ip6_nxt = IPPROTO_ICMPV6;
  pkt.ip6.ip6_hlim = 255;
  pkt.ip6.ip6_src = src;
  pkt.ip6.ip6_dst = dst;
  pkt.icmp6.icmp6_type = ND_NEIGHBOR_ADVERT;
  pkt.icmp6.icmp6_data32[0] = htonl(ND_NA_FLAG_OVERRIDE);
  pkt.target = src;
  pkt.option_type = 2;
  pkt.option_len = 1;
  memcpy(pkt.target_mac, kMacB, sizeof(pkt.target_mac));
  pkt.icmp6.icmp6_cksum = ICMPv6Checksum(
      src, dst, &pkt.icmp6,
      sizeof(pkt) - sizeof(pkt.pi) - sizeof(pkt.eth) - sizeof(pkt.ip6));
  return std::string(reinterpret_cast<const char*>(&pkt), sizeof(pkt));
}

}  // namespace

TEST(TuntapStaticTest, NetTunExists) {
  struct stat statbuf;
  ASSERT_THAT(stat(kDevNetTun, &statbuf), SyscallSucceeds());
  // Check that it's a character device with rw-rw-rw- permissions.
  EXPECT_EQ(statbuf.st_mode, S_IFCHR | 0666);
}

class TuntapTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const bool have_net_admin_cap =
        ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN));

    if (have_net_admin_cap && !IsRunningOnGvisor()) {
      // gVisor always creates enabled/up'd interfaces, while Linux does not (as
      // observed in b/110961832). Some of the tests require the Linux stack to
      // notify the socket of any link-address-resolution failures. Those
      // notifications do not seem to show up when the loopback interface in the
      // namespace is down.
      auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName("lo"));
      ASSERT_NO_ERRNO(LinkChangeFlags(link.index, IFF_UP, IFF_UP));
    }
  }
};

struct MTUParams {
  bool tap;
  uint16_t request;
};

class TuntapMTUTest : public TuntapTest,
                      public ::testing::WithParamInterface<MTUParams> {};

TEST_P(TuntapMTUTest, ChangeMTULimits) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto param = GetParam();
  FileDescriptor tun = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
  struct ifreq ifr = {};
  ifr.ifr_flags = param.tap ? IFF_TAP : IFF_TUN;
  strncpy(ifr.ifr_name, param.tap ? kTapName : kTunName, IFNAMSIZ);
  ASSERT_THAT(ioctl(tun.get(), TUNSETIFF, &ifr), SyscallSucceeds());
  auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(ifr.ifr_name));
  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  struct {
    struct nlmsghdr hdr;
    struct ifinfomsg ifm;
    struct rtattr attr;
    uint32_t mtu;
  } req = {};
  req.hdr.nlmsg_len = sizeof(req);
  req.hdr.nlmsg_type = param.request;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = 1;
  req.ifm.ifi_family = AF_UNSPEC;
  req.ifm.ifi_index = link.index;
  req.attr.rta_type = IFLA_MTU;
  req.attr.rta_len = RTA_LENGTH(sizeof(req.mtu));

  const uint32_t max_mtu = param.tap ? 65521 : 65535;
  for (const auto& test : {std::pair<uint32_t, int>{68, 0},
                           {67, EINVAL},
                           {max_mtu, 0},
                           {max_mtu + 1, EINVAL},
                           {UINT32_MAX, EINVAL}}) {
    SCOPED_TRACE(test.first);
    req.mtu = test.first;
    const auto result =
        NetlinkRequestAckOrError(fd, req.hdr.nlmsg_seq, &req, sizeof(req));
    EXPECT_EQ(result.errno_value(), test.second) << result;
    if (test.second == 0) {
      link.mtu = test.first;
    }
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(link.name)).mtu,
              link.mtu);
  }
}

INSTANTIATE_TEST_SUITE_P(Netlink, TuntapMTUTest,
                         ::testing::Values(MTUParams{false, RTM_NEWLINK},
                                           MTUParams{false, RTM_SETLINK},
                                           MTUParams{true, RTM_NEWLINK},
                                           MTUParams{true, RTM_SETLINK}));

TEST_F(TuntapTest, CreateInterfaceNoCap) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  AutoCapability cap(CAP_NET_ADMIN, false);

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  struct ifreq ifr = {};
  ifr.ifr_flags = IFF_TAP;
  strncpy(ifr.ifr_name, kTapName, IFNAMSIZ);

  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr), SyscallFailsWithErrno(EPERM));
}

TEST_F(TuntapTest, CreateInterfaceNoCapCantCheatWithUnshare) {
  AutoCapability cap(CAP_NET_ADMIN, /*has_cap=*/false);

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
  int fd_raw = fd.get();
  struct ifreq ifr = {};
  ifr.ifr_flags |= IFF_TUN;
  strncpy(ifr.ifr_name, kTunName, IFNAMSIZ);

  // Fork to avoid changing the user namespace of the original test process.
  EXPECT_THAT(
      InForkedProcess([&] {
        // Fails with EPERM because we don't have CAP_NET_ADMIN.
        TEST_CHECK_ERRNO(syscall(SYS_ioctl, fd_raw, TUNSETIFF, &ifr), EPERM);

        // Enter a new user namespace in which we'd have all caps.
        TEST_PCHECK(syscall(SYS_unshare, CLONE_NEWUSER) == 0);
        // Still fails with EPERM because we still don't have CAP_NET_ADMIN in
        // the owning namespace of the netns, even if we do in the new userns.
        TEST_CHECK_ERRNO(syscall(SYS_ioctl, fd_raw, TUNSETIFF, &ifr), EPERM);
        _exit(0);
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(TuntapTest, CreateFixedNameInterface) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  struct ifreq ifr_set;
  memset(&ifr_set, 0, sizeof(ifr_set));
  ifr_set.ifr_flags = IFF_TAP;
  strncpy(ifr_set.ifr_name, kTapName, IFNAMSIZ);
  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr_set),
              SyscallSucceedsWithValue(0));

  struct ifreq ifr_get;
  memset(&ifr_get, 0, sizeof(ifr_get));
  EXPECT_THAT(ioctl(fd.get(), TUNGETIFF, &ifr_get),
              SyscallSucceedsWithValue(0));

  struct ifreq ifr_expect = ifr_set;
  // See __tun_chr_ioctl() in net/drivers/tun.c.
  ifr_expect.ifr_flags |= IFF_NOFILTER;

  EXPECT_THAT(DumpLinkNames(),
              IsPosixErrorOkAndHolds(::testing::Contains(kTapName)));
  EXPECT_THAT(memcmp(&ifr_expect, &ifr_get, sizeof(ifr_get)), ::testing::Eq(0));
}

TEST_F(TuntapTest, CreateWithExclFlag) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  struct ifreq ifr_set;
  memset(&ifr_set, 0, sizeof(ifr_set));
  ifr_set.ifr_flags = (unsigned)IFF_TAP | IFF_TUN_EXCL;
  strncpy(ifr_set.ifr_name, kTapName, IFNAMSIZ);
  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr_set),
              SyscallSucceedsWithValue(0));

  struct ifreq ifr_get;
  memset(&ifr_get, 0, sizeof(ifr_get));
  EXPECT_THAT(ioctl(fd.get(), TUNGETIFF, &ifr_get),
              SyscallSucceedsWithValue(0));

  struct ifreq ifr_expect = ifr_set;
  // See __tun_chr_ioctl() in net/drivers/tun.c.
  ifr_expect.ifr_flags |= IFF_NOFILTER;

  EXPECT_THAT(DumpLinkNames(),
              IsPosixErrorOkAndHolds(::testing::Contains(kTapName)));
  EXPECT_THAT(memcmp(&ifr_expect, &ifr_get, sizeof(ifr_get)), ::testing::Eq(0));

  FileDescriptor fd2 = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  memset(&ifr_set, 0, sizeof(ifr_set));
  ifr_set.ifr_flags = (unsigned)IFF_TAP | IFF_TUN_EXCL;
  strncpy(ifr_set.ifr_name, kTapName, IFNAMSIZ);
  EXPECT_THAT(ioctl(fd2.get(), TUNSETIFF, &ifr_set),
              SyscallFailsWithErrno(EEXIST));
}

TEST_F(TuntapTest, CreateInterface) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  struct ifreq ifr = {};
  ifr.ifr_flags = IFF_TAP;
  // Empty ifr.ifr_name. Let kernel assign.

  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr), SyscallSucceedsWithValue(0));

  struct ifreq ifr_get = {};
  EXPECT_THAT(ioctl(fd.get(), TUNGETIFF, &ifr_get),
              SyscallSucceedsWithValue(0));

  std::string ifname = ifr_get.ifr_name;
  EXPECT_THAT(ifname, ::testing::StartsWith("tap"));
  EXPECT_THAT(DumpLinkNames(),
              IsPosixErrorOkAndHolds(::testing::Contains(ifname)));
  auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(ifname));
  EXPECT_EQ(link.flags & IFF_MULTICAST, IFF_MULTICAST);
  fd.reset();
  EXPECT_THAT(GetLinkByName(ifname), PosixErrorIs(ENOENT));
}

TEST_F(TuntapTest, CreatePersistentInterface) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  struct ifreq ifr = {};
  ifr.ifr_flags = IFF_TAP;
  // Empty ifr.ifr_name. Let kernel assign.

  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr), SyscallSucceedsWithValue(0));
  EXPECT_THAT(ioctl(fd.get(), TUNSETPERSIST, 1), SyscallSucceedsWithValue(0));

  struct ifreq ifr_get = {};
  EXPECT_THAT(ioctl(fd.get(), TUNGETIFF, &ifr_get),
              SyscallSucceedsWithValue(0));

  std::string ifname = ifr_get.ifr_name;
  EXPECT_THAT(ifname, ::testing::StartsWith("tap"));
  EXPECT_THAT(DumpLinkNames(),
              IsPosixErrorOkAndHolds(::testing::Contains(ifname)));
  fd.reset();
  EXPECT_THAT(DumpLinkNames(),
              IsPosixErrorOkAndHolds(::testing::Contains(ifname)));

  fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
  {
    struct ifreq ifr = {};
    ifr.ifr_flags = IFF_TAP;
    strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ);

    EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr), SyscallSucceedsWithValue(0));
  }
  EXPECT_THAT(ioctl(fd.get(), TUNSETPERSIST, 0), SyscallSucceedsWithValue(0));
  fd.reset();
  EXPECT_THAT(GetLinkByName(ifname), PosixErrorIs(ENOENT));
}

TEST_F(TuntapTest, SetPersistAfterLinkDeletion) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const FileDescriptor tun =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
  struct ifreq ifr = {};
  ifr.ifr_flags = IFF_TUN;
  ASSERT_THAT(ioctl(tun.get(), TUNSETIFF, &ifr), SyscallSucceeds());
  ASSERT_THAT(ioctl(tun.get(), TUNGETIFF, &ifr), SyscallSucceeds());
  const auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(ifr.ifr_name));
  const FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct {
    struct nlmsghdr hdr;
    struct ifinfomsg msg;
  } req = {};
  req.hdr.nlmsg_len = sizeof(req);
  req.hdr.nlmsg_type = RTM_DELLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = 1;
  req.msg.ifi_family = AF_UNSPEC;
  req.msg.ifi_index = link.index;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, req.hdr.nlmsg_seq, &req, sizeof(req)));

  EXPECT_THAT(ioctl(tun.get(), TUNSETPERSIST, 1),
              SyscallFailsWithErrno(EBADFD));
  EXPECT_THAT(ioctl(tun.get(), TUNSETPERSIST, 0),
              SyscallFailsWithErrno(EBADFD));
}

TEST_F(TuntapTest, InvalidReadWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  char buf[128] = {};
  EXPECT_THAT(read(fd.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EBADFD));
  EXPECT_THAT(write(fd.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EBADFD));
}

TEST_F(TuntapTest, ZeroWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
  struct ifreq ifr_set = {};
  ifr_set.ifr_flags = IFF_TUN | IFF_NO_PI;
  strncpy(ifr_set.ifr_name, kTunName, IFNAMSIZ);
  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr_set), SyscallSucceeds());
  EXPECT_THAT(write(fd.get(), nullptr, 0), SyscallFailsWithErrno(EINVAL));
}

TEST_F(TuntapTest, WriteToDownDevice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // FIXME(b/110961832): gVisor always creates enabled/up'd interfaces.
  SKIP_IF(IsRunningOnGvisor());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  // Device created should be down by default.
  struct ifreq ifr = {};
  ifr.ifr_flags = IFF_TAP;
  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr), SyscallSucceedsWithValue(0));

  char buf[128] = {};
  EXPECT_THAT(write(fd.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EIO));
}

struct TunTapInterface {
  FileDescriptor fd;
  Link link;
};

PosixErrorOr<TunTapInterface> OpenAndAttachTunTap(const std::string& dev_name,
                                                  const in_addr_t dev_addr,
                                                  bool tap, bool no_pi) {
  // Interface creation.
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor fd, Open(kDevNetTun, O_RDWR));

  struct ifreq ifr_set = {};
  if (tap) {
    ifr_set.ifr_flags |= IFF_TAP;
  } else {
    ifr_set.ifr_flags |= IFF_TUN;
  }
  if (no_pi) {
    ifr_set.ifr_flags |= IFF_NO_PI;
  }
  strncpy(ifr_set.ifr_name, dev_name.c_str(), IFNAMSIZ);
  if (ioctl(fd.get(), TUNSETIFF, &ifr_set) < 0) {
    return PosixError(errno);
  }

  ASSIGN_OR_RETURN_ERRNO(auto link, GetLinkByName(dev_name));

  ASSIGN_OR_RETURN_ERRNO(auto nlsk, NetlinkBoundSocket(NETLINK_ROUTE));
  const struct in_addr dev_ipv4_addr = {.s_addr = dev_addr};
  // Interface setup.
  EXPECT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET, /*prefixlen=*/24,
                                   &dev_ipv4_addr, sizeof(dev_ipv4_addr)));

  if (!IsRunningOnGvisor()) {
    // FIXME(b/110961832): gVisor doesn't support setting MAC address on
    // interfaces yet.
    if (tap) {
      RETURN_IF_ERRNO(LinkSetMacAddr(link.index, kMacA, sizeof(kMacA)));
    }

    // FIXME(b/110961832): gVisor always creates enabled/up'd interfaces.
    RETURN_IF_ERRNO(LinkChangeFlags(link.index, IFF_UP, IFF_UP));
  }

  return TunTapInterface{.fd = std::move(fd), .link = std::move(link)};
}

// This test sets up a TAP device and pings kernel by sending ICMP echo request.
//
// It works as the following:
// * Open /dev/net/tun, and create kTapName interface.
// * Use rtnetlink to do initial setup of the interface:
//   * Assign IP address 10.0.0.1/24 to kernel.
//   * MAC address: kMacA
//   * Bring up the interface.
// * Send an ICMP echo request (ping) packet from 10.0.0.2 (kMacB) to kernel.
// * Loop to receive packets from TAP device/fd:
//   * If packet is an ICMP echo reply, it stops and passes the test.
//   * If packet is an ARP request, it responds with canned reply and resends
//   the
//     ICMP request packet.
TEST_F(TuntapTest, PingKernel) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  ping_pkt ping_req =
      CreatePingPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::string arp_rep =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);

  // Send ping, this would trigger an ARP request on Linux.
  EXPECT_THAT(write(fd.get(), &ping_req, sizeof(ping_req)),
              SyscallSucceedsWithValue(sizeof(ping_req)));

  // Receive loop to process inbound packets.
  struct inpkt {
    union {
      pihdr pi;
      ping_pkt ping;
      arp_pkt arp;
    };
  };
  while (1) {
    inpkt r = {};
    size_t n;
    EXPECT_THAT(n = read(fd.get(), &r, sizeof(r)), SyscallSucceeds());

    if (n < sizeof(pihdr)) {
      std::cerr << "Ignored packet, protocol: " << r.pi.pi_protocol
                << " len: " << n << std::endl;
      continue;
    }

    // Process ARP packet.
    if (n >= sizeof(arp_pkt) && r.pi.pi_protocol == htons(ETH_P_ARP)) {
      // Respond with canned ARP reply.
      EXPECT_THAT(write(fd.get(), arp_rep.data(), arp_rep.size()),
                  SyscallSucceedsWithValue(arp_rep.size()));
      // First ping request might have been dropped due to mac address not in
      // ARP cache. Send it again.
      EXPECT_THAT(write(fd.get(), &ping_req, sizeof(ping_req)),
                  SyscallSucceedsWithValue(sizeof(ping_req)));
    }

    // Process ping response packet.
    if (n >= sizeof(ping_pkt) && r.pi.pi_protocol == ping_req.pi.pi_protocol &&
        r.ping.ip_pkt.ip.protocol == ping_req.ip_pkt.ip.protocol &&
        !memcmp(&r.ping.ip_pkt.ip.saddr, &ping_req.ip_pkt.ip.daddr, kIPLen) &&
        !memcmp(&r.ping.ip_pkt.ip.daddr, &ping_req.ip_pkt.ip.saddr, kIPLen) &&
        r.ping.ip_pkt.icmp.type == 0 && r.ping.ip_pkt.icmp.code == 0) {
      // Ends and passes the test.
      break;
    }
  }
}

TEST_F(TuntapTest, LargeWritesFailWithEMSGSIZE) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  ping_pkt ping_req =
      CreatePingPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  [[maybe_unused]] std::string arp_rep =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);

  constexpr int kBufSize = 4096;
  std::vector<char> buf(kBufSize);
  struct iovec iov[2] = {
      {
          .iov_base = &ping_req,
          .iov_len = sizeof(ping_req),
      },
      {
          .iov_base = buf.data(),
          .iov_len = kBufSize,
      },
  };

  // A packet is large than MTU which is 1500 by default..
  EXPECT_THAT(writev(fd.get(), iov, 2), SyscallFailsWithErrno(EMSGSIZE));
}

TEST_F(TuntapTest, SendUdpTriggersArpResolution) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  // Send a UDP packet to remote.
  int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
  ASSERT_THAT(sock, SyscallSucceeds());

  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(sendto(sock, "hello", 5, 0, AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());

  struct inpkt {
    union {
      pihdr pi;
      arp_pkt arp;
    };
  };
  while (1) {
    inpkt r = {};
    size_t n;
    EXPECT_THAT(n = read(fd.get(), &r, sizeof(r)), SyscallSucceeds());

    if (n < sizeof(pihdr)) {
      std::cerr << "Ignored packet, protocol: " << r.pi.pi_protocol
                << " len: " << n << std::endl;
      continue;
    }

    if (n >= sizeof(arp_pkt) && r.pi.pi_protocol == htons(ETH_P_ARP)) {
      break;
    }
  }
}

PosixError SetLinkMTU(const FileDescriptor& nlsk, int index, uint32_t mtu) {
  struct {
    struct nlmsghdr hdr;
    struct ifinfomsg ifm;
    struct rtattr attr;
    uint32_t mtu;
  } req = {};
  req.hdr.nlmsg_len = sizeof(req);
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = 1;
  req.ifm.ifi_family = AF_UNSPEC;
  req.ifm.ifi_index = index;
  req.attr.rta_type = IFLA_MTU;
  req.attr.rta_len = RTA_LENGTH(sizeof(req.mtu));
  req.mtu = mtu;
  return NetlinkRequestAckOrError(nlsk, req.hdr.nlmsg_seq, &req, sizeof(req));
}

PosixError AddHostRouteWithMTU(const FileDescriptor& nlsk, int index,
                               in_addr_t destination, uint32_t mtu) {
  struct {
    struct nlmsghdr hdr;
    struct rtmsg route;
    struct rtattr oif;
    int index;
    struct rtattr dst;
    in_addr_t destination;
    struct rtattr metrics;
    struct rtattr mtu_attr;
    uint32_t mtu;
  } req = {};
  req.hdr.nlmsg_len = sizeof(req);
  req.hdr.nlmsg_type = RTM_NEWROUTE;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  req.hdr.nlmsg_seq = 1;
  req.route.rtm_family = AF_INET;
  req.route.rtm_dst_len = 32;
  req.route.rtm_type = RTN_UNICAST;
  req.oif.rta_type = RTA_OIF;
  req.oif.rta_len = RTA_LENGTH(sizeof(req.index));
  req.index = index;
  req.dst.rta_type = RTA_DST;
  req.dst.rta_len = RTA_LENGTH(sizeof(req.destination));
  req.destination = destination;
  req.metrics.rta_type = RTA_METRICS;
  req.metrics.rta_len = RTA_LENGTH(RTA_LENGTH(sizeof(req.mtu)));
  req.mtu_attr.rta_type = RTAX_MTU;
  req.mtu_attr.rta_len = RTA_LENGTH(sizeof(req.mtu));
  req.mtu = mtu;
  return NetlinkRequestAckOrError(nlsk, req.hdr.nlmsg_seq, &req, sizeof(req));
}

PosixError AddHostRoute6WithMTU(const FileDescriptor& nlsk, int index,
                                const struct in6_addr& destination,
                                uint32_t mtu) {
  struct {
    struct nlmsghdr hdr;
    struct rtmsg route;
    struct rtattr oif;
    int index;
    struct rtattr dst;
    struct in6_addr destination;
    struct rtattr metrics;
    struct rtattr mtu_attr;
    uint32_t mtu;
  } req = {};
  req.hdr.nlmsg_len = sizeof(req);
  req.hdr.nlmsg_type = RTM_NEWROUTE;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  req.hdr.nlmsg_seq = 1;
  req.route.rtm_family = AF_INET6;
  req.route.rtm_dst_len = 128;
  req.route.rtm_type = RTN_UNICAST;
  req.oif.rta_type = RTA_OIF;
  req.oif.rta_len = RTA_LENGTH(sizeof(req.index));
  req.index = index;
  req.dst.rta_type = RTA_DST;
  req.dst.rta_len = RTA_LENGTH(sizeof(req.destination));
  req.destination = destination;
  req.metrics.rta_type = RTA_METRICS;
  req.metrics.rta_len = RTA_LENGTH(RTA_LENGTH(sizeof(req.mtu)));
  req.mtu_attr.rta_type = RTAX_MTU;
  req.mtu_attr.rta_len = RTA_LENGTH(sizeof(req.mtu));
  req.mtu = mtu;
  return NetlinkRequestAckOrError(nlsk, req.hdr.nlmsg_seq, &req, sizeof(req));
}

struct RouteMetric {
  uint16_t type;
  std::vector<char> value;
};

RouteMetric IntegerRouteMetric(uint16_t type, uint32_t value) {
  RouteMetric metric = {.type = type,
                        .value = std::vector<char>(sizeof(value))};
  memcpy(metric.value.data(), &value, sizeof(value));
  return metric;
}

std::vector<char> MakeRouteRequest(int index, int family,
                                   const void* destination,
                                   const std::vector<RouteMetric>* metrics) {
  std::vector<char> request(NLMSG_SPACE(sizeof(rtmsg)) + 512, 0);
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  hdr->nlmsg_type = RTM_NEWROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  hdr->nlmsg_seq = 1;
  auto* route = reinterpret_cast<struct rtmsg*>(NLMSG_DATA(hdr));
  route->rtm_family = family;
  route->rtm_dst_len = family == AF_INET ? 32 : 128;
  route->rtm_type = RTN_UNICAST;
  hdr->nlmsg_len = NLMSG_LENGTH(sizeof(*route));
  auto append_attr = [&](uint16_t type, const void* data, size_t size) {
    const size_t offset = NLMSG_ALIGN(hdr->nlmsg_len);
    auto* attr = reinterpret_cast<struct rtattr*>(request.data() + offset);
    attr->rta_type = type;
    attr->rta_len = RTA_LENGTH(size);
    memcpy(RTA_DATA(attr), data, size);
    hdr->nlmsg_len = offset + RTA_ALIGN(attr->rta_len);
  };
  append_attr(RTA_OIF, &index, sizeof(index));
  const size_t destination_size =
      family == AF_INET ? sizeof(in_addr) : sizeof(in6_addr);
  append_attr(RTA_DST, destination, destination_size);
  if (metrics != nullptr) {
    std::vector<char> nested(512, 0);
    size_t nested_size = 0;
    for (const auto& metric : *metrics) {
      auto* attr =
          reinterpret_cast<struct rtattr*>(nested.data() + nested_size);
      attr->rta_type = metric.type;
      attr->rta_len = RTA_LENGTH(metric.value.size());
      if (!metric.value.empty()) {
        memcpy(RTA_DATA(attr), metric.value.data(), metric.value.size());
      }
      nested_size += RTA_ALIGN(attr->rta_len);
    }
    append_attr(RTA_METRICS, nested.data(), nested_size);
  }
  request.resize(hdr->nlmsg_len);
  return request;
}

std::vector<char> MakeRouteWithMetrics(
    int index, int family, const void* destination,
    const std::vector<RouteMetric>& metrics) {
  return MakeRouteRequest(index, family, destination, &metrics);
}

std::vector<char> MakeRouteWithoutMetrics(int index, int family,
                                          const void* destination) {
  return MakeRouteRequest(index, family, destination, nullptr);
}

void SetRouteMetricFlagsForTest(std::vector<char>& request,
                                uint16_t outer_flags, uint16_t inner_flags) {
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  auto* route = reinterpret_cast<struct rtmsg*>(NLMSG_DATA(hdr));
  int len = RTM_PAYLOAD(hdr);
  for (struct rtattr* attr = RTM_RTA(route); RTA_OK(attr, len);
       attr = RTA_NEXT(attr, len)) {
    if ((attr->rta_type & NLA_TYPE_MASK) != RTA_METRICS) {
      continue;
    }
    attr->rta_type |= outer_flags;
    int nested_len = RTA_PAYLOAD(attr);
    auto* nested = reinterpret_cast<struct rtattr*>(RTA_DATA(attr));
    if (RTA_OK(nested, nested_len)) {
      nested->rta_type |= inner_flags;
    }
  }
}

void SetRouteDeleteRequestForTest(std::vector<char>& request, uint32_t seq) {
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  hdr->nlmsg_type = RTM_DELROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  hdr->nlmsg_seq = seq;
}

void AppendRouteAttribute(std::vector<char>& request, uint16_t type,
                          const void* data, size_t size) {
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  const size_t offset = NLMSG_ALIGN(hdr->nlmsg_len);
  request.resize(offset + RTA_ALIGN(RTA_LENGTH(size)));
  auto* attr = reinterpret_cast<struct rtattr*>(request.data() + offset);
  attr->rta_type = type;
  attr->rta_len = RTA_LENGTH(size);
  memcpy(RTA_DATA(attr), data, size);
  hdr->nlmsg_len = request.size();
}

void AppendRouteMetricsForTest(std::vector<char>& request,
                               const RouteMetric& metric) {
  std::vector<char> nested(RTA_ALIGN(RTA_LENGTH(metric.value.size())), 0);
  auto* attr = reinterpret_cast<struct rtattr*>(nested.data());
  attr->rta_type = metric.type;
  attr->rta_len = RTA_LENGTH(metric.value.size());
  memcpy(RTA_DATA(attr), metric.value.data(), metric.value.size());
  AppendRouteAttribute(request, RTA_METRICS, nested.data(), nested.size());
}

void ReplaceRouteWithMetrics(const FileDescriptor& nlsk, uint32_t seq,
                             std::vector<char>& request) {
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  hdr->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  hdr->nlmsg_seq = seq;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, seq, request.data(), request.size()));
}

void ExpectRouteNotFound(const FileDescriptor& nlsk, int index, int family,
                         const void* destination) {
  std::vector<char> lookup(NLMSG_SPACE(sizeof(struct rtmsg)), 0);
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(lookup.data());
  hdr->nlmsg_len = lookup.size();
  hdr->nlmsg_type = RTM_GETROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  hdr->nlmsg_seq = 100;
  auto* request_route = reinterpret_cast<struct rtmsg*>(NLMSG_DATA(hdr));
  request_route->rtm_family = family;
  const size_t destination_size =
      family == AF_INET ? sizeof(in_addr) : sizeof(in6_addr);
  bool found = false;
  ASSERT_NO_ERRNO(NetlinkRequestResponse(
      nlsk, lookup.data(), lookup.size(),
      [&](const struct nlmsghdr* hdr) {
        if (hdr->nlmsg_type != RTM_NEWROUTE) {
          return;
        }
        ASSERT_GE(hdr->nlmsg_len, NLMSG_SPACE(sizeof(struct rtmsg)));
        const auto* route =
            reinterpret_cast<const struct rtmsg*>(NLMSG_DATA(hdr));
        int len = RTM_PAYLOAD(hdr);
        for (struct rtattr* attr = RTM_RTA(route); RTA_OK(attr, len);
             attr = RTA_NEXT(attr, len)) {
          if (attr->rta_type == RTA_DST &&
              RTA_PAYLOAD(attr) == destination_size &&
              memcmp(RTA_DATA(attr), destination, destination_size) == 0) {
            found = true;
          }
        }
      },
      false));
  EXPECT_FALSE(found) << "destination remains in the route table dump";
}

void ExpectRouteMetric(const struct nlmsghdr* hdr, uint16_t metric_type,
                       uint32_t want) {
  ASSERT_GE(hdr->nlmsg_len, NLMSG_SPACE(sizeof(struct rtmsg)));
  const auto* route = reinterpret_cast<const struct rtmsg*>(NLMSG_DATA(hdr));
  int len = RTM_PAYLOAD(hdr);
  bool found = false;
  for (struct rtattr* attr = RTM_RTA(route); RTA_OK(attr, len);
       attr = RTA_NEXT(attr, len)) {
    if (attr->rta_type != RTA_METRICS) {
      continue;
    }
    int nested_len = RTA_PAYLOAD(attr);
    for (struct rtattr* nested =
             reinterpret_cast<struct rtattr*>(RTA_DATA(attr));
         RTA_OK(nested, nested_len); nested = RTA_NEXT(nested, nested_len)) {
      if (nested->rta_type != metric_type) {
        continue;
      }
      ASSERT_EQ(RTA_PAYLOAD(nested), sizeof(want));
      uint32_t got;
      memcpy(&got, RTA_DATA(nested), sizeof(got));
      EXPECT_EQ(got, want);
      found = true;
    }
  }
  EXPECT_TRUE(found) << "route metric " << metric_type << " missing";
}

void ExpectRouteMetricAbsent(const struct nlmsghdr* hdr, uint16_t metric_type) {
  if (hdr->nlmsg_type == NLMSG_ERROR) {
    ADD_FAILURE() << "route lookup failed after metric deletion";
    return;
  }
  ASSERT_GE(hdr->nlmsg_len, NLMSG_SPACE(sizeof(struct rtmsg)));
  const auto* route = reinterpret_cast<const struct rtmsg*>(NLMSG_DATA(hdr));
  int len = RTM_PAYLOAD(hdr);
  for (struct rtattr* attr = RTM_RTA(route); RTA_OK(attr, len);
       attr = RTA_NEXT(attr, len)) {
    if (attr->rta_type != RTA_METRICS) {
      continue;
    }
    int nested_len = RTA_PAYLOAD(attr);
    for (struct rtattr* nested =
             reinterpret_cast<struct rtattr*>(RTA_DATA(attr));
         RTA_OK(nested, nested_len); nested = RTA_NEXT(nested, nested_len)) {
      if (nested->rta_type == metric_type) {
        ADD_FAILURE() << "route metric " << metric_type
                      << " remains after deletion";
      }
    }
  }
}

void ExpectRouteMetricAbsentForTest(const FileDescriptor& nlsk, int index,
                                    in_addr_t destination, uint16_t metric_type,
                                    uint32_t seq) {
  auto lookup = MakeRouteWithoutMetrics(index, AF_INET, &destination);
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(lookup.data());
  hdr->nlmsg_type = RTM_GETROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST;
  hdr->nlmsg_seq = seq;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      nlsk, lookup.data(), lookup.size(), [&](const struct nlmsghdr* hdr) {
        ExpectRouteMetricAbsent(hdr, metric_type);
      }));
}

void ExpectRouteMTU(const struct nlmsghdr* hdr, uint32_t want) {
  ExpectRouteMetric(hdr, RTAX_MTU, want);
}

void ExpectRouteResponseMetrics(const struct nlmsghdr* hdr,
                                const std::vector<RouteMetric>& metrics) {
  if (hdr->nlmsg_type == NLMSG_ERROR) {
    ASSERT_GE(hdr->nlmsg_len, sizeof(*hdr) + sizeof(struct nlmsgerr));
    const auto* msg = reinterpret_cast<const struct nlmsgerr*>(NLMSG_DATA(hdr));
    ADD_FAILURE() << "route lookup error " << -msg->error;
    return;
  }
  for (const auto& metric : metrics) {
    uint32_t want;
    ASSERT_EQ(metric.value.size(), sizeof(want));
    memcpy(&want, metric.value.data(), sizeof(want));
    ExpectRouteMetric(hdr, metric.type, want);
  }
}

std::vector<char> ReadRouteNotification(const FileDescriptor& fd) {
  struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
  const int poll_result = RetryEINTR(poll)(&pfd, 1, 1000);
  if (poll_result != 1 || pfd.revents != POLLIN) {
    return {};
  }
  std::vector<char> message(4096);
  const ssize_t n =
      RetryEINTR(recv)(fd.get(), message.data(), message.size(), 0);
  EXPECT_THAT(n, SyscallSucceeds());
  if (n < 0) {
    return {};
  }
  message.resize(n);
  return message;
}

void ExpectRouteNotificationType(const std::vector<char>& notification,
                                 uint16_t type) {
  ASSERT_FALSE(notification.empty());
  ASSERT_GE(notification.size(), sizeof(struct nlmsghdr));
  const auto* hdr =
      reinterpret_cast<const struct nlmsghdr*>(notification.data());
  EXPECT_EQ(hdr->nlmsg_type, type);
}

void AddRouteForDeleteTest(const FileDescriptor& nlsk,
                           const FileDescriptor& route_fd,
                           std::vector<char>& request, uint32_t seq) {
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  hdr->nlmsg_seq = seq;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, seq, request.data(), request.size()));
  ExpectRouteNotificationType(ReadRouteNotification(route_fd), RTM_NEWROUTE);
}

void ExpectRouteMetricsForTest(const FileDescriptor& nlsk, int index,
                               in_addr_t destination,
                               const std::vector<RouteMetric>& metrics,
                               uint32_t seq) {
  auto lookup = MakeRouteWithoutMetrics(index, AF_INET, &destination);
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(lookup.data());
  hdr->nlmsg_type = RTM_GETROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST;
  hdr->nlmsg_seq = seq;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      nlsk, lookup.data(), lookup.size(), [&](const struct nlmsghdr* hdr) {
        ExpectRouteResponseMetrics(hdr, metrics);
      }));
}

PosixErrorOr<uint32_t> ReadErrorInfo(int fd) {
  char data[1];
  struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
  char control[CMSG_SPACE(sizeof(sock_extended_err) +
                          sizeof(struct sockaddr_in6))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      RetryEINTR(recvmsg)(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT));
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  if (cmsg == nullptr || cmsg->cmsg_len < CMSG_LEN(sizeof(sock_extended_err))) {
    return PosixError(EINVAL, "no error control message");
  }
  sock_extended_err err;
  memcpy(&err, CMSG_DATA(cmsg), sizeof(err));
  return err.ee_info;
}

uint64_t ReadSNMPMetricFromFile(const char* path, const std::string& type,
                                const std::string& item) {
  std::ifstream input(path);
  std::string header;
  while (std::getline(input, header)) {
    if (type == "Udp6") {
      std::istringstream metric_stream(header);
      std::string name;
      uint64_t value;
      if (metric_stream >> name >> value && name == type + item) {
        return value;
      }
      continue;
    }
    if (header.rfind(type + ": ", 0) != 0) {
      continue;
    }
    std::string values;
    if (!std::getline(input, values)) {
      break;
    }
    std::istringstream header_stream(header);
    std::istringstream value_stream(values);
    std::vector<std::string> names;
    std::vector<std::string> numbers;
    for (std::string name; header_stream >> name;) {
      names.push_back(name);
    }
    for (std::string number; value_stream >> number;) {
      numbers.push_back(number);
    }
    for (size_t i = 0; i < names.size() && i < numbers.size(); ++i) {
      if (names[i] == item) {
        return std::stoull(numbers[i]);
      }
    }
  }
  ADD_FAILURE() << type << " " << item << " missing from " << path;
  return 0;
}

uint64_t ReadSNMPMetric(const std::string& type, const std::string& item) {
  return ReadSNMPMetricFromFile("/proc/net/snmp", type, item);
}

uint64_t ReadSNMP6Metric(const std::string& type, const std::string& item) {
  return ReadSNMPMetricFromFile("/proc/net/snmp6", type, item);
}

uint64_t ReadIPOutDiscards() { return ReadSNMPMetric("Ip", "OutDiscards"); }

uint64_t ReadUDPOutDatagrams() { return ReadSNMPMetric("Udp", "OutDatagrams"); }

uint64_t ReadUDPOutDatagramsForFamily(int family) {
  if (!IsRunningOnGvisor() && family == AF_INET6) {
    return ReadSNMP6Metric("Udp6", "OutDatagrams");
  }
  return ReadUDPOutDatagrams();
}

PosixErrorOr<std::vector<char>> ReadNATTable() {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct ipt_getinfo info = {};
  snprintf(info.name, sizeof(info.name), "nat");
  socklen_t info_size = sizeof(info);
  if (getsockopt(sock.get(), SOL_IP, IPT_SO_GET_INFO, &info, &info_size) != 0) {
    return PosixError(errno);
  }
  std::vector<char> entries(sizeof(struct ipt_get_entries) + info.size, 0);
  auto* get_entries = reinterpret_cast<struct ipt_get_entries*>(entries.data());
  snprintf(get_entries->name, sizeof(get_entries->name), "nat");
  get_entries->size = info.size;
  socklen_t entries_size = entries.size();
  if (getsockopt(sock.get(), SOL_IP, IPT_SO_GET_ENTRIES, get_entries,
                 &entries_size) != 0) {
    return PosixError(errno);
  }
  std::vector<char> result(sizeof(struct ipt_replace) + info.size, 0);
  auto* replace = reinterpret_cast<struct ipt_replace*>(result.data());
  snprintf(replace->name, sizeof(replace->name), "nat");
  replace->valid_hooks = info.valid_hooks;
  replace->num_entries = info.num_entries;
  replace->size = info.size;
  replace->num_counters = info.num_entries;
  memcpy(replace->hook_entry, info.hook_entry, sizeof(info.hook_entry));
  memcpy(replace->underflow, info.underflow, sizeof(info.underflow));
  memcpy(replace->entries, get_entries->entrytable, info.size);
  return result;
}

PosixError RestoreNATTable(const std::vector<char>& table) {
  if (table.size() < sizeof(struct ipt_replace)) {
    return PosixError(EINVAL);
  }
  auto* replace =
      reinterpret_cast<struct ipt_replace*>(const_cast<char*>(table.data()));
  if (table.size() != sizeof(struct ipt_replace) + replace->size) {
    return PosixError(EINVAL);
  }
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct ipt_getinfo current_info = {};
  snprintf(current_info.name, sizeof(current_info.name), "nat");
  socklen_t current_info_size = sizeof(current_info);
  if (getsockopt(sock.get(), SOL_IP, IPT_SO_GET_INFO, &current_info,
                 &current_info_size) != 0) {
    return PosixError(errno);
  }
  std::vector<struct xt_counters> counters(current_info.num_entries);
  replace->num_counters = counters.size();
  replace->counters = counters.data();
  if (setsockopt(sock.get(), SOL_IP, IPT_SO_SET_REPLACE, replace,
                 table.size()) != 0) {
    return PosixError(errno);
  }
  return NoError();
}

PosixErrorOr<std::vector<char>> ReadNATTable6() {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct ip6t_getinfo info = {};
  snprintf(info.name, sizeof(info.name), "nat");
  socklen_t info_size = sizeof(info);
  if (getsockopt(sock.get(), SOL_IPV6, IP6T_SO_GET_INFO, &info, &info_size) !=
      0) {
    return PosixError(errno);
  }
  std::vector<char> entries(sizeof(struct ip6t_get_entries) + info.size, 0);
  auto* get_entries =
      reinterpret_cast<struct ip6t_get_entries*>(entries.data());
  snprintf(get_entries->name, sizeof(get_entries->name), "nat");
  get_entries->size = info.size;
  socklen_t entries_size = entries.size();
  if (getsockopt(sock.get(), SOL_IPV6, IP6T_SO_GET_ENTRIES, get_entries,
                 &entries_size) != 0) {
    return PosixError(errno);
  }
  std::vector<char> result(sizeof(struct ip6t_replace) + info.size, 0);
  auto* replace = reinterpret_cast<struct ip6t_replace*>(result.data());
  snprintf(replace->name, sizeof(replace->name), "nat");
  replace->valid_hooks = info.valid_hooks;
  replace->num_entries = info.num_entries;
  replace->size = info.size;
  replace->num_counters = info.num_entries;
  memcpy(replace->hook_entry, info.hook_entry, sizeof(info.hook_entry));
  memcpy(replace->underflow, info.underflow, sizeof(info.underflow));
  memcpy(replace->entries, get_entries->entrytable, info.size);
  return result;
}

PosixErrorOr<bool> ProbeLegacyNAT6Table() {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct ip6t_getinfo info = {};
  snprintf(info.name, sizeof(info.name), "nat");
  socklen_t info_size = sizeof(info);
  if (getsockopt(sock.get(), SOL_IPV6, IP6T_SO_GET_INFO, &info, &info_size) !=
      0) {
    if (errno == ENOENT || errno == ENOPROTOOPT) {
      return false;
    }
    return PosixError(errno);
  }
  return true;
}

bool HasLegacyNAT6Table() {
  static const bool available = [] {
    auto available = ProbeLegacyNAT6Table();
    if (!available.ok()) {
      ADD_FAILURE() << "ProbeLegacyNAT6Table failed: " << available.error();
      return true;
    }
    return available.ValueOrDie();
  }();
  return available;
}

PosixError RestoreNATTable6(const std::vector<char>& table) {
  if (table.size() < sizeof(struct ip6t_replace)) {
    return PosixError(EINVAL);
  }
  auto* replace =
      reinterpret_cast<struct ip6t_replace*>(const_cast<char*>(table.data()));
  if (table.size() != sizeof(struct ip6t_replace) + replace->size) {
    return PosixError(EINVAL);
  }
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct ip6t_getinfo current_info = {};
  snprintf(current_info.name, sizeof(current_info.name), "nat");
  socklen_t current_info_size = sizeof(current_info);
  if (getsockopt(sock.get(), SOL_IPV6, IP6T_SO_GET_INFO, &current_info,
                 &current_info_size) != 0) {
    return PosixError(errno);
  }
  std::vector<struct xt_counters> counters(current_info.num_entries);
  replace->num_counters = counters.size();
  replace->counters = counters.data();
  if (setsockopt(sock.get(), SOL_IPV6, IP6T_SO_SET_REPLACE, replace,
                 table.size()) != 0) {
    return PosixError(errno);
  }
  return NoError();
}

PosixError InstallOutputDNAT(in_addr_t backend, uint16_t port) {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct StandardEntry {
    struct ipt_entry entry;
    struct ipt_standard_target target;
  };
  struct DNATEntry {
    struct ipt_entry entry;
    struct xt_entry_target target;
    struct nf_nat_range range;
  };
  struct ErrorEntry {
    struct ipt_entry entry;
    struct ipt_error_target target;
  };
  struct Table {
    struct ipt_replace replace;
    StandardEntry prerouting;
    StandardEntry input;
    DNATEntry output;
    StandardEntry output_underflow;
    StandardEntry postrouting;
    ErrorEntry error;
  } table = {};
  auto init_standard = [](StandardEntry& entry) {
    entry.entry.target_offset = sizeof(entry.entry);
    entry.entry.next_offset = sizeof(entry);
    entry.target.target.u.user.target_size = sizeof(entry.target);
    entry.target.verdict = -NF_ACCEPT - 1;
  };
  init_standard(table.prerouting);
  init_standard(table.input);
  init_standard(table.output_underflow);
  init_standard(table.postrouting);
  table.output.entry.ip.proto = IPPROTO_UDP;
  table.output.entry.target_offset = sizeof(table.output.entry);
  table.output.entry.next_offset = sizeof(table.output);
  table.output.target.u.user.target_size =
      sizeof(table.output.target) + sizeof(table.output.range);
  table.output.target.u.user.revision = 1;
  snprintf(table.output.target.u.user.name,
           sizeof(table.output.target.u.user.name), "DNAT");
  table.output.range.flags =
      NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
  memcpy(&table.output.range.min_addr, &backend, sizeof(backend));
  memcpy(&table.output.range.max_addr, &backend, sizeof(backend));
  table.output.range.min_proto.all = htons(port);
  table.output.range.max_proto.all = htons(port);
  table.error.entry.target_offset = sizeof(table.error.entry);
  table.error.entry.next_offset = sizeof(table.error);
  table.error.target.target.u.user.target_size = sizeof(table.error.target);
  snprintf(table.error.target.target.u.user.name,
           sizeof(table.error.target.target.u.user.name), "ERROR");
  snprintf(table.error.target.errorname, sizeof(table.error.target.errorname),
           "ERROR");

  snprintf(table.replace.name, sizeof(table.replace.name), "nat");
  table.replace.valid_hooks = (1 << NF_IP_PRE_ROUTING) | (1 << NF_IP_LOCAL_IN) |
                              (1 << NF_IP_LOCAL_OUT) |
                              (1 << NF_IP_POST_ROUTING);
  table.replace.num_entries = 6;
  table.replace.size = sizeof(table.prerouting) + sizeof(table.input) +
                       sizeof(table.output) + sizeof(table.output_underflow) +
                       sizeof(table.postrouting) + sizeof(table.error);
  table.replace.hook_entry[NF_IP_PRE_ROUTING] = 0;
  table.replace.hook_entry[NF_IP_LOCAL_IN] = sizeof(table.prerouting);
  table.replace.hook_entry[NF_IP_LOCAL_OUT] =
      sizeof(table.prerouting) + sizeof(table.input);
  table.replace.hook_entry[NF_IP_POST_ROUTING] =
      sizeof(table.prerouting) + sizeof(table.input) + sizeof(table.output) +
      sizeof(table.output_underflow);
  memcpy(table.replace.underflow, table.replace.hook_entry,
         sizeof(table.replace.underflow));
  table.replace.underflow[NF_IP_LOCAL_OUT] =
      sizeof(table.prerouting) + sizeof(table.input) + sizeof(table.output);
  struct ipt_getinfo old_info = {};
  snprintf(old_info.name, sizeof(old_info.name), "nat");
  socklen_t old_info_size = sizeof(old_info);
  if (getsockopt(sock.get(), SOL_IP, IPT_SO_GET_INFO, &old_info,
                 &old_info_size) != 0) {
    return PosixError(errno);
  }
  std::vector<struct xt_counters> counters(old_info.num_entries);
  table.replace.num_counters = counters.size();
  table.replace.counters = counters.data();
  if (setsockopt(sock.get(), SOL_IP, IPT_SO_SET_REPLACE, &table,
                 sizeof(table)) != 0) {
    return PosixError(errno);
  }
  return NoError();
}

PosixError InstallOutputDNAT6(const struct in6_addr& original,
                              const struct in6_addr& backend, uint16_t port) {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor sock,
                         Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct StandardEntry {
    struct ip6t_entry entry;
    struct xt_standard_target target;
  };
  struct DNATEntry {
    struct ip6t_entry entry;
    struct xt_entry_target target;
    struct nf_nat_range range;
  };
  struct ErrorEntry {
    struct ip6t_entry entry;
    struct xt_error_target target;
  };
  struct Table {
    struct ip6t_replace replace;
    StandardEntry prerouting;
    StandardEntry input;
    DNATEntry output;
    StandardEntry output_underflow;
    StandardEntry postrouting;
    ErrorEntry error;
  } table = {};
  auto init_standard = [](StandardEntry& entry) {
    entry.entry.target_offset = sizeof(entry.entry);
    entry.entry.next_offset = sizeof(entry);
    entry.target.target.u.user.target_size = sizeof(entry.target);
    entry.target.verdict = -NF_ACCEPT - 1;
  };
  init_standard(table.prerouting);
  init_standard(table.input);
  init_standard(table.output_underflow);
  init_standard(table.postrouting);
  table.output.entry.ipv6.proto = IPPROTO_UDP;
  table.output.entry.ipv6.dst = original;
  memset(&table.output.entry.ipv6.dmsk, 0xff,
         sizeof(table.output.entry.ipv6.dmsk));
  table.output.entry.target_offset = sizeof(table.output.entry);
  table.output.entry.next_offset = sizeof(table.output);
  table.output.target.u.user.target_size =
      sizeof(table.output.target) + sizeof(table.output.range);
  table.output.target.u.user.revision = 1;
  snprintf(table.output.target.u.user.name,
           sizeof(table.output.target.u.user.name), "DNAT");
  table.output.range.flags =
      NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
  memcpy(&table.output.range.min_addr, &backend, sizeof(backend));
  memcpy(&table.output.range.max_addr, &backend, sizeof(backend));
  table.output.range.min_proto.all = htons(port);
  table.output.range.max_proto.all = htons(port);
  table.error.entry.target_offset = sizeof(table.error.entry);
  table.error.entry.next_offset = sizeof(table.error);
  table.error.target.target.u.user.target_size = sizeof(table.error.target);
  snprintf(table.error.target.target.u.user.name,
           sizeof(table.error.target.target.u.user.name), "ERROR");
  snprintf(table.error.target.errorname, sizeof(table.error.target.errorname),
           "ERROR");

  snprintf(table.replace.name, sizeof(table.replace.name), "nat");
  table.replace.valid_hooks = (1 << NF_IP_PRE_ROUTING) | (1 << NF_IP_LOCAL_IN) |
                              (1 << NF_IP_LOCAL_OUT) |
                              (1 << NF_IP_POST_ROUTING);
  table.replace.num_entries = 6;
  table.replace.size = sizeof(table.prerouting) + sizeof(table.input) +
                       sizeof(table.output) + sizeof(table.output_underflow) +
                       sizeof(table.postrouting) + sizeof(table.error);
  table.replace.hook_entry[NF_IP_PRE_ROUTING] = 0;
  table.replace.hook_entry[NF_IP_LOCAL_IN] = sizeof(table.prerouting);
  table.replace.hook_entry[NF_IP_LOCAL_OUT] =
      sizeof(table.prerouting) + sizeof(table.input);
  table.replace.hook_entry[NF_IP_POST_ROUTING] =
      sizeof(table.prerouting) + sizeof(table.input) + sizeof(table.output) +
      sizeof(table.output_underflow);
  memcpy(table.replace.underflow, table.replace.hook_entry,
         sizeof(table.replace.underflow));
  table.replace.underflow[NF_IP_LOCAL_OUT] =
      sizeof(table.prerouting) + sizeof(table.input) + sizeof(table.output);
  struct ip6t_getinfo old_info = {};
  snprintf(old_info.name, sizeof(old_info.name), "nat");
  socklen_t old_info_size = sizeof(old_info);
  if (getsockopt(sock.get(), SOL_IPV6, IP6T_SO_GET_INFO, &old_info,
                 &old_info_size) != 0) {
    return PosixError(errno);
  }
  std::vector<struct xt_counters> counters(old_info.num_entries);
  table.replace.num_counters = counters.size();
  table.replace.counters = counters.data();
  if (setsockopt(sock.get(), SOL_IPV6, IP6T_SO_SET_REPLACE, &table,
                 sizeof(table)) != 0) {
    return PosixError(errno);
  }
  return NoError();
}

struct CapturedUDP {
  struct iphdr ip;
  ssize_t frame_size;
  std::vector<char> ip_packet;
};

void ReadUDPPackets(int fd, int count, in_addr_t destination,
                    const std::string& arp_reply,
                    std::vector<CapturedUDP>* packets) {
  packets->clear();
  while (packets->size() < static_cast<size_t>(count)) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
    ASSERT_EQ(pfd.revents, POLLIN);
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    ASSERT_GE(n, static_cast<ssize_t>(sizeof(pihdr)));
    if (n < static_cast<ssize_t>(sizeof(pihdr))) {
      continue;
    }
    pihdr pi;
    memcpy(&pi, frame.data(), sizeof(pi));
    if (pi.pi_protocol == htons(ETH_P_ARP)) {
      ASSERT_THAT(write(fd, arp_reply.data(), arp_reply.size()),
                  SyscallSucceedsWithValue(arp_reply.size()));
      continue;
    }
    if (pi.pi_protocol != htons(ETH_P_IP)) {
      continue;
    }
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    EXPECT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(iphdr)));
    if (n < static_cast<ssize_t>(kIPOffset + sizeof(iphdr))) {
      continue;
    }
    iphdr ip;
    memcpy(&ip, frame.data() + kIPOffset, sizeof(ip));
    if (ip.protocol != IPPROTO_UDP || ip.daddr != destination) {
      continue;
    }
    CapturedUDP packet = {
        .ip = ip,
        .frame_size = n - static_cast<ssize_t>(sizeof(pihdr) + sizeof(ethhdr))};
    packet.ip_packet.assign(frame.begin() + kIPOffset, frame.begin() + n);
    packets->push_back(std::move(packet));
  }
}

void ExpectNoUDPPackets(int fd, in_addr_t destination) {
  for (;;) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 100), SyscallSucceeds());
    if (pfd.revents == 0) {
      return;
    }
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    ASSERT_GE(n, static_cast<ssize_t>(sizeof(pihdr) + sizeof(ethhdr) +
                                      sizeof(iphdr)));
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    iphdr ip;
    memcpy(&ip, frame.data() + kIPOffset, sizeof(ip));
    EXPECT_FALSE(ip.protocol == IPPROTO_UDP && ip.daddr == destination)
        << "unexpected UDP frame";
  }
}

void ReadIPv6UDPPackets(int fd, int count, const struct in6_addr& destination,
                        const std::string& neighbor_advert,
                        std::vector<ssize_t>* packet_sizes) {
  packet_sizes->clear();
  while (packet_sizes->size() < static_cast<size_t>(count)) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
    ASSERT_EQ(pfd.revents, POLLIN);
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr)));
    pihdr pi;
    memcpy(&pi, frame.data(), sizeof(pi));
    if (pi.pi_protocol != htons(ETH_P_IPV6)) {
      continue;
    }
    struct ip6_hdr ip6;
    memcpy(&ip6, frame.data() + kIPOffset, sizeof(ip6));
    if (ip6.ip6_nxt == IPPROTO_ICMPV6) {
      ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr) +
                                        sizeof(icmp6_hdr)));
      struct icmp6_hdr icmp6;
      memcpy(&icmp6, frame.data() + kIPOffset + sizeof(ip6_hdr), sizeof(icmp6));
      if (icmp6.icmp6_type == ND_NEIGHBOR_SOLICIT) {
        ASSERT_THAT(write(fd, neighbor_advert.data(), neighbor_advert.size()),
                    SyscallSucceedsWithValue(neighbor_advert.size()));
      }
      continue;
    }
    if (ip6.ip6_nxt != IPPROTO_UDP ||
        memcmp(&ip6.ip6_dst, &destination, sizeof(destination)) != 0) {
      continue;
    }
    packet_sizes->push_back(n - static_cast<ssize_t>(kIPOffset));
  }
}

void ReadIPv6Fragments(int fd, int count, const struct in6_addr& destination) {
  for (int i = 0; i < count; ++i) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
    ASSERT_EQ(pfd.revents, POLLIN);
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr) +
                                      sizeof(ip6_frag)));
    struct ip6_hdr ip6;
    memcpy(&ip6, frame.data() + kIPOffset, sizeof(ip6));
    EXPECT_EQ(ip6.ip6_nxt, IPPROTO_FRAGMENT);
    EXPECT_EQ(memcmp(&ip6.ip6_dst, &destination, sizeof(destination)), 0);
    struct ip6_frag fragment;
    memcpy(&fragment, frame.data() + kIPOffset + sizeof(ip6_hdr),
           sizeof(fragment));
    EXPECT_EQ(fragment.ip6f_nxt, IPPROTO_UDP);
  }
}

void ExpectNoIPv6UDPPackets(int fd, const struct in6_addr& destination) {
  for (;;) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 100), SyscallSucceeds());
    if (pfd.revents == 0) {
      return;
    }
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr)));
    pihdr pi;
    memcpy(&pi, frame.data(), sizeof(pi));
    if (pi.pi_protocol != htons(ETH_P_IPV6)) {
      continue;
    }
    struct ip6_hdr ip6;
    memcpy(&ip6, frame.data() + kIPOffset, sizeof(ip6));
    bool udp = ip6.ip6_nxt == IPPROTO_UDP;
    if (ip6.ip6_nxt == IPPROTO_FRAGMENT) {
      ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr) +
                                        sizeof(ip6_frag)));
      struct ip6_frag fragment;
      memcpy(&fragment, frame.data() + kIPOffset + sizeof(ip6_hdr),
             sizeof(fragment));
      udp = fragment.ip6f_nxt == IPPROTO_UDP;
    }
    EXPECT_FALSE(udp &&
                 memcmp(&ip6.ip6_dst, &destination, sizeof(destination)) == 0)
        << "unexpected IPv6 UDP frame";
  }
}

std::vector<char> MakeIPv4NegativeProbeFrame(in_addr_t destination,
                                             uint8_t protocol) {
  std::vector<char> frame(sizeof(pihdr) + sizeof(ethhdr) + sizeof(iphdr), 0);
  auto* pi = reinterpret_cast<pihdr*>(frame.data());
  pi->pi_protocol = htons(ETH_P_IP);
  struct iphdr ip = {};
  ip.protocol = protocol;
  ip.daddr = destination;
  memcpy(frame.data() + sizeof(pihdr) + sizeof(ethhdr), &ip, sizeof(ip));
  return frame;
}

std::vector<char> MakeIPv6NegativeProbeFrame(const struct in6_addr& destination,
                                             uint8_t base_next_header,
                                             uint8_t fragment_next_header) {
  const bool fragmented = base_next_header == IPPROTO_FRAGMENT;
  std::vector<char> frame(sizeof(pihdr) + sizeof(ethhdr) + sizeof(ip6_hdr) +
                              (fragmented ? sizeof(ip6_frag) : 0),
                          0);
  auto* pi = reinterpret_cast<pihdr*>(frame.data());
  pi->pi_protocol = htons(ETH_P_IPV6);
  struct ip6_hdr ip6 = {};
  ip6.ip6_vfc = 0x60;
  ip6.ip6_nxt = base_next_header;
  ip6.ip6_dst = destination;
  memcpy(frame.data() + sizeof(pihdr) + sizeof(ethhdr), &ip6, sizeof(ip6));
  if (fragmented) {
    struct ip6_frag fragment = {};
    fragment.ip6f_nxt = fragment_next_header;
    memcpy(frame.data() + sizeof(pihdr) + sizeof(ethhdr) + sizeof(ip6_hdr),
           &fragment, sizeof(fragment));
  }
  return frame;
}

TEST_F(TuntapTest, NegativeIPv6PacketHelperDetectsFragmentedUDP) {
  int fds[2];
  ASSERT_THAT(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds), SyscallSucceeds());
  Cleanup cleanup([&] {
    EXPECT_THAT(close(fds[0]), SyscallSucceeds());
    EXPECT_THAT(close(fds[1]), SyscallSucceeds());
  });
  struct in6_addr destination;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination), 1);
  const auto frame =
      MakeIPv6NegativeProbeFrame(destination, IPPROTO_FRAGMENT, IPPROTO_UDP);
  ASSERT_THAT(write(fds[0], frame.data(), frame.size()),
              SyscallSucceedsWithValue(frame.size()));
  EXPECT_NONFATAL_FAILURE(ExpectNoIPv6UDPPackets(fds[1], destination),
                          "unexpected IPv6 UDP frame");
}

TEST_F(TuntapTest, NegativePacketHelpersDetectUDPAfterThreeFrames) {
  for (const int family : {AF_INET, AF_INET6}) {
    SCOPED_TRACE(family);
    int fds[2];
    ASSERT_THAT(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds), SyscallSucceeds());
    Cleanup cleanup([&] {
      EXPECT_THAT(close(fds[0]), SyscallSucceeds());
      EXPECT_THAT(close(fds[1]), SyscallSucceeds());
    });
    const in_addr_t destination4 = htonl(0x0a000002);
    struct in6_addr destination6;
    ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination6), 1);
    for (int i = 0; i < 3; ++i) {
      if (family == AF_INET) {
        const auto frame =
            MakeIPv4NegativeProbeFrame(destination4, IPPROTO_ICMP);
        ASSERT_THAT(write(fds[0], frame.data(), frame.size()),
                    SyscallSucceedsWithValue(frame.size()));
      } else {
        const auto frame =
            MakeIPv6NegativeProbeFrame(destination6, IPPROTO_ICMPV6, 0);
        ASSERT_THAT(write(fds[0], frame.data(), frame.size()),
                    SyscallSucceedsWithValue(frame.size()));
      }
    }
    if (family == AF_INET) {
      const auto frame = MakeIPv4NegativeProbeFrame(destination4, IPPROTO_UDP);
      ASSERT_THAT(write(fds[0], frame.data(), frame.size()),
                  SyscallSucceedsWithValue(frame.size()));
      EXPECT_NONFATAL_FAILURE(ExpectNoUDPPackets(fds[1], destination4),
                              "unexpected UDP frame");
    } else {
      const auto frame =
          MakeIPv6NegativeProbeFrame(destination6, IPPROTO_UDP, 0);
      ASSERT_THAT(write(fds[0], frame.data(), frame.size()),
                  SyscallSucceedsWithValue(frame.size()));
      EXPECT_NONFATAL_FAILURE(ExpectNoIPv6UDPPackets(fds[1], destination6),
                              "unexpected IPv6 UDP frame");
    }
  }
}

void BindIPv6WhenAssigned(int sock, const struct sockaddr_in6& local) {
  bool bound = false;
  for (int i = 0; i < 1000 && !bound; ++i) {
    if (RetryEINTR(bind)(sock, AsSockAddr(&local), sizeof(local)) == 0) {
      bound = true;
      break;
    }
    if (errno != EADDRNOTAVAIL) {
      break;
    }
    ASSERT_THAT(RetryEINTR(poll)(nullptr, 0, 10), SyscallSucceedsWithValue(0));
  }
  ASSERT_TRUE(bound) << "IPv6 address did not become usable";
}

void ResolveBackend(int sock, int tap_fd, in_addr_t backend,
                    const std::string& arp_reply) {
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = backend},
  };
  ASSERT_THAT(sendto(sock, "x", 1, 0, AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceedsWithValue(1));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(tap_fd, 1, backend, arp_reply, &packets));
  EXPECT_EQ(packets.size(), 1u);
}

TEST_F(TuntapTest, RestoreNATTableUsesCurrentCounterCount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  auto original = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  ASSERT_NO_ERRNO(InstallOutputDNAT(htonl(0x0a010002), 42));
  ASSERT_NO_ERRNO(RestoreNATTable(original));
  auto restored = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  const auto* original_replace =
      reinterpret_cast<const struct ipt_replace*>(original.data());
  const auto* restored_replace =
      reinterpret_cast<const struct ipt_replace*>(restored.data());
  EXPECT_EQ(restored_replace->num_entries, original_replace->num_entries);
  EXPECT_EQ(restored_replace->size, original_replace->size);
  const std::string entries(
      reinterpret_cast<const char*>(restored_replace->entries),
      restored_replace->size);
  EXPECT_EQ(entries.find("DNAT"), std::string::npos);
}

TEST_F(TuntapTest, UDPSegmentDNATRejectsDFAtSmallerMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const in_addr_t kOriginalIP = htonl(0x0a000001);
  const in_addr_t kEgressIP = htonl(0x0a010001);
  const in_addr_t kBackendIP = htonl(0x0a010002);
  const in_addr_t kPreDNATSubnet = htonl(0xcb007100);
  const in_addr_t kPreDNATIP = htonl(0xcb00710a);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap0", kOriginalIP, true, false));
  auto egress = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap1", kEgressIP, true, false));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(SetLinkMTU(nlsk, egress.link.index, 1280));
  ASSERT_NO_ERRNO(AddUnicastRoute(original.link.index, AF_INET, 24,
                                  &kPreDNATSubnet, sizeof(kPreDNATSubnet)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  std::string arp_reply = CreateArpPacket(kMacB, kBackendIP, kMacA, kEgressIP);
  ASSERT_NO_FATAL_FAILURE(
      ResolveBackend(sock.get(), egress.fd.get(), kBackendIP, arp_reply));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  ASSERT_NO_ERRNO(InstallOutputDNAT(kBackendIP, 42));
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable(original_nat)); });
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kPreDNATIP},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);

  int pmtud = IP_PMTUDISC_WANT;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::vector<CapturedUDP> fragments;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(egress.fd.get(), 4, kBackendIP, arp_reply, &fragments));
  ASSERT_EQ(fragments.size(), 4u);
  for (const auto& fragment : fragments) {
    EXPECT_LE(fragment.frame_size, 1280);
    EXPECT_EQ(ntohs(fragment.ip.frag_off) & IP_DF, 0);
  }

  pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  const uint64_t old_out_discards = ReadIPOutDiscards();
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  const uint64_t new_out_discards = ReadIPOutDiscards();
  EXPECT_EQ(new_out_discards, old_out_discards + 1);
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(egress.fd.get(), kBackendIP));
}

void RunIPv4NonMultipleTail(bool warm) {
  const in_addr_t kOriginalIP = htonl(0x0a000001);
  const in_addr_t kEgressIP = htonl(0x0a010001);
  const in_addr_t kBackendIP = htonl(0x0a010002);
  const in_addr_t kPreDNATSubnet = htonl(0xcb007100);
  const in_addr_t kPreDNATIP = htonl(0xcb00710a);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap0", kOriginalIP, true, false));
  auto egress = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap1", kEgressIP, true, false));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(SetLinkMTU(nlsk, egress.link.index, 1280));
  ASSERT_NO_ERRNO(AddUnicastRoute(original.link.index, AF_INET, 24,
                                  &kPreDNATSubnet, sizeof(kPreDNATSubnet)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  std::string arp_reply = CreateArpPacket(kMacB, kBackendIP, kMacA, kEgressIP);
  if (warm) {
    ASSERT_NO_FATAL_FAILURE(
        ResolveBackend(sock.get(), egress.fd.get(), kBackendIP, arp_reply));
  }
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  ASSERT_NO_ERRNO(InstallOutputDNAT(kBackendIP, 42));
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable(original_nat)); });
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kPreDNATIP},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(1401);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(egress.fd.get(), kBackendIP));
}

TEST_F(TuntapTest, UDPSegmentDNATRejectsWarmNonMultiple) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  ASSERT_NO_FATAL_FAILURE(RunIPv4NonMultipleTail(true));
}

TEST_F(TuntapTest, UDPSegmentDNATRejectsColdNonMultiple) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  ASSERT_NO_FATAL_FAILURE(RunIPv4NonMultipleTail(false));
}

TEST_F(TuntapTest, UDPSegmentDNATColdARPChecksFinalMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const in_addr_t kOriginalIP = htonl(0x0a000001);
  const in_addr_t kEgressIP = htonl(0x0a010001);
  const in_addr_t kBackendIP = htonl(0x0a010002);
  const in_addr_t kPreDNATSubnet = htonl(0xcb007100);
  const in_addr_t kPreDNATIP = htonl(0xcb00710a);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap0", kOriginalIP, true, false));
  auto egress = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap1", kEgressIP, true, false));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(SetLinkMTU(nlsk, egress.link.index, 1280));
  ASSERT_NO_ERRNO(AddUnicastRoute(original.link.index, AF_INET, 24,
                                  &kPreDNATSubnet, sizeof(kPreDNATSubnet)));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  ASSERT_NO_ERRNO(InstallOutputDNAT(kBackendIP, 42));
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable(original_nat)); });
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kPreDNATIP},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  const uint64_t old_out_datagrams = ReadUDPOutDatagrams();
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(ReadUDPOutDatagrams(), old_out_datagrams);
  }
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(egress.fd.get(), kBackendIP));

  gso_size = 1200;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  data.resize(2400);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::string arp_reply = CreateArpPacket(kMacB, kBackendIP, kMacA, kEgressIP);
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(egress.fd.get(), 2, kBackendIP, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  for (const auto& packet : packets) {
    EXPECT_EQ(packet.frame_size, 1228);
  }
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(egress.fd.get(), kBackendIP));
}

TEST_F(TuntapTest, UDPSegmentPendingResolutionCountsAtSubmission) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(200);
  const uint64_t old_out_datagrams = ReadUDPOutDatagrams();
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  const uint64_t new_out_datagrams = ReadUDPOutDatagrams();
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(new_out_datagrams, old_out_datagrams + 1);
  } else {
    EXPECT_GE(new_out_datagrams, old_out_datagrams + 1);
  }

  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply, &packets));
}

TEST_F(TuntapTest, UDPSegmentDNATUsesReroutedRouteMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const in_addr_t kOriginalIP = htonl(0x0a000001);
  const in_addr_t kEgressIP = htonl(0x0a010001);
  const in_addr_t kBackendIP = htonl(0x0a010002);
  const in_addr_t kPreDNATSubnet = htonl(0xcb007100);
  const in_addr_t kPreDNATIP = htonl(0xcb00710a);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap0", kOriginalIP, true, false));
  auto egress = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap1", kEgressIP, true, false));
  ASSERT_EQ(egress.link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(AddUnicastRoute(original.link.index, AF_INET, 24,
                                  &kPreDNATSubnet, sizeof(kPreDNATSubnet)));
  ASSERT_NO_ERRNO(
      AddHostRouteWithMTU(nlsk, egress.link.index, kBackendIP, 1280));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  std::string arp_reply = CreateArpPacket(kMacB, kBackendIP, kMacA, kEgressIP);
  ASSERT_NO_FATAL_FAILURE(
      ResolveBackend(sock.get(), egress.fd.get(), kBackendIP, arp_reply));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  ASSERT_NO_ERRNO(InstallOutputDNAT(kBackendIP, 42));
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable(original_nat)); });
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kPreDNATIP},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_WANT;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  struct Case {
    const char* name;
    size_t payload_size;
    std::vector<uint16_t> expected_frag_offsets;
  };
  const Case cases[] = {
      {"two full segments", 2800, {0x2000, 0x009d, 0x2000, 0x009d}},
      {"small aggregate", 1401, {0x2000, 0x009d, 0x0000}},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    std::vector<char> data(c.payload_size);
    for (size_t i = 0; i < data.size(); ++i) {
      data[i] = static_cast<char>(i);
    }
    ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
                SyscallSucceedsWithValue(data.size()));
    std::vector<CapturedUDP> fragments;
    ASSERT_NO_FATAL_FAILURE(ReadUDPPackets(egress.fd.get(),
                                           c.expected_frag_offsets.size(),
                                           kBackendIP, arp_reply, &fragments));
    ASSERT_EQ(fragments.size(), c.expected_frag_offsets.size());
    for (size_t i = 0; i < fragments.size(); ++i) {
      const auto& fragment = fragments[i];
      EXPECT_LE(fragment.frame_size, 1280);
      EXPECT_EQ(ntohs(fragment.ip.frag_off) & (IP_DF | IP_MF | IP_OFFMASK),
                c.expected_frag_offsets[i]);
    }
    if (c.payload_size == 1401) {
      const CapturedUDP& second = fragments[2];
      const size_t udp_offset = second.ip.ihl * 4;
      ASSERT_GE(second.ip_packet.size(),
                udp_offset + sizeof(udphdr) + data.size() - 1400);
      udphdr udp;
      memcpy(&udp, second.ip_packet.data() + udp_offset, sizeof(udp));
      EXPECT_EQ(ntohs(udp.len), sizeof(udphdr) + 1);
      EXPECT_EQ(second.ip_packet[udp_offset + sizeof(udphdr)], data[1400]);
    }
  }
  pmtud = IP_PMTUDISC_PROBE;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(egress.fd.get(), 2, kBackendIP, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  for (const auto& packet : packets) {
    EXPECT_EQ(packet.frame_size, 1428);
  }
}

TEST_F(TuntapTest, UDPSegmentProbeUsesDeviceMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_PROBE;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);

  int gso_size = 1472;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(1472);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  EXPECT_EQ(packets[0].frame_size, 1500);

  gso_size = 1473;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  data.resize(1474);
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
}

TEST_F(TuntapTest, UDPSegmentIPv4InterfaceAndOmitUseDeviceMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct Case {
    const char* name;
    int pmtud;
    in_addr_t destination;
    uint32_t route_mtu;
    int gso_size;
    size_t payload_size;
    bool want_success;
  };
  const Case cases[] = {
      {"interface with a smaller route MTU", IP_PMTUDISC_INTERFACE,
       htonl(0x0a000002), 1280, 1400, 2800, true},
      {"interface with a larger route MTU", IP_PMTUDISC_INTERFACE,
       htonl(0x0a000003), 1600, 1473, 1474, false},
      {"omit with a smaller route MTU", IP_PMTUDISC_OMIT, htonl(0x0a000004),
       1280, 1400, 2800, true},
      {"omit with a larger route MTU", IP_PMTUDISC_OMIT, htonl(0x0a000005),
       1600, 1473, 1474, false},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    auto request =
        MakeRouteWithMetrics(link.index, AF_INET, &c.destination,
                             {IntegerRouteMetric(RTAX_MTU, c.route_mtu)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in remote = {
        .sin_family = AF_INET,
        .sin_port = htons(42),
        .sin_addr = {.s_addr = c.destination},
    };
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    ASSERT_THAT(setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &c.pmtud,
                           sizeof(c.pmtud)),
                SyscallSucceeds());
    int got = -1;
    socklen_t got_len = sizeof(got);
    ASSERT_THAT(getsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &got, &got_len),
                SyscallSucceeds());
    EXPECT_EQ(got, c.pmtud);

    char probe = 'A';
    ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
                SyscallSucceedsWithValue(sizeof(probe)));
    std::string arp_reply =
        CreateArpPacket(kMacB, c.destination, kMacA, kTapIPAddr);
    std::vector<CapturedUDP> packets;
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 1, c.destination, arp_reply, &packets));

    ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &c.gso_size,
                           sizeof(c.gso_size)),
                SyscallSucceeds());
    std::vector<char> data(c.payload_size);
    const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
    if (c.want_success) {
      EXPECT_THAT(sent, SyscallSucceedsWithValue(data.size()));
      if (sent < 0) {
        continue;
      }
      ASSERT_NO_FATAL_FAILURE(
          ReadUDPPackets(fd.get(), 2, c.destination, arp_reply, &packets));
      ASSERT_EQ(packets.size(), 2u);
      for (const auto& packet : packets) {
        EXPECT_EQ(packet.frame_size,
                  sizeof(iphdr) + sizeof(udphdr) + c.gso_size);
      }
      continue;
    }
    if (sent >= 0) {
      ASSERT_NO_FATAL_FAILURE(
          ReadUDPPackets(fd.get(), 2, c.destination, arp_reply, &packets));
    }
    EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
    if (sent < 0) {
      ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), c.destination));
    }
  }
}

TEST_F(TuntapTest, UDPSegmentIPv6InterfaceAndOmitUseDeviceMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));

  struct Case {
    const char* name;
    int pmtud;
    const char* peer;
    uint32_t route_mtu;
    int gso_size;
    size_t payload_size;
    bool want_success;
  };
  const Case cases[] = {
      {"interface with a smaller route MTU", IP_PMTUDISC_INTERFACE, "fd00::2",
       1280, 1400, 2800, true},
      {"interface with a larger route MTU", IP_PMTUDISC_INTERFACE, "fd00::3",
       1600, 1473, 1474, false},
      {"omit with a smaller route MTU", IP_PMTUDISC_OMIT, "fd00::4", 1280, 1400,
       2800, true},
      {"omit with a larger route MTU", IP_PMTUDISC_OMIT, "fd00::5", 1600, 1473,
       1474, false},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    struct in6_addr peer_addr;
    ASSERT_EQ(inet_pton(AF_INET6, c.peer, &peer_addr), 1);
    ASSERT_NO_ERRNO(
        AddHostRoute6WithMTU(nlsk, link.index, peer_addr, c.route_mtu));
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in6 local = {
        .sin6_family = AF_INET6,
        .sin6_addr = local_addr,
    };
    BindIPv6WhenAssigned(sock.get(), local);
    struct sockaddr_in6 remote = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(42),
        .sin6_addr = peer_addr,
    };
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &c.pmtud,
                           sizeof(c.pmtud)),
                SyscallSucceeds());

    char probe = 'A';
    ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
                SyscallSucceedsWithValue(sizeof(probe)));
    std::string neighbor_advert =
        CreateNeighborAdvertisement(peer_addr, local_addr);
    std::vector<ssize_t> packet_sizes;
    ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, peer_addr,
                                               neighbor_advert, &packet_sizes));

    ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &c.gso_size,
                           sizeof(c.gso_size)),
                SyscallSucceeds());
    std::vector<char> data(c.payload_size);
    const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
    if (c.want_success) {
      EXPECT_THAT(sent, SyscallSucceedsWithValue(data.size()));
      if (sent < 0) {
        continue;
      }
      ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(
          fd.get(), 2, peer_addr, neighbor_advert, &packet_sizes));
      ASSERT_EQ(packet_sizes.size(), 2u);
      for (const ssize_t size : packet_sizes) {
        EXPECT_EQ(size, 40 + sizeof(udphdr) + c.gso_size);
      }
      continue;
    }
    if (sent >= 0) {
      ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(
          fd.get(), 2, peer_addr, neighbor_advert, &packet_sizes));
    }
    EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
    if (sent < 0) {
      ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
    }
  }
}

TEST_F(TuntapTest, UDPSegmentIPv6ColdNeighborChecksFinalMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() && !HasLegacyNAT6Table());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr backend_addr;
  struct in6_addr pre_dnat_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &backend_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::10", &pre_dnat_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, pre_dnat_addr, 1500));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, backend_addr, 1280));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable6(original_nat)); });
  ASSERT_NO_ERRNO(InstallOutputDNAT6(pre_dnat_addr, backend_addr, 42));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = pre_dnat_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IPV6_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  const uint64_t old_out_datagrams = ReadUDPOutDatagrams();
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(ReadUDPOutDatagrams(), old_out_datagrams);
  }
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), backend_addr));

  gso_size = 1200;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  data.resize(2400);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::string neighbor_advert =
      CreateNeighborAdvertisement(backend_addr, local_addr);
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 2, backend_addr,
                                             neighbor_advert, &packet_sizes));
  ASSERT_EQ(packet_sizes.size(), 2u);
  for (const ssize_t size : packet_sizes) {
    EXPECT_EQ(size, 1248);
  }
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), backend_addr));
}

TEST_F(TuntapTest, UDPSegmentPendingResolutionCountsAtSubmissionIPv6) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  struct in6_addr local_addr;
  struct in6_addr peer_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &peer_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = peer_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(200);
  const uint64_t old_out_datagrams = ReadUDPOutDatagramsForFamily(AF_INET6);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  const uint64_t new_out_datagrams = ReadUDPOutDatagramsForFamily(AF_INET6);
  std::string neighbor_advert =
      CreateNeighborAdvertisement(peer_addr, local_addr);
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 2, peer_addr,
                                             neighbor_advert, &packet_sizes));
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(new_out_datagrams, old_out_datagrams + 1);
  } else {
    EXPECT_GE(new_out_datagrams, old_out_datagrams + 1);
  }
}

TEST_F(TuntapTest, UDPSegmentTerminalHandoffReleasesSendBuffer) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  ASSERT_NO_FATAL_FAILURE(
      ResolveBackend(sock.get(), fd.get(), kTapPeerIPAddr, arp_reply));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int send_buffer_size = 4096;
  ASSERT_THAT(setsockopt(sock.get(), SOL_SOCKET, SO_SNDBUF, &send_buffer_size,
                         sizeof(send_buffer_size)),
              SyscallSucceeds());
  int gso_size = 1000;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(16000);
  for (size_t i = 0; i < data.size(); ++i) {
    data[i] = static_cast<char>(i);
  }
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  struct pollfd pfd = {.fd = sock.get(), .events = POLLOUT};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
  EXPECT_NE(pfd.revents & POLLOUT, 0);
  const char next = 'N';
  ASSERT_THAT(send(sock.get(), &next, sizeof(next), MSG_DONTWAIT),
              SyscallSucceedsWithValue(sizeof(next)));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 17, kTapPeerIPAddr, arp_reply, &packets));
  EXPECT_EQ(packets.size(), 17u);
}

TEST_F(TuntapTest,
       UDPSegmentIPv4ColdNeighborRejectedAggregateReleasesSendBuffer) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const in_addr_t original_ip = htonl(0x0a000001);
  const in_addr_t egress_ip = htonl(0x0a010001);
  const in_addr_t backend_ip = htonl(0x0a010002);
  const in_addr_t pre_dnat_subnet = htonl(0xcb007100);
  const in_addr_t pre_dnat_ip = htonl(0xcb00710a);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap0", original_ip, true, false));
  auto egress = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap1", egress_ip, true, false));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(AddUnicastRoute(original.link.index, AF_INET, 24,
                                  &pre_dnat_subnet, sizeof(pre_dnat_subnet)));
  ASSERT_NO_ERRNO(
      AddHostRouteWithMTU(nlsk, egress.link.index, backend_ip, 1280));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable());
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable(original_nat)); });
  ASSERT_NO_ERRNO(InstallOutputDNAT(backend_ip, 42));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = pre_dnat_ip},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int send_buffer_size = 4096;
  ASSERT_THAT(setsockopt(sock.get(), SOL_SOCKET, SO_SNDBUF, &send_buffer_size,
                         sizeof(send_buffer_size)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(14001);
  const ssize_t first = send(sock.get(), data.data(), data.size(), 0);
  EXPECT_THAT(first, SyscallFailsWithErrno(EMSGSIZE));
  struct pollfd pfd = {.fd = sock.get(), .events = POLLOUT};
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
  EXPECT_NE(pfd.revents & POLLOUT, 0);
  data.resize(2800);
  const ssize_t retry =
      send(sock.get(), data.data(), data.size(), MSG_DONTWAIT);
  EXPECT_THAT(retry, SyscallFailsWithErrno(EMSGSIZE));
}

TEST_F(TuntapTest, UDPSegmentIPv6DORejectsFragmentationAfterDNAT) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() && !HasLegacyNAT6Table());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr backend_addr;
  struct in6_addr pre_dnat_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &backend_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::10", &pre_dnat_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, pre_dnat_addr, 1500));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, backend_addr, 1280));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable6(original_nat)); });
  ASSERT_NO_ERRNO(InstallOutputDNAT6(pre_dnat_addr, backend_addr, 42));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = pre_dnat_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  std::string neighbor_advert =
      CreateNeighborAdvertisement(backend_addr, local_addr);
  char probe = 'A';
  ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
              SyscallSucceedsWithValue(sizeof(probe)));
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, backend_addr,
                                             neighbor_advert, &packet_sizes));

  int pmtud = IPV6_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (sent >= 0) {
    for (int i = 0; i < 4; ++i) {
      struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
      ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
      std::vector<char> frame(4096);
      const ssize_t n = read(fd.get(), frame.data(), frame.size());
      ASSERT_THAT(n, SyscallSucceeds());
      constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
      ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr)));
      struct ip6_hdr ip6;
      memcpy(&ip6, frame.data() + kIPOffset, sizeof(ip6));
      EXPECT_EQ(ip6.ip6_nxt, IPPROTO_FRAGMENT);
      EXPECT_EQ(memcmp(&ip6.ip6_dst, &backend_addr, sizeof(backend_addr)), 0);
    }
  }
  EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
  if (sent < 0) {
    ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), backend_addr));
  }
}

TEST_F(TuntapTest, UDPSegmentIPv6SingleSegmentDORejectsFragmentationAfterDNAT) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() && !HasLegacyNAT6Table());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr backend_addr;
  struct in6_addr pre_dnat_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &backend_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::10", &pre_dnat_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, pre_dnat_addr, 1500));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, backend_addr, 1280));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable6(original_nat)); });
  ASSERT_NO_ERRNO(InstallOutputDNAT6(pre_dnat_addr, backend_addr, 42));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = pre_dnat_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  std::string neighbor_advert =
      CreateNeighborAdvertisement(backend_addr, local_addr);
  char probe = 'A';
  ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
              SyscallSucceedsWithValue(sizeof(probe)));
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, backend_addr,
                                             neighbor_advert, &packet_sizes));
  int pmtud = IPV6_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());

  for (const uint32_t device_mtu : {0u, 1280u}) {
    SCOPED_TRACE(device_mtu);
    if (device_mtu != 0) {
      ASSERT_NO_ERRNO(SetLinkMTU(nlsk, link.index, device_mtu));
    }
    std::vector<char> data(1400);
    const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
    if (sent >= 0) {
      struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
      ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
      std::vector<char> frame(4096);
      ASSERT_THAT(read(fd.get(), frame.data(), frame.size()),
                  SyscallSucceeds());
    }
    EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
    ExpectNoIPv6UDPPackets(fd.get(), backend_addr);
  }
}

void RunIPv6FittingTailAfterError(bool warm_neighbor) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() && !HasLegacyNAT6Table());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr backend_addr;
  struct in6_addr pre_dnat_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &backend_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::10", &pre_dnat_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, pre_dnat_addr, 1500));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, backend_addr, 1280));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable6(original_nat)); });
  ASSERT_NO_ERRNO(InstallOutputDNAT6(pre_dnat_addr, backend_addr, 42));
  std::string neighbor_advert =
      CreateNeighborAdvertisement(backend_addr, local_addr);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = pre_dnat_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  if (warm_neighbor) {
    char probe = 'A';
    ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
                SyscallSucceedsWithValue(sizeof(probe)));
    std::vector<ssize_t> probe_packets;
    ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(
        fd.get(), 1, backend_addr, neighbor_advert, &probe_packets));
  }
  const uint64_t old_out_datagrams = ReadUDPOutDatagramsForFamily(AF_INET6);
  int pmtud = IPV6_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(1401);
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, backend_addr,
                                             neighbor_advert, &packet_sizes));
  ASSERT_EQ(packet_sizes.size(), 1u);
  EXPECT_EQ(packet_sizes[0], 49);
  EXPECT_EQ(ReadUDPOutDatagramsForFamily(AF_INET6), old_out_datagrams);
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), backend_addr));
}

TEST_F(TuntapTest, UDPSegmentIPv6ColdNeighborEmitsFittingTailAfterError) {
  RunIPv6FittingTailAfterError(false);
}

TEST_F(TuntapTest, UDPSegmentIPv6DOEmitsFittingTailAfterError) {
  RunIPv6FittingTailAfterError(true);
}

TEST_F(TuntapTest, UDPSegmentIPv6DontAndOmitUseLocalFragmentationAfterDNAT) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() && !HasLegacyNAT6Table());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const in_addr_t original_ip = htonl(0x0a000001);
  const in_addr_t egress_ip = htonl(0x0a010001);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap0", original_ip, true, false));
  auto egress = ASSERT_NO_ERRNO_AND_VALUE(
      OpenAndAttachTunTap("tap1", egress_ip, true, false));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(SetLinkMTU(nlsk, egress.link.index, 1280));
  struct in6_addr original_addr;
  struct in6_addr egress_addr;
  struct in6_addr backend_addr;
  struct in6_addr pre_dnat_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00:1::1", &original_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00:2::1", &egress_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00:2::2", &backend_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00:3::10", &pre_dnat_addr), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, original.link.index, AF_INET6, 64,
                                   &original_addr, sizeof(original_addr)));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, egress.link.index, AF_INET6, 64,
                                   &egress_addr, sizeof(egress_addr)));
  ASSERT_NO_ERRNO(
      AddHostRoute6WithMTU(nlsk, original.link.index, pre_dnat_addr, 1500));
  ASSERT_NO_ERRNO(
      AddHostRoute6WithMTU(nlsk, egress.link.index, backend_addr, 1280));
  auto original_nat = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  Cleanup restore_nat =
      Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable6(original_nat)); });
  ASSERT_NO_ERRNO(InstallOutputDNAT6(pre_dnat_addr, backend_addr, 42));

  for (const int pmtud : {IPV6_PMTUDISC_DONT, IPV6_PMTUDISC_OMIT}) {
    SCOPED_TRACE(pmtud);
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in6 local = {
        .sin6_family = AF_INET6,
        .sin6_addr = original_addr,
    };
    BindIPv6WhenAssigned(sock.get(), local);
    struct sockaddr_in6 remote = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(42),
        .sin6_addr = pre_dnat_addr,
    };
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                           sizeof(pmtud)),
                SyscallSucceeds());
    std::string neighbor_advert =
        CreateNeighborAdvertisement(backend_addr, egress_addr);
    char probe = 'A';
    ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
                SyscallSucceedsWithValue(sizeof(probe)));
    std::vector<ssize_t> packet_sizes;
    ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(egress.fd.get(), 1, backend_addr,
                                               neighbor_advert, &packet_sizes));
    int gso_size = 1400;
    ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size,
                           sizeof(gso_size)),
                SyscallSucceeds());
    std::vector<char> data(2800);
    const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
    EXPECT_THAT(sent, SyscallSucceedsWithValue(data.size()));
    if (sent < 0) {
      continue;
    }
    ASSERT_NO_FATAL_FAILURE(
        ReadIPv6Fragments(egress.fd.get(), 4, backend_addr));
  }
}

TEST_F(TuntapTest, RestoreNATTable6UsesCurrentCounterCount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() && !HasLegacyNAT6Table());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  struct in6_addr original_addr;
  struct in6_addr backend_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::10", &original_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &backend_addr), 1);
  auto original = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  {
    Cleanup restore_nat =
        Cleanup([&] { ASSERT_NO_ERRNO(RestoreNATTable6(original)); });
    ASSERT_NO_ERRNO(InstallOutputDNAT6(original_addr, backend_addr, 42));
  }
  auto restored = ASSERT_NO_ERRNO_AND_VALUE(ReadNATTable6());
  const auto* original_replace =
      reinterpret_cast<const struct ip6t_replace*>(original.data());
  const auto* restored_replace =
      reinterpret_cast<const struct ip6t_replace*>(restored.data());
  EXPECT_EQ(restored_replace->num_entries, original_replace->num_entries);
  EXPECT_EQ(restored_replace->size, original_replace->size);
  const std::string entries(
      reinterpret_cast<const char*>(restored_replace->entries),
      restored_replace->size);
  EXPECT_EQ(entries.find("DNAT"), std::string::npos);
}

TEST_F(TuntapTest, UDPSegmentIPv6FittingPacketNeedsNoFragmentOverhead) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr peer_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &peer_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, peer_addr, 49));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = peer_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  std::string neighbor_advert =
      CreateNeighborAdvertisement(peer_addr, local_addr);
  char probe = 'A';
  ASSERT_THAT(send(sock.get(), &probe, sizeof(probe), 0),
              SyscallSucceedsWithValue(sizeof(probe)));
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, peer_addr,
                                             neighbor_advert, &packet_sizes));

  int gso_size = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 2, peer_addr,
                                             neighbor_advert, &packet_sizes));
  ASSERT_EQ(packet_sizes.size(), 2u);
  for (const ssize_t size : packet_sizes) {
    EXPECT_EQ(size, 49);
  }
}

TEST_F(TuntapTest, UDPSegmentIPv4ProbeDoesNotOverrideIPv6RouteMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr peer_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &peer_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  ASSERT_NO_ERRNO(AddHostRoute6WithMTU(nlsk, link.index, peer_addr, 1280));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);

  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = peer_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_PROBE;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  std::string neighbor_advert =
      CreateNeighborAdvertisement(peer_addr, local_addr);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (sent >= 0) {
    std::vector<ssize_t> packet_sizes;
    ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 2, peer_addr,
                                               neighbor_advert, &packet_sizes));
    ASSERT_EQ(packet_sizes.size(), 2u);
    for (const ssize_t size : packet_sizes) {
      EXPECT_EQ(size, 40 + sizeof(udphdr) + gso_size);
    }
  }
  EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
  if (sent < 0) {
    ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  }
}

TEST_F(TuntapTest, LockedGatewayRouteUsesIPv4MTUCap) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb007102);
  auto request =
      MakeRouteWithMetrics(link.index, AF_INET, &destination,
                           {IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU)});
  const in_addr_t gateway = kTapPeerIPAddr;
  AppendRouteAttribute(request, RTA_GATEWAY, &gateway, sizeof(gateway));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_WANT;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 600;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(1200);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (sent >= 0) {
    std::string arp_reply = CreateArpPacket(kMacB, gateway, kMacA, kTapIPAddr);
    std::vector<CapturedUDP> packets;
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 2, destination, arp_reply, &packets));
  }
  EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
  if (sent < 0) {
    ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), destination));
  }
}

TEST_F(TuntapTest, ConnectedUDPRefreshesRouteWithBroadcastBinding) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in broadcast = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = htonl(0x0a0000ff)},
  };
  ASSERT_THAT(bind(sock.get(), AsSockAddr(&broadcast), sizeof(broadcast)),
              SyscallSucceeds());
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  char data = 'A';
  ASSERT_THAT(send(sock.get(), &data, sizeof(data), 0),
              SyscallSucceedsWithValue(sizeof(data)));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  EXPECT_EQ(packets[0].ip.saddr, kTapIPAddr);

  const in_addr_t unrelated = htonl(0xcb007163);
  ASSERT_NO_ERRNO(
      AddUnicastRoute(link.index, AF_INET, 32, &unrelated, sizeof(unrelated)));
  const ssize_t sent = send(sock.get(), &data, sizeof(data), 0);
  EXPECT_THAT(sent, SyscallSucceedsWithValue(sizeof(data)));
  if (sent >= 0) {
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
    ASSERT_EQ(packets.size(), 1u);
    EXPECT_EQ(packets[0].ip.saddr, kTapIPAddr);
  }
}

TEST_F(TuntapTest, ConnectedUDPRefreshesRouteWithMulticastBinding) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in multicast = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = htonl(0xef010101)},
  };
  ASSERT_THAT(bind(sock.get(), AsSockAddr(&multicast), sizeof(multicast)),
              SyscallSucceeds());
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  char data = 'A';
  ASSERT_THAT(send(sock.get(), &data, sizeof(data), 0),
              SyscallSucceedsWithValue(sizeof(data)));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  EXPECT_EQ(packets[0].ip.saddr, kTapIPAddr);

  const in_addr_t unrelated = htonl(0xcb007163);
  ASSERT_NO_ERRNO(
      AddUnicastRoute(link.index, AF_INET, 32, &unrelated, sizeof(unrelated)));
  const ssize_t sent = send(sock.get(), &data, sizeof(data), 0);
  EXPECT_THAT(sent, SyscallSucceedsWithValue(sizeof(data)));
  if (sent >= 0) {
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
    ASSERT_EQ(packets.size(), 1u);
    EXPECT_EQ(packets[0].ip.saddr, kTapIPAddr);
  }
}

TEST_F(TuntapTest, OrdinaryUDPRejectsBelowMinimumIPv4MTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = kTapPeerIPAddr;
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 60)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int one = 1;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IP, IP_RECVERR, &one, sizeof(one)),
              SyscallSucceeds());
  std::vector<char> data(65508);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (sent >= 0) {
    std::string arp_reply =
        CreateArpPacket(kMacB, destination, kMacA, kTapIPAddr);
    std::vector<CapturedUDP> packets;
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 1, destination, arp_reply, &packets));
  }
  EXPECT_THAT(sent, SyscallFailsWithErrno(ENETUNREACH));
  if (sent < 0) {
    ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), destination));
  }
  struct msghdr msg = {};
  EXPECT_THAT(
      RetryEINTR(recvmsg)(sock.get(), &msg, MSG_ERRQUEUE | MSG_DONTWAIT),
      SyscallFailsWithErrno(EAGAIN));

  data.resize(65536);
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  EXPECT_THAT(
      RetryEINTR(recvmsg)(sock.get(), &msg, MSG_ERRQUEUE | MSG_DONTWAIT),
      SyscallFailsWithErrno(EAGAIN));
}

TEST_F(TuntapTest, UDPSegmentUnconnectedDFUsesZeroBaseID) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  std::vector<char> data(100);
  ASSERT_THAT(sendto(sock.get(), data.data(), data.size(), 0,
                     AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  EXPECT_EQ(ntohs(packets[0].ip.id), 0);
  EXPECT_NE(ntohs(packets[0].ip.frag_off) & IP_DF, 0);

  data.resize(200);
  ASSERT_THAT(sendto(sock.get(), data.data(), data.size(), 0,
                     AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  EXPECT_EQ(ntohs(packets[0].ip.id), 0);
  EXPECT_EQ(ntohs(packets[1].ip.id), 1);
  for (const auto& packet : packets) {
    EXPECT_NE(ntohs(packet.ip.frag_off) & IP_DF, 0);
  }
}

TEST_F(TuntapTest, UDPSegmentConnectedEmptyWritesAdvanceID) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  std::vector<uint16_t> ids;
  for (int i = 0; i < 2; ++i) {
    ASSERT_THAT(send(sock.get(), nullptr, 0, 0), SyscallSucceedsWithValue(0));
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
    ASSERT_EQ(packets.size(), 1u);
    EXPECT_EQ(packets[0].frame_size, 28);
    ids.push_back(ntohs(packets[0].ip.id));
  }
  ASSERT_EQ(ids.size(), 2u);
  EXPECT_EQ(ids[1], static_cast<uint16_t>(ids[0] + 1));
  std::vector<char> data(200);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  EXPECT_EQ(ntohs(packets[0].ip.id), static_cast<uint16_t>(ids[1] + 1));
  EXPECT_EQ(ntohs(packets[1].ip.id), static_cast<uint16_t>(ids[1] + 2));
}

TEST_F(TuntapTest, UDPSegmentFailedWriteConsumesIPv4ID) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  std::vector<char> data(200);

  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  const uint16_t first_id = ntohs(packets[0].ip.id);
  EXPECT_EQ(ntohs(packets[1].ip.id), static_cast<uint16_t>(first_id + 1));

  // This fails after IPv4 header construction on Linux, so it consumes one ID.
  data.resize(129 * gso_size);
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EINVAL));

  data.resize(200);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  EXPECT_EQ(ntohs(packets[0].ip.id), static_cast<uint16_t>(first_id + 2));
  EXPECT_EQ(ntohs(packets[1].ip.id), static_cast<uint16_t>(first_id + 3));
}

TEST_F(TuntapTest, UDPSegmentReconnectIDControls) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  const in_addr_t destination_b = htonl(0x0a000003);
  struct sockaddr_in remote_a = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  struct sockaddr_in remote_b = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination_b},
  };
  const std::string arp_reply_a =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  const std::string arp_reply_b =
      CreateArpPacket(kMacB, destination_b, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  std::vector<char> data(200);

  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote_a), sizeof(remote_a)),
              SyscallSucceeds());
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply_a, &packets));
  ASSERT_EQ(packets.size(), 2u);
  const uint16_t initial_id = ntohs(packets[0].ip.id);
  EXPECT_EQ(ntohs(packets[1].ip.id), static_cast<uint16_t>(initial_id + 1));

  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote_b), sizeof(remote_b)),
              SyscallSucceeds());
  data.resize(100);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, destination_b, arp_reply_b, &packets));
  ASSERT_EQ(packets.size(), 1u);
  const uint16_t reconnect_id = ntohs(packets[0].ip.id);

  struct sockaddr_in invalid_remote = remote_b;
  invalid_remote.sin_family = AF_INET6;
  EXPECT_THAT(
      connect(sock.get(), AsSockAddr(&invalid_remote), sizeof(invalid_remote)),
      SyscallFails());
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, destination_b, arp_reply_b, &packets));
  ASSERT_EQ(packets.size(), 1u);
  const uint16_t failed_reconnect_id = ntohs(packets[0].ip.id);
  EXPECT_EQ(failed_reconnect_id, static_cast<uint16_t>(reconnect_id + 1));

  struct sockaddr unspec = {.sa_family = AF_UNSPEC};
  ASSERT_THAT(connect(sock.get(), &unspec, sizeof(unspec)), SyscallSucceeds());
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote_a), sizeof(remote_a)),
              SyscallSucceeds());
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply_a, &packets));
  ASSERT_EQ(packets.size(), 1u);
  const uint16_t disconnect_reconnect_id = ntohs(packets[0].ip.id);
  std::cerr << "UDP GSO reconnect IDs initial=" << initial_id << ","
            << static_cast<uint16_t>(initial_id + 1)
            << " reconnect=" << reconnect_id
            << " failed_reconnect=" << failed_reconnect_id
            << " disconnect_reconnect=" << disconnect_reconnect_id << std::endl;
}

TEST_F(TuntapTest, UDPSegmentReconnectReseedsIPv4ID) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  const in_addr_t destination_b = htonl(0x0a000003);
  struct sockaddr_in remote_a = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  struct sockaddr_in remote_b = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination_b},
  };
  const std::string arp_reply_a =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  const std::string arp_reply_b =
      CreateArpPacket(kMacB, destination_b, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  std::vector<char> data(100);
  uint16_t previous_id = 0;
  bool reseeded = false;
  for (int attempt = 0; attempt < 4 && !reseeded; ++attempt) {
    const bool use_b = attempt % 2 != 0;
    const auto& remote = use_b ? remote_b : remote_a;
    const in_addr_t destination = use_b ? destination_b : kTapPeerIPAddr;
    const std::string& arp_reply = use_b ? arp_reply_b : arp_reply_a;
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
                SyscallSucceedsWithValue(data.size()));
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 1, destination, arp_reply, &packets));
    ASSERT_EQ(packets.size(), 1u);
    const uint16_t id = ntohs(packets[0].ip.id);
    if (attempt != 0) {
      // A random reseed may legally repeat the previous ID. Retry that case.
      reseeded = id != static_cast<uint16_t>(previous_id + 1);
    }
    previous_id = id;
  }
  EXPECT_TRUE(reseeded)
      << "every reconnect continued the previous IPv4 ID sequence";
}

TEST_F(TuntapTest, UDPSegmentIPv4FaultPrecedesSegmentLimit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  char byte = 'A';
  ASSERT_THAT(send(sock.get(), &byte, sizeof(byte), 0),
              SyscallSucceedsWithValue(sizeof(byte)));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  const uint16_t first_id = ntohs(packets[0].ip.id);
  ASSERT_THAT(send(sock.get(), &byte, sizeof(byte), 0),
              SyscallSucceedsWithValue(sizeof(byte)));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  const uint16_t second_id = ntohs(packets[0].ip.id);
  const uint16_t id_stride = second_id - first_id;

  Mapping inaccessible =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(4096, PROT_NONE, MAP_PRIVATE));
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 129, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
  std::vector<char> accessible(129);
  EXPECT_THAT(send(sock.get(), accessible.data(), accessible.size(), 0),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 128, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));

  int one = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_SOCKET, SO_NO_CHECK, &one, sizeof(one)),
      SyscallSucceeds());
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 2, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
  EXPECT_THAT(send(sock.get(), accessible.data(), 2, 0),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
  one = 0;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_SOCKET, SO_NO_CHECK, &one, sizeof(one)),
      SyscallSucceeds());
  gso_size = 1473;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 1473, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
  accessible.resize(1473);
  EXPECT_THAT(send(sock.get(), accessible.data(), accessible.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
  gso_size = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());

  ASSERT_THAT(send(sock.get(), &byte, sizeof(byte), 0),
              SyscallSucceedsWithValue(sizeof(byte)));
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 1, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 1u);
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(ntohs(packets[0].ip.id),
              static_cast<uint16_t>(second_id + 4 * id_stride));
  }
}

TEST_F(TuntapTest, UDPSegmentIPv6FaultPrecedesSegmentLimit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr peer_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &peer_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = peer_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::string neighbor_advert =
      CreateNeighborAdvertisement(peer_addr, local_addr);
  char byte = 'A';
  ASSERT_THAT(send(sock.get(), &byte, sizeof(byte), 0),
              SyscallSucceedsWithValue(sizeof(byte)));
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, peer_addr,
                                             neighbor_advert, &packet_sizes));

  Mapping inaccessible =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(4096, PROT_NONE, MAP_PRIVATE));
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 129, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  std::vector<char> accessible(129);
  EXPECT_THAT(send(sock.get(), accessible.data(), accessible.size(), 0),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 128, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));

  int one = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_NO_CHECK6_TX, &one, sizeof(one)),
      SyscallSucceeds());
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 2, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  EXPECT_THAT(send(sock.get(), accessible.data(), 2, 0),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  one = 0;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_NO_CHECK6_TX, &one, sizeof(one)),
      SyscallSucceeds());
  gso_size = 1453;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  EXPECT_THAT(send(sock.get(), inaccessible.ptr(), 1453, 0),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  accessible.resize(1453);
  EXPECT_THAT(send(sock.get(), accessible.data(), accessible.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  gso_size = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());

  ASSERT_THAT(send(sock.get(), &byte, sizeof(byte), 0),
              SyscallSucceedsWithValue(sizeof(byte)));
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, peer_addr,
                                             neighbor_advert, &packet_sizes));
}

TEST_F(TuntapTest, UDPSegmentRejectsBelowMinimumIPv4MTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct Case {
    const char* name;
    int pmtud;
    in_addr_t destination;
    uint32_t route_mtu;
    bool want_success;
  };
  const Case cases[] = {
      {"do with route MTU 60", IP_PMTUDISC_DO, htonl(0x0a000002), 60, false},
      {"want with route MTU 60", IP_PMTUDISC_WANT, htonl(0x0a000003), 60,
       false},
      {"probe with route MTU 60", IP_PMTUDISC_PROBE, htonl(0x0a000004), 60,
       true},
      {"interface with route MTU 60", IP_PMTUDISC_INTERFACE, htonl(0x0a000005),
       60, true},
      {"omit with route MTU 60", IP_PMTUDISC_OMIT, htonl(0x0a000006), 60, true},
      {"do with route MTU 68", IP_PMTUDISC_DO, htonl(0x0a000007), 68, true},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    auto request =
        MakeRouteWithMetrics(link.index, AF_INET, &c.destination,
                             {IntegerRouteMetric(RTAX_MTU, c.route_mtu)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in remote = {
        .sin_family = AF_INET,
        .sin_port = htons(42),
        .sin_addr = {.s_addr = c.destination},
    };
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    ASSERT_THAT(setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &c.pmtud,
                           sizeof(c.pmtud)),
                SyscallSucceeds());
    int gso_size = 1;
    ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size,
                           sizeof(gso_size)),
                SyscallSucceeds());
    std::vector<char> data(2);
    const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
    std::string arp_reply =
        CreateArpPacket(kMacB, c.destination, kMacA, kTapIPAddr);
    std::vector<CapturedUDP> packets;
    if (c.want_success) {
      EXPECT_THAT(sent, SyscallSucceedsWithValue(data.size()));
      if (sent < 0) {
        continue;
      }
      ASSERT_NO_FATAL_FAILURE(
          ReadUDPPackets(fd.get(), 2, c.destination, arp_reply, &packets));
      ASSERT_EQ(packets.size(), 2u);
      for (const auto& packet : packets) {
        EXPECT_EQ(packet.frame_size, sizeof(iphdr) + sizeof(udphdr) + 1);
      }
      continue;
    }
    if (sent >= 0) {
      ASSERT_NO_FATAL_FAILURE(
          ReadUDPPackets(fd.get(), 2, c.destination, arp_reply, &packets));
    }
    EXPECT_THAT(sent, SyscallFailsWithErrno(ENETUNREACH));
    if (sent < 0) {
      ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), c.destination));
    }
  }
}

TEST_F(TuntapTest, UDPSegmentHeaderSizedRouteMTUFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  for (const int family : {AF_INET, AF_INET6}) {
    SCOPED_TRACE(family);
    const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
        kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
    ASSERT_EQ(link.mtu, 1500u);
    FileDescriptor nlsk =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
    in_addr_t destination4;
    struct in6_addr destination6;
    ASSERT_EQ(inet_pton(AF_INET, "203.0.113.2", &destination4), 1);
    ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination6), 1);
    const void* destination = family == AF_INET
                                  ? static_cast<const void*>(&destination4)
                                  : static_cast<const void*>(&destination6);
    const uint32_t route_mtu = family == AF_INET ? 20 : 40;
    auto request =
        MakeRouteWithMetrics(link.index, family, destination,
                             {IntegerRouteMetric(RTAX_MTU, route_mtu)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(family, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in remote4 = {
        .sin_family = AF_INET,
        .sin_port = htons(42),
        .sin_addr = {.s_addr = destination4},
    };
    struct sockaddr_in6 remote6 = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(42),
        .sin6_addr = destination6,
    };
    if (family == AF_INET6) {
      struct in6_addr local_addr;
      ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
      ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64,
                                       &local_addr, sizeof(local_addr)));
      struct sockaddr_in6 local = {
          .sin6_family = AF_INET6,
          .sin6_port = htons(42),
          .sin6_addr = local_addr,
      };
      BindIPv6WhenAssigned(sock.get(), local);
    }
    ASSERT_THAT(
        connect(sock.get(),
                family == AF_INET ? AsSockAddr(&remote4) : AsSockAddr(&remote6),
                family == AF_INET ? sizeof(remote4) : sizeof(remote6)),
        SyscallSucceeds());
    int gso_size = 100;
    ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size,
                           sizeof(gso_size)),
                SyscallSucceeds());
    std::vector<char> data(200);
    EXPECT_THAT(
        send(sock.get(), data.data(), data.size(), 0),
        SyscallFailsWithErrno(family == AF_INET ? ENETUNREACH : EMSGSIZE));
    if (family == AF_INET) {
      ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), destination4));
    } else {
      ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), destination6));
    }
  }
}

TEST_F(TuntapTest, ConnectedUDPRouteReplacementIPv4) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = kTapPeerIPAddr;
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 1500)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  std::string arp_reply =
      CreateArpPacket(kMacB, destination, kMacA, kTapIPAddr);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, destination, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
  for (const auto& packet : packets) {
    EXPECT_EQ(packet.frame_size, 1428);
  }

  request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                 {IntegerRouteMetric(RTAX_MTU, 1280)});
  ReplaceRouteWithMetrics(nlsk, 2, request);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (sent >= 0) {
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 2, destination, arp_reply, &packets));
  }
  EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
  if (sent < 0) {
    ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), destination));
  }
}

TEST_F(TuntapTest, ConnectedUDPRouteReplacementWANTLock) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0x0a000003);
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 1500)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_WANT;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 600;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(1200);
  std::string arp_reply =
      CreateArpPacket(kMacB, destination, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  for (const bool want_df : {true, false}) {
    SCOPED_TRACE(want_df);
    if (!want_df) {
      request =
          MakeRouteWithMetrics(link.index, AF_INET, &destination,
                               {IntegerRouteMetric(RTAX_MTU, 1280),
                                IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU)});
      ReplaceRouteWithMetrics(nlsk, 2, request);
    }
    ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
                SyscallSucceedsWithValue(data.size()));
    ASSERT_NO_FATAL_FAILURE(
        ReadUDPPackets(fd.get(), 2, destination, arp_reply, &packets));
    ASSERT_EQ(packets.size(), 2u);
    for (const auto& packet : packets) {
      EXPECT_EQ((ntohs(packet.ip.frag_off) & IP_DF) != 0, want_df);
    }
  }
}

TEST_F(TuntapTest, ConnectedUDPRouteReplacementIPv6) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  struct in6_addr local_addr;
  struct in6_addr peer_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &peer_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  auto request = MakeRouteWithMetrics(link.index, AF_INET6, &peer_addr,
                                      {IntegerRouteMetric(RTAX_MTU, 1500)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = peer_addr,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int gso_size = 1400;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(2800);
  std::string neighbor_advert =
      CreateNeighborAdvertisement(peer_addr, local_addr);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 2, peer_addr,
                                             neighbor_advert, &packet_sizes));
  ASSERT_EQ(packet_sizes.size(), 2u);
  for (const ssize_t size : packet_sizes) {
    EXPECT_EQ(size, 1448);
  }

  request = MakeRouteWithMetrics(link.index, AF_INET6, &peer_addr,
                                 {IntegerRouteMetric(RTAX_MTU, 1280)});
  ReplaceRouteWithMetrics(nlsk, 2, request);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (sent >= 0) {
    ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 2, peer_addr,
                                               neighbor_advert, &packet_sizes));
  }
  EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
  if (sent < 0) {
    ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), peer_addr));
  }
}

TEST_F(TuntapTest, RouteMTUReportedInDumpAndNotification) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  for (const int family : {AF_INET, AF_INET6}) {
    SCOPED_TRACE(family);
    const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
        kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
    struct sockaddr_nl group = {};
    group.nl_family = AF_NETLINK;
    group.nl_groups = family == AF_INET ? RTMGRP_IPV4_ROUTE : RTMGRP_IPV6_ROUTE;
    FileDescriptor route_fd =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE, &group));
    FileDescriptor nlsk =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
    in_addr_t destination4;
    struct in6_addr destination6;
    ASSERT_EQ(inet_pton(AF_INET, "203.0.113.2", &destination4), 1);
    ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination6), 1);
    const void* destination = family == AF_INET
                                  ? static_cast<const void*>(&destination4)
                                  : static_cast<const void*>(&destination6);
    auto request = MakeRouteWithMetrics(link.index, family, destination,
                                        {IntegerRouteMetric(RTAX_MTU, 1280)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
    hdr->nlmsg_type = RTM_GETROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST;
    hdr->nlmsg_seq = 2;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, request.data(), request.size(),
        [&](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 1280); }));
    const std::vector<char> notification = ReadRouteNotification(route_fd);
    ASSERT_FALSE(notification.empty());
    ExpectRouteMTU(
        reinterpret_cast<const struct nlmsghdr*>(notification.data()), 1280);
  }
}

TEST_F(TuntapTest, RouteMTULockReportedInDumpAndNotification) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  for (const int family : {AF_INET, AF_INET6}) {
    SCOPED_TRACE(family);
    const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
        kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
    struct sockaddr_nl group = {};
    group.nl_family = AF_NETLINK;
    group.nl_groups = family == AF_INET ? RTMGRP_IPV4_ROUTE : RTMGRP_IPV6_ROUTE;
    FileDescriptor route_fd =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE, &group));
    FileDescriptor nlsk =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
    in_addr_t destination4;
    struct in6_addr destination6;
    ASSERT_EQ(inet_pton(AF_INET, "203.0.113.2", &destination4), 1);
    ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination6), 1);
    const void* destination = family == AF_INET
                                  ? static_cast<const void*>(&destination4)
                                  : static_cast<const void*>(&destination6);
    auto request =
        MakeRouteWithMetrics(link.index, family, destination,
                             {IntegerRouteMetric(RTAX_MTU, 1280),
                              IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    auto expect_metrics = [](const struct nlmsghdr* hdr) {
      ExpectRouteMetric(hdr, RTAX_MTU, 1280);
      ExpectRouteMetric(hdr, RTAX_LOCK, 1 << RTAX_MTU);
    };
    auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
    hdr->nlmsg_type = RTM_GETROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST;
    hdr->nlmsg_seq = 2;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, request.data(), request.size(), expect_metrics));
    const std::vector<char> notification = ReadRouteNotification(route_fd);
    ASSERT_FALSE(notification.empty());
    expect_metrics(
        reinterpret_cast<const struct nlmsghdr*>(notification.data()));
  }
}

TEST_F(TuntapTest, RouteMetricsRequireIntegerValues) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb007102);
  auto malformed =
      MakeRouteWithMetrics(link.index, AF_INET, &destination, {{RTAX_MTU, {}}});
  EXPECT_EQ(
      NetlinkRequestAckOrError(nlsk, 1, malformed.data(), malformed.size())
          .errno_value(),
      EINVAL);
  ExpectRouteNotFound(nlsk, link.index, AF_INET, &destination);

  auto valid = MakeRouteWithMetrics(
      link.index, AF_INET, &destination,
      {{RTAX_UNSPEC, {}}, IntegerRouteMetric(RTAX_MTU, 1280)});
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(valid.data());
  hdr->nlmsg_seq = 2;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 2, valid.data(), valid.size()));
  hdr->nlmsg_type = RTM_GETROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST;
  hdr->nlmsg_seq = 3;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      nlsk, valid.data(), valid.size(),
      [&](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 1280); }));
}

TEST_F(TuntapTest, RouteMetricsRejectUnsupportedMetrics) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const std::vector<char> cubic = {'c', 'u', 'b', 'i', 'c', '\0'};
  const struct Case {
    const char* name;
    in_addr_t destination;
    RouteMetric metric;
  } cases[] = {
      {"advertised MSS", htonl(0xcb007150),
       IntegerRouteMetric(RTAX_ADVMSS, 1400)},
      {"congestion control", htonl(0xcb007151), {RTAX_CC_ALGO, cubic}},
      {"window", htonl(0xcb007152), IntegerRouteMetric(RTAX_WINDOW, 4096)},
      {"RTT", htonl(0xcb007153), IntegerRouteMetric(RTAX_RTT, 100)},
      {"RTT variance", htonl(0xcb007154), IntegerRouteMetric(RTAX_RTTVAR, 100)},
      {"SSTHRESH", htonl(0xcb007155), IntegerRouteMetric(RTAX_SSTHRESH, 10)},
      {"congestion window", htonl(0xcb007156),
       IntegerRouteMetric(RTAX_CWND, 10)},
      {"reordering", htonl(0xcb007157),
       IntegerRouteMetric(RTAX_REORDERING, 10)},
      {"hop limit", htonl(0xcb007158), IntegerRouteMetric(RTAX_HOPLIMIT, 64)},
      {"initial congestion window", htonl(0xcb007159),
       IntegerRouteMetric(RTAX_INITCWND, 10)},
      {"minimum RTO", htonl(0xcb00715a), IntegerRouteMetric(RTAX_RTO_MIN, 100)},
      {"initial receive window", htonl(0xcb00715b),
       IntegerRouteMetric(RTAX_INITRWND, 10)},
      {"quick ACK", htonl(0xcb00715c), IntegerRouteMetric(RTAX_QUICKACK, 1)},
      {"TCP Fast Open without a cookie", htonl(0xcb00715d),
       IntegerRouteMetric(RTAX_FASTOPEN_NO_COOKIE, 1)},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    auto request =
        MakeRouteWithMetrics(link.index, AF_INET, &c.destination,
                             {c.metric, IntegerRouteMetric(RTAX_MTU, 1280),
                              IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU)});
    const PosixError err =
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size());
    if (IsRunningOnGvisor()) {
      EXPECT_EQ(err.errno_value(), EOPNOTSUPP);
      ExpectRouteNotFound(nlsk, link.index, AF_INET, &c.destination);
      continue;
    }
    ASSERT_NO_ERRNO(err);
    auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
    hdr->nlmsg_type = RTM_GETROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST;
    hdr->nlmsg_seq = 2;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, request.data(), request.size(), [](const struct nlmsghdr* hdr) {
          ExpectRouteMetric(hdr, RTAX_MTU, 1280);
          ExpectRouteMetric(hdr, RTAX_LOCK, 1 << RTAX_MTU);
        }));
  }
}

TEST_F(TuntapTest, RouteMetricsRejectUnsupportedDelete) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb007160);
  auto installed = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                        {IntegerRouteMetric(RTAX_MTU, 1280)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, installed.data(), installed.size()));

  auto rejected_delete =
      MakeRouteWithMetrics(link.index, AF_INET, &destination,
                           {IntegerRouteMetric(RTAX_WINDOW, 4096)});
  auto* delete_hdr = reinterpret_cast<struct nlmsghdr*>(rejected_delete.data());
  delete_hdr->nlmsg_type = RTM_DELROUTE;
  delete_hdr->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  delete_hdr->nlmsg_seq = 2;
  const PosixError err = NetlinkRequestAckOrError(
      nlsk, 2, rejected_delete.data(), rejected_delete.size());
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(err.errno_value(), EOPNOTSUPP);
    auto* installed_hdr = reinterpret_cast<struct nlmsghdr*>(installed.data());
    installed_hdr->nlmsg_type = RTM_GETROUTE;
    installed_hdr->nlmsg_flags = NLM_F_REQUEST;
    installed_hdr->nlmsg_seq = 3;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, installed.data(), installed.size(),
        [](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 1280); }));
    return;
  }
  EXPECT_EQ(err.errno_value(), ESRCH);
  auto* installed_hdr = reinterpret_cast<struct nlmsghdr*>(installed.data());
  installed_hdr->nlmsg_type = RTM_GETROUTE;
  installed_hdr->nlmsg_flags = NLM_F_REQUEST;
  installed_hdr->nlmsg_seq = 3;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      nlsk, installed.data(), installed.size(),
      [](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 1280); }));
}

TEST_F(TuntapTest, RouteMetricsAcceptNestedFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  for (const auto& c : std::vector<std::pair<in_addr_t, bool>>{
           {htonl(0xcb007130), true},
           {htonl(0xcb007131), false},
       }) {
    const bool outer_flag = c.second;
    SCOPED_TRACE(outer_flag);
    auto request = MakeRouteWithMetrics(link.index, AF_INET, &c.first,
                                        {IntegerRouteMetric(RTAX_MTU, 1280)});
    SetRouteMetricFlagsForTest(request, outer_flag ? NLA_F_NESTED : 0,
                               NLA_F_NESTED);
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
    hdr->nlmsg_type = RTM_GETROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST;
    hdr->nlmsg_seq = 2;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, request.data(), request.size(),
        [&](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 1280); }));
  }
}

TEST_F(TuntapTest, RouteDeleteMTUMustMatch) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  struct sockaddr_nl group = {};
  group.nl_family = AF_NETLINK;
  group.nl_groups = RTMGRP_IPV4_ROUTE;
  FileDescriptor route_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE, &group));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const std::vector<RouteMetric> installed_metrics = {
      IntegerRouteMetric(RTAX_MTU, 1280)};

  const in_addr_t exact_destination = htonl(0xcb007140);
  auto exact = MakeRouteWithMetrics(link.index, AF_INET, &exact_destination,
                                    installed_metrics);
  SetRouteMetricFlagsForTest(exact, 0, NLA_F_NESTED);
  AddRouteForDeleteTest(nlsk, route_fd, exact, 1);
  SetRouteDeleteRequestForTest(exact, 2);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 2, exact.data(), exact.size()));
  ExpectRouteNotificationType(ReadRouteNotification(route_fd), RTM_DELROUTE);
  ExpectRouteNotFound(nlsk, link.index, AF_INET, &exact_destination);

  const in_addr_t mismatch_destination = htonl(0xcb007141);
  auto installed = MakeRouteWithMetrics(
      link.index, AF_INET, &mismatch_destination, installed_metrics);
  SetRouteMetricFlagsForTest(installed, NLA_F_NESTED, NLA_F_NESTED);
  AddRouteForDeleteTest(nlsk, route_fd, installed, 3);
  auto mismatch =
      MakeRouteWithMetrics(link.index, AF_INET, &mismatch_destination,
                           {IntegerRouteMetric(RTAX_MTU, 1400)});
  SetRouteMetricFlagsForTest(mismatch, NLA_F_NESTED, NLA_F_NESTED);
  SetRouteDeleteRequestForTest(mismatch, 4);
  EXPECT_EQ(NetlinkRequestAckOrError(nlsk, 4, mismatch.data(), mismatch.size())
                .errno_value(),
            ESRCH);
  const std::vector<char> notification = ReadRouteNotification(route_fd);
  EXPECT_TRUE(notification.empty())
      << "RTAX_MTU mismatch emitted a deletion notification";
  ExpectRouteMetricsForTest(nlsk, link.index, mismatch_destination,
                            installed_metrics, 5);
}

TEST_F(TuntapTest, RouteDeleteMTULockMustMatch) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  struct sockaddr_nl group = {};
  group.nl_family = AF_NETLINK;
  group.nl_groups = RTMGRP_IPV4_ROUTE;
  FileDescriptor route_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE, &group));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const std::vector<RouteMetric> installed_metrics = {
      IntegerRouteMetric(RTAX_MTU, 1280),
      IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU)};

  const in_addr_t exact_destination = htonl(0xcb007142);
  auto exact = MakeRouteWithMetrics(link.index, AF_INET, &exact_destination,
                                    installed_metrics);
  SetRouteMetricFlagsForTest(exact, 0, NLA_F_NESTED);
  AddRouteForDeleteTest(nlsk, route_fd, exact, 1);
  SetRouteDeleteRequestForTest(exact, 2);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 2, exact.data(), exact.size()));
  ExpectRouteNotificationType(ReadRouteNotification(route_fd), RTM_DELROUTE);
  ExpectRouteNotFound(nlsk, link.index, AF_INET, &exact_destination);

  const in_addr_t mismatch_destination = htonl(0xcb007143);
  auto installed = MakeRouteWithMetrics(
      link.index, AF_INET, &mismatch_destination, installed_metrics);
  SetRouteMetricFlagsForTest(installed, NLA_F_NESTED, NLA_F_NESTED);
  AddRouteForDeleteTest(nlsk, route_fd, installed, 3);
  auto mismatch = MakeRouteWithMetrics(
      link.index, AF_INET, &mismatch_destination,
      {IntegerRouteMetric(RTAX_MTU, 1280), IntegerRouteMetric(RTAX_LOCK, 0)});
  SetRouteMetricFlagsForTest(mismatch, NLA_F_NESTED, NLA_F_NESTED);
  SetRouteDeleteRequestForTest(mismatch, 4);
  EXPECT_EQ(NetlinkRequestAckOrError(nlsk, 4, mismatch.data(), mismatch.size())
                .errno_value(),
            ESRCH);
  const std::vector<char> notification = ReadRouteNotification(route_fd);
  EXPECT_TRUE(notification.empty())
      << "RTAX_LOCK mismatch emitted a deletion notification";
  ExpectRouteMetricsForTest(nlsk, link.index, mismatch_destination,
                            installed_metrics, 5);
}

TEST_F(TuntapTest, RouteDeleteWithoutMetricsIgnoresInstalledMetrics) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  struct sockaddr_nl group = {};
  group.nl_family = AF_NETLINK;
  group.nl_groups = RTMGRP_IPV4_ROUTE;
  FileDescriptor route_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE, &group));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb007144);
  auto installed =
      MakeRouteWithMetrics(link.index, AF_INET, &destination,
                           {IntegerRouteMetric(RTAX_MTU, 1280),
                            IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU)});
  AddRouteForDeleteTest(nlsk, route_fd, installed, 1);
  auto without_metrics =
      MakeRouteWithoutMetrics(link.index, AF_INET, &destination);
  SetRouteDeleteRequestForTest(without_metrics, 2);
  ASSERT_NO_ERRNO(NetlinkRequestAckOrError(nlsk, 2, without_metrics.data(),
                                           without_metrics.size()));
  ExpectRouteNotificationType(ReadRouteNotification(route_fd), RTM_DELROUTE);
  ExpectRouteNotFound(nlsk, link.index, AF_INET, &destination);
}

TEST_F(TuntapTest, RawIPv6MTUDiscoverRoundTrips) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  for (const int pmtud : {IP_PMTUDISC_INTERFACE, IP_PMTUDISC_OMIT}) {
    SCOPED_TRACE(pmtud);
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_RAW, IPPROTO_UDP));
    ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                           sizeof(pmtud)),
                SyscallSucceeds());
    int got = -1;
    socklen_t got_len = sizeof(got);
    ASSERT_THAT(
        getsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &got, &got_len),
        SyscallSucceeds());
    EXPECT_EQ(got, pmtud);
  }
}

TEST_F(TuntapTest, RouteMetricsRejectInvalidTypesAndCongestionControl) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  std::vector<char> invalid_name;
  const std::string name = "not-a-real-congestion-control";
  invalid_name.assign(name.begin(), name.end());
  invalid_name.push_back('\0');
  const struct Case {
    const char* name;
    in_addr_t destination;
    std::vector<RouteMetric> metrics;
  } cases[] = {
      {"metric above RTAX_MAX",
       htonl(0xcb007110),
       {IntegerRouteMetric(RTAX_MAX + 1, 1234)}},
      {"unknown congestion control",
       htonl(0xcb007111),
       {{RTAX_CC_ALGO, invalid_name}}},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    auto request =
        MakeRouteWithMetrics(link.index, AF_INET, &c.destination, c.metrics);
    EXPECT_EQ(NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size())
                  .errno_value(),
              EINVAL);
    ExpectRouteNotFound(nlsk, link.index, AF_INET, &c.destination);
  }
}

TEST_F(TuntapTest, RouteMetricsValidateFeatures) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t invalid_destination = htonl(0xcb007120);
  auto invalid =
      MakeRouteWithMetrics(link.index, AF_INET, &invalid_destination,
                           {IntegerRouteMetric(RTAX_FEATURES, 0xffffffff)});
  EXPECT_EQ(NetlinkRequestAckOrError(nlsk, 1, invalid.data(), invalid.size())
                .errno_value(),
            EINVAL);
  ExpectRouteNotFound(nlsk, link.index, AF_INET, &invalid_destination);

  for (const auto& c : std::vector<std::pair<in_addr_t, uint32_t>>{
           {htonl(0xcb007121), 0},
           {htonl(0xcb007122), RTAX_FEATURE_MASK},
       }) {
    SCOPED_TRACE(c.second);
    auto valid =
        MakeRouteWithMetrics(link.index, AF_INET, &c.first,
                             {IntegerRouteMetric(RTAX_FEATURES, c.second)});
    auto* hdr = reinterpret_cast<struct nlmsghdr*>(valid.data());
    hdr->nlmsg_seq = 2;
    const PosixError err =
        NetlinkRequestAckOrError(nlsk, 2, valid.data(), valid.size());
    if (IsRunningOnGvisor()) {
      EXPECT_EQ(err.errno_value(), EOPNOTSUPP);
      ExpectRouteNotFound(nlsk, link.index, AF_INET, &c.first);
      continue;
    }
    ASSERT_NO_ERRNO(err);
    hdr->nlmsg_type = RTM_GETROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST;
    hdr->nlmsg_seq = 3;
    bool installed = false;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, valid.data(), valid.size(), [&](const struct nlmsghdr* hdr) {
          EXPECT_EQ(hdr->nlmsg_type, RTM_NEWROUTE);
          installed = true;
        }));
    EXPECT_TRUE(installed);
  }
}

TEST_F(TuntapTest, RouteMTUIsClamped) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t dump_destination = htonl(0xcb007102);
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &dump_destination,
                                      {IntegerRouteMetric(RTAX_MTU, 65521)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  hdr->nlmsg_type = RTM_GETROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST;
  hdr->nlmsg_seq = 2;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      nlsk, request.data(), request.size(),
      [&](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 65520); }));

  const in_addr_t send_destination = htonl(0xcb007103);
  auto send_route = MakeRouteWithMetrics(link.index, AF_INET, &send_destination,
                                         {IntegerRouteMetric(RTAX_MTU, 65535)});
  hdr = reinterpret_cast<struct nlmsghdr*>(send_route.data());
  hdr->nlmsg_seq = 3;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 3, send_route.data(), send_route.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = send_destination},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int gso_size = 65500;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  std::vector<char> data(65507);
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), send_destination));
}

struct NotificationResult {
  std::atomic<bool> done = false;
  std::atomic<bool> empty = false;
  FileDescriptor* fd;
  int release_fd = -1;
  std::atomic<bool>* started = nullptr;
  std::atomic<bool>* exited = nullptr;
};

void MarkNotificationWorkerExited(void* arg) {
  auto* exited = static_cast<std::atomic<bool>*>(arg);
  if (exited != nullptr) {
    exited->store(true);
  }
}

void* ReadNotificationForTest(void* arg) {
  auto* result = static_cast<NotificationResult*>(arg);
  pthread_cleanup_push(MarkNotificationWorkerExited, result->exited);
  if (result->release_fd >= 0) {
    result->started->store(true);
    char release;
    const ssize_t n =
        RetryEINTR(read)(result->release_fd, &release, sizeof(release));
    EXPECT_THAT(n, SyscallSucceedsWithValue(sizeof(release)));
  }
  const std::vector<char> notification = ReadRouteNotification(*result->fd);
  result->empty = notification.empty();
  result->done = true;
  pthread_cleanup_pop(1);
  return nullptr;
}

void FinishNotificationWorker(pthread_t worker, NotificationResult& result,
                              std::atomic<bool>* terminated) {
  if (!result.done) {
    const int cancel_result = pthread_cancel(worker);
    EXPECT_TRUE(cancel_result == 0 || cancel_result == ESRCH)
        << "pthread_cancel returned " << cancel_result;
    if (cancel_result != 0 && cancel_result != ESRCH) {
      return;
    }
  }
  const int join_result = pthread_join(worker, nullptr);
  EXPECT_EQ(join_result, 0);
  if (terminated != nullptr) {
    terminated->store(join_result == 0);
  }
}

TEST_F(TuntapTest, RouteNotificationTimeoutDoesNotBlock) {
  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  NotificationResult result = {.fd = &fd};
  pthread_t worker;
  ASSERT_EQ(pthread_create(&worker, nullptr, ReadNotificationForTest, &result),
            0);
  Cleanup cleanup([&] { FinishNotificationWorker(worker, result, nullptr); });
  for (int i = 0; i < 200 && !result.done; ++i) {
    ASSERT_THAT(RetryEINTR(poll)(nullptr, 0, 10), SyscallSucceedsWithValue(0));
  }
  EXPECT_TRUE(result.done)
      << "route notification did not return within two seconds";
  EXPECT_TRUE(result.empty);
}

void RunNotificationLifetimeProbe(int release_fd, pthread_t* worker,
                                  std::atomic<bool>* started,
                                  std::atomic<bool>* exited,
                                  std::atomic<bool>* terminated) {
  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  NotificationResult result = {
      .fd = &fd,
      .release_fd = release_fd,
      .started = started,
      .exited = exited,
  };
  ASSERT_EQ(pthread_create(worker, nullptr, ReadNotificationForTest, &result),
            0);
  Cleanup cleanup(
      [&] { FinishNotificationWorker(*worker, result, terminated); });
  for (int i = 0; i < 200 && !started->load(); ++i) {
    ASSERT_THAT(RetryEINTR(poll)(nullptr, 0, 10), SyscallSucceedsWithValue(0));
  }
  ASSERT_TRUE(started->load());
}

TEST_F(TuntapTest, RouteNotificationWorkerEndsBeforeOwnedState) {
  int release_fds[2];
  ASSERT_THAT(pipe(release_fds), SyscallSucceeds());
  std::atomic<bool> started = false;
  std::atomic<bool> exited = false;
  std::atomic<bool> terminated = false;
  pthread_t worker;
  ASSERT_NO_FATAL_FAILURE(RunNotificationLifetimeProbe(
      release_fds[0], &worker, &started, &exited, &terminated));
  EXPECT_TRUE(terminated);
  if (!terminated) {
    EXPECT_EQ(pthread_cancel(worker), 0);
    for (int i = 0; i < 200 && !exited; ++i) {
      ASSERT_THAT(RetryEINTR(poll)(nullptr, 0, 10),
                  SyscallSucceedsWithValue(0));
    }
  }
  EXPECT_TRUE(exited);
  if (!exited) {
    return;
  }
  EXPECT_THAT(close(release_fds[0]), SyscallSucceeds());
  EXPECT_THAT(close(release_fds[1]), SyscallSucceeds());
}

TEST_F(TuntapTest, UDPSegmentProbeErrorInfoUsesDeviceMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  for (const int family : {AF_INET, AF_INET6}) {
    SCOPED_TRACE(family);
    const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
        kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
    ASSERT_EQ(link.mtu, 1500u);
    FileDescriptor nlsk =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
    in_addr_t destination4;
    struct in6_addr destination6;
    ASSERT_EQ(inet_pton(AF_INET, "203.0.113.2", &destination4), 1);
    ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination6), 1);
    const void* destination = family == AF_INET
                                  ? static_cast<const void*>(&destination4)
                                  : static_cast<const void*>(&destination6);
    auto request = MakeRouteWithMetrics(link.index, family, destination,
                                        {IntegerRouteMetric(RTAX_MTU, 1280)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(family, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in remote4 = {
        .sin_family = AF_INET,
        .sin_port = htons(42),
        .sin_addr = {.s_addr = destination4},
    };
    struct sockaddr_in6 remote6 = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(42),
        .sin6_addr = destination6,
    };
    if (family == AF_INET6) {
      struct in6_addr local_addr;
      ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
      ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64,
                                       &local_addr, sizeof(local_addr)));
      struct sockaddr_in6 local = {
          .sin6_family = AF_INET6,
          .sin6_port = htons(42),
          .sin6_addr = local_addr,
      };
      BindIPv6WhenAssigned(sock.get(), local);
    }
    ASSERT_THAT(
        connect(sock.get(),
                family == AF_INET ? AsSockAddr(&remote4) : AsSockAddr(&remote6),
                family == AF_INET ? sizeof(remote4) : sizeof(remote6)),
        SyscallSucceeds());
    int pmtud = IP_PMTUDISC_PROBE;
    ASSERT_THAT(
        setsockopt(sock.get(), family == AF_INET ? SOL_IP : SOL_IPV6,
                   family == AF_INET ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER,
                   &pmtud, sizeof(pmtud)),
        SyscallSucceeds());
    int one = 1;
    ASSERT_THAT(setsockopt(sock.get(), family == AF_INET ? SOL_IP : SOL_IPV6,
                           family == AF_INET ? IP_RECVERR : IPV6_RECVERR, &one,
                           sizeof(one)),
                SyscallSucceeds());
    std::vector<char> data(family == AF_INET ? 65508 : 65528);
    EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
                SyscallFailsWithErrno(EMSGSIZE));
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(ReadErrorInfo(sock.get())), 1500u);
  }
}

TEST_F(TuntapTest, UDPSegmentDFMatchesPMTUDiscovery) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  struct Case {
    const char* name;
    int pmtud;
    size_t payload_size;
    uint16_t gso_size;
    bool want_df;
    int writes;
    uint32_t route_mtu = 0;
    bool mtu_locked = false;
    uint32_t destination_host = 0x0a000002;
  };
  const Case cases[] = {
      {"want with two aggregates larger than the MTU", IP_PMTUDISC_WANT, 2800,
       1400, false, 2},
      {"do with an aggregate larger than the MTU", IP_PMTUDISC_DO, 2800, 1400,
       true, 1},
      {"want with an aggregate within the MTU", IP_PMTUDISC_WANT, 1400, 700,
       true, 1},
      {"want with a locked route MTU", IP_PMTUDISC_WANT, 1200, 600, false, 1,
       1280, true, 0x0a000003},
      {"want with an unlocked route MTU", IP_PMTUDISC_WANT, 1200, 600, true, 1,
       1280, false, 0x0a000004},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const in_addr_t destination = htonl(c.destination_host);
    if (c.route_mtu != 0) {
      std::vector<RouteMetric> metrics = {
          IntegerRouteMetric(RTAX_MTU, c.route_mtu)};
      if (c.mtu_locked) {
        metrics.push_back(IntegerRouteMetric(RTAX_LOCK, 1 << RTAX_MTU));
      }
      auto request =
          MakeRouteWithMetrics(link.index, AF_INET, &destination, metrics);
      ASSERT_NO_ERRNO(
          NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    }
    struct sockaddr_in remote = {
        .sin_family = AF_INET,
        .sin_port = htons(42),
        .sin_addr = {.s_addr = destination},
    };
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    std::string arp_rep =
        CreateArpPacket(kMacB, destination, kMacA, kTapIPAddr);
    ASSERT_THAT(setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &c.pmtud,
                           sizeof(c.pmtud)),
                SyscallSucceeds());
    int gso_size = c.gso_size;
    ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size,
                           sizeof(gso_size)),
                SyscallSucceeds());
    std::vector<char> data(c.payload_size);
    for (int i = 0; i < c.writes; ++i) {
      ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
                  SyscallSucceedsWithValue(data.size()));
    }

    // The TAP device has no virtio net header, so the stack performs software
    // segmentation before writing these frames.
    std::vector<uint16_t> ids;
    int segments = 0;
    while (segments < 2 * c.writes) {
      struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
      ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
      ASSERT_EQ(pfd.revents, POLLIN);
      std::vector<char> frame(4096);
      const ssize_t n = read(fd.get(), frame.data(), frame.size());
      ASSERT_THAT(n, SyscallSucceeds());
      ASSERT_GE(n, static_cast<ssize_t>(sizeof(pihdr)));
      pihdr pi;
      memcpy(&pi, frame.data(), sizeof(pi));
      if (pi.pi_protocol == htons(ETH_P_ARP)) {
        ASSERT_THAT(write(fd.get(), arp_rep.data(), arp_rep.size()),
                    SyscallSucceedsWithValue(arp_rep.size()));
        continue;
      }
      if (pi.pi_protocol != htons(ETH_P_IP)) {
        continue;
      }
      constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
      ASSERT_GE(
          n, static_cast<ssize_t>(kIPOffset + sizeof(iphdr) + sizeof(udphdr)));
      iphdr ip;
      memcpy(&ip, frame.data() + kIPOffset, sizeof(ip));
      if (ip.protocol != IPPROTO_UDP || ip.daddr != destination) {
        continue;
      }
      EXPECT_EQ(ip.ihl, 5);
      EXPECT_EQ(ntohs(ip.tot_len), c.gso_size + sizeof(iphdr) + sizeof(udphdr));
      EXPECT_EQ((ntohs(ip.frag_off) & IP_DF) != 0, c.want_df)
          << "segment " << segments;
      ids.push_back(ntohs(ip.id));
      udphdr udp;
      memcpy(&udp, frame.data() + kIPOffset + sizeof(iphdr), sizeof(udp));
      EXPECT_EQ(ntohs(udp.len), c.gso_size + sizeof(udphdr));
      ++segments;
    }
    if (c.writes > 1) {
      ASSERT_EQ(ids.size(), 4u);
      EXPECT_EQ(ids[1], static_cast<uint16_t>(ids[0] + 1));
      EXPECT_EQ(ids[2], ids[1]);
      EXPECT_EQ(ids[3], static_cast<uint16_t>(ids[2] + 1))
          << "IPv4 IDs " << ::testing::PrintToString(ids);
    }
  }
}

TEST_F(TuntapTest, TUNNoPacketInfo) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Interface creation.
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));

  struct ifreq ifr_set = {};
  ifr_set.ifr_flags = IFF_TUN | IFF_NO_PI;
  strncpy(ifr_set.ifr_name, kTunName, IFNAMSIZ);
  EXPECT_THAT(ioctl(fd.get(), TUNSETIFF, &ifr_set), SyscallSucceeds());

  // Interface setup.
  auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(kTunName));
  EXPECT_EQ(link.flags & IFF_MULTICAST, IFF_MULTICAST);
  const struct in_addr dev_ipv4_addr = {.s_addr = kTapIPAddr};
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  EXPECT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET, 24,
                                   &dev_ipv4_addr, sizeof(dev_ipv4_addr)));

  ping_ip_pkt ping_req = CreatePingIPPacket(kTapPeerIPAddr, kTapIPAddr);

  // Send ICMP query
  EXPECT_THAT(write(fd.get(), &ping_req, sizeof(ping_req)),
              SyscallSucceedsWithValue(sizeof(ping_req)));

  // Receive loop to process inbound packets.
  while (1) {
    ping_ip_pkt ping_resp = {};
    EXPECT_THAT(read(fd.get(), &ping_resp, sizeof(ping_req)),
                SyscallSucceedsWithValue(sizeof(ping_req)));

    // Process ping response packet.
    if (!memcmp(&ping_resp.ip.saddr, &ping_req.ip.daddr, kIPLen) &&
        !memcmp(&ping_resp.ip.daddr, &ping_req.ip.saddr, kIPLen) &&
        ping_resp.icmp.type == 0 && ping_resp.icmp.code == 0) {
      // Ends and passes the test.
      break;
    }
  }
}

TEST_F(TuntapTest, RouteDeleteUsesSuppliedMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  for (const uint32_t supplied_mtu : {65521u, 65535u}) {
    SCOPED_TRACE(supplied_mtu);
    const in_addr_t destination = htonl(0xcb007180 + supplied_mtu - 65521);
    auto request =
        MakeRouteWithMetrics(link.index, AF_INET, &destination,
                             {IntegerRouteMetric(RTAX_MTU, supplied_mtu)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
    hdr->nlmsg_type = RTM_GETROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST;
    hdr->nlmsg_seq = 2;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        nlsk, request.data(), request.size(),
        [&](const struct nlmsghdr* hdr) { ExpectRouteMTU(hdr, 65520); }));
    SetRouteDeleteRequestForTest(request, 3);
    EXPECT_EQ(NetlinkRequestAckOrError(nlsk, 3, request.data(), request.size())
                  .errno_value(),
              ESRCH);
    ExpectRouteMetricsForTest(nlsk, link.index, destination,
                              {IntegerRouteMetric(RTAX_MTU, 65520)}, 4);
  }
}

TEST_F(TuntapTest, RouteDeleteRejectsMismatchedDuplicateMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb007191);
  auto install = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 1280)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, install.data(), install.size()));

  for (const auto& metrics : std::vector<std::pair<RouteMetric, RouteMetric>>{
           {IntegerRouteMetric(RTAX_MTU, 1400),
            IntegerRouteMetric(RTAX_MTU, 1280)},
           {IntegerRouteMetric(RTAX_MTU, 1280),
            IntegerRouteMetric(RTAX_MTU, 1400)}}) {
    auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                        {metrics.first, metrics.second});
    SetRouteDeleteRequestForTest(request, 3);
    EXPECT_EQ(NetlinkRequestAckOrError(nlsk, 3, request.data(), request.size())
                  .errno_value(),
              ESRCH);
    ExpectRouteMetricsForTest(nlsk, link.index, destination,
                              {IntegerRouteMetric(RTAX_MTU, 1280)}, 4);
  }
}

TEST_F(TuntapTest, RouteDeleteRejectsMismatchedDuplicateMTULock) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  uint32_t destination_offset = 0;
  for (const bool installed_lock : {false, true}) {
    SCOPED_TRACE(installed_lock);
    constexpr uint32_t lock_bit = 1 << RTAX_MTU;
    const uint32_t matching_lock = installed_lock ? lock_bit : 0;
    const uint32_t mismatched_lock = installed_lock ? 0 : lock_bit;
    const in_addr_t destination = htonl(0xcb0071a0 + destination_offset++);
    auto install =
        MakeRouteWithMetrics(link.index, AF_INET, &destination,
                             {IntegerRouteMetric(RTAX_MTU, 1280),
                              IntegerRouteMetric(RTAX_LOCK, matching_lock)});
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, install.data(), install.size()));

    for (const auto& locks : std::vector<std::pair<uint32_t, uint32_t>>{
             {mismatched_lock, matching_lock},
             {matching_lock, mismatched_lock}}) {
      auto request =
          MakeRouteWithMetrics(link.index, AF_INET, &destination,
                               {IntegerRouteMetric(RTAX_MTU, 1280),
                                IntegerRouteMetric(RTAX_LOCK, locks.first),
                                IntegerRouteMetric(RTAX_LOCK, locks.second)});
      SetRouteDeleteRequestForTest(request, 3);
      EXPECT_EQ(
          NetlinkRequestAckOrError(nlsk, 3, request.data(), request.size())
              .errno_value(),
          ESRCH);
      ExpectRouteMetricsForTest(nlsk, link.index, destination,
                                {IntegerRouteMetric(RTAX_MTU, 1280)}, 4);
    }
  }
}

TEST_F(TuntapTest, RouteRepeatedOuterMetricsLastWins) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  constexpr uint32_t lock_bit = 1 << RTAX_MTU;
  for (const auto& test : std::vector<std::pair<RouteMetric, RouteMetric>>{
           {IntegerRouteMetric(RTAX_MTU, 1400),
            IntegerRouteMetric(RTAX_MTU, 1280)},
           {IntegerRouteMetric(RTAX_LOCK, 0),
            IntegerRouteMetric(RTAX_LOCK, lock_bit)}}) {
    const in_addr_t destination = htonl(0xcb0071b0 + test.first.type);
    auto request =
        MakeRouteWithMetrics(link.index, AF_INET, &destination, {test.first});
    AppendRouteMetricsForTest(request, test.second);
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
    ExpectRouteMetricsForTest(nlsk, link.index, destination, {test.second}, 2);
    SetRouteDeleteRequestForTest(request, 3);
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(nlsk, 3, request.data(), request.size()));
    ExpectRouteNotFound(nlsk, link.index, AF_INET, &destination);
  }
}

TEST_F(TuntapTest, RouteInvalidEarlierOuterMetricsIgnored) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb0071c0);
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_WINDOW, 4096)});
  AppendRouteMetricsForTest(request, IntegerRouteMetric(RTAX_MTU, 1280));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  ExpectRouteMetricsForTest(nlsk, link.index, destination,
                            {IntegerRouteMetric(RTAX_MTU, 1280)}, 2);
  SetRouteDeleteRequestForTest(request, 3);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 3, request.data(), request.size()));
  ExpectRouteNotFound(nlsk, link.index, AF_INET, &destination);
}

TEST_F(TuntapTest, RouteLockRejectsUnsupportedBits) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb007190);
  constexpr uint32_t kLockMask = 1 << RTAX_ADVMSS;
  auto request =
      MakeRouteWithMetrics(link.index, AF_INET, &destination,
                           {IntegerRouteMetric(RTAX_MTU, 1280),
                            IntegerRouteMetric(RTAX_LOCK, kLockMask)});
  const PosixError err =
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size());
  if (IsRunningOnGvisor()) {
    EXPECT_EQ(err.errno_value(), EOPNOTSUPP);
    ExpectRouteNotFound(nlsk, link.index, AF_INET, &destination);
    return;
  }
  ASSERT_NO_ERRNO(err);
  auto* hdr = reinterpret_cast<struct nlmsghdr*>(request.data());
  hdr->nlmsg_type = RTM_GETROUTE;
  hdr->nlmsg_flags = NLM_F_REQUEST;
  hdr->nlmsg_seq = 2;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      nlsk, request.data(), request.size(), [&](const struct nlmsghdr* hdr) {
        ExpectRouteMetric(hdr, RTAX_MTU, 1280);
        ExpectRouteMetric(hdr, RTAX_LOCK, kLockMask);
      }));
}

ssize_t SendWithZeroGSOOverride(int fd, size_t size) {
  std::vector<char> data(size);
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
  const uint16_t gso_size = 0;
  memcpy(CMSG_DATA(cmsg), &gso_size, sizeof(gso_size));
  return sendmsg(fd, &msg, 0);
}

void ReadIPv6FragmentSizesForTest(int fd, int count,
                                  const struct in6_addr& destination,
                                  const std::string& neighbor_advert,
                                  std::vector<ssize_t>* packet_sizes) {
  packet_sizes->clear();
  while (packet_sizes->size() < static_cast<size_t>(count)) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
    ASSERT_EQ(pfd.revents, POLLIN);
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr)));
    pihdr pi;
    memcpy(&pi, frame.data(), sizeof(pi));
    if (pi.pi_protocol != htons(ETH_P_IPV6)) {
      continue;
    }
    struct ip6_hdr ip6;
    memcpy(&ip6, frame.data() + kIPOffset, sizeof(ip6));
    if (ip6.ip6_nxt == IPPROTO_ICMPV6) {
      struct icmp6_hdr icmp6;
      memcpy(&icmp6, frame.data() + kIPOffset + sizeof(ip6_hdr), sizeof(icmp6));
      if (icmp6.icmp6_type == ND_NEIGHBOR_SOLICIT) {
        ASSERT_THAT(write(fd, neighbor_advert.data(), neighbor_advert.size()),
                    SyscallSucceedsWithValue(neighbor_advert.size()));
      }
      continue;
    }
    if (memcmp(&ip6.ip6_dst, &destination, sizeof(destination)) != 0) {
      continue;
    }
    EXPECT_EQ(ip6.ip6_nxt, IPPROTO_FRAGMENT);
    packet_sizes->push_back(n - static_cast<ssize_t>(kIPOffset));
  }
}

TEST_F(TuntapTest, IPv4InterfaceOrdinaryRejectsOversize) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(SetLinkMTU(nlsk, link.index, 1500));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  ASSERT_NO_FATAL_FAILURE(
      ResolveBackend(sock.get(), fd.get(), kTapPeerIPAddr, arp_reply));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_INTERFACE;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int recv_err = 1;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_RECVERR, &recv_err, sizeof(recv_err)),
      SyscallSucceeds());
  std::vector<char> data(1473);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));
  ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), kTapPeerIPAddr));
}

TEST_F(TuntapTest, IPv4OmitOrdinaryFragments) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(SetLinkMTU(nlsk, link.index, 1500));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  ASSERT_NO_FATAL_FAILURE(
      ResolveBackend(sock.get(), fd.get(), kTapPeerIPAddr, arp_reply));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_OMIT;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  std::vector<char> data(1473);
  ASSERT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallSucceedsWithValue(data.size()));
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 2, kTapPeerIPAddr, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 2u);
}

TEST_F(TuntapTest, IPv4DoRejectsDatagramAboveRouteMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb0071c1);
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 128)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  for (const bool zero_gso_override : {false, true}) {
    SCOPED_TRACE(zero_gso_override ? "zero GSO override" : "ordinary");
    FileDescriptor sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    struct sockaddr_in remote = {
        .sin_family = AF_INET,
        .sin_port = htons(42),
        .sin_addr = {.s_addr = destination},
    };
    ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
                SyscallSucceeds());
    int pmtud = IP_PMTUDISC_DO;
    ASSERT_THAT(
        setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
        SyscallSucceeds());
    ssize_t sent;
    if (zero_gso_override) {
      int gso_size = 100;
      ASSERT_THAT(setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size,
                             sizeof(gso_size)),
                  SyscallSucceeds());
      sent = SendWithZeroGSOOverride(sock.get(), 512);
    } else {
      std::vector<char> data(512);
      sent = send(sock.get(), data.data(), data.size(), 0);
    }
    EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
    std::string arp_reply =
        CreateArpPacket(kMacB, destination, kMacA, kTapIPAddr);
    if (sent >= 0) {
      std::vector<CapturedUDP> packets;
      ASSERT_NO_FATAL_FAILURE(
          ReadUDPPackets(fd.get(), 5, destination, arp_reply, &packets));
      EXPECT_EQ(packets.size(), 5u);
    } else {
      ASSERT_NO_FATAL_FAILURE(ExpectNoUDPPackets(fd.get(), destination));
    }
  }
}

TEST_F(TuntapTest, IPv4ZeroGSORouteMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const in_addr_t destination = htonl(0xcb0071c0);
  auto request = MakeRouteWithMetrics(link.index, AF_INET, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 128)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = destination},
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IP_PMTUDISC_DONT;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_IP, IP_MTU_DISCOVER, &pmtud, sizeof(pmtud)),
      SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  EXPECT_THAT(SendWithZeroGSOOverride(sock.get(), 512),
              SyscallSucceedsWithValue(512));
  std::string arp_reply =
      CreateArpPacket(kMacB, destination, kMacA, kTapIPAddr);
  std::vector<CapturedUDP> packets;
  ASSERT_NO_FATAL_FAILURE(
      ReadUDPPackets(fd.get(), 5, destination, arp_reply, &packets));
  ASSERT_EQ(packets.size(), 5u);
  for (const auto& packet : packets) {
    EXPECT_EQ(packet.frame_size, 124);
  }
}

TEST_F(TuntapTest, IPv6ZeroGSORouteMTU) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct in6_addr local_addr;
  struct in6_addr destination;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  auto request = MakeRouteWithMetrics(link.index, AF_INET6, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 1280)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = destination,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IPV6_PMTUDISC_DONT;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int gso_size = 100;
  ASSERT_THAT(
      setsockopt(sock.get(), SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size)),
      SyscallSucceeds());
  EXPECT_THAT(SendWithZeroGSOOverride(sock.get(), 1400),
              SyscallSucceedsWithValue(1400));
  std::string neighbor_advert =
      CreateNeighborAdvertisement(destination, local_addr);
  std::vector<ssize_t> packet_sizes;
  ASSERT_NO_FATAL_FAILURE(ReadIPv6FragmentSizesForTest(
      fd.get(), 2, destination, neighbor_advert, &packet_sizes));
  ASSERT_EQ(packet_sizes.size(), 2u);
  EXPECT_EQ(packet_sizes[0], 1280);
  EXPECT_EQ(packet_sizes[1], 224);
}

TEST_F(TuntapTest, IPv6DoOrdinaryDatagram) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct in6_addr local_addr;
  struct in6_addr destination;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  auto request = MakeRouteWithMetrics(link.index, AF_INET6, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 1280)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = destination,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int pmtud = IPV6_PMTUDISC_DO;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int one = 1;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_RECVERR, &one, sizeof(one)),
              SyscallSucceeds());
  std::vector<char> data(1400);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
  std::string neighbor_advert =
      CreateNeighborAdvertisement(destination, local_addr);
  if (sent >= 0) {
    std::vector<ssize_t> packet_sizes;
    ASSERT_NO_FATAL_FAILURE(ReadIPv6UDPPackets(fd.get(), 1, destination,
                                               neighbor_advert, &packet_sizes));
    ASSERT_EQ(packet_sizes.size(), 1u);
    EXPECT_EQ(packet_sizes[0], 1448);
  } else {
    ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), destination));
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(ReadErrorInfo(sock.get())), 1280u);
  }
}

struct IPv6PacketShape {
  int next_header;
  ssize_t size;
};

void ReadIPv6PacketShape(int fd, const struct in6_addr& destination,
                         const std::string& neighbor_advert,
                         IPv6PacketShape* shape) {
  for (;;) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
    ASSERT_EQ(pfd.revents, POLLIN);
    std::vector<char> frame(4096);
    const ssize_t n = read(fd, frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr)));
    pihdr pi;
    memcpy(&pi, frame.data(), sizeof(pi));
    if (pi.pi_protocol != htons(ETH_P_IPV6)) {
      continue;
    }
    struct ip6_hdr ip6;
    memcpy(&ip6, frame.data() + kIPOffset, sizeof(ip6));
    if (ip6.ip6_nxt == IPPROTO_ICMPV6) {
      ASSERT_GE(n, static_cast<ssize_t>(kIPOffset + sizeof(ip6_hdr) +
                                        sizeof(icmp6_hdr)));
      struct icmp6_hdr icmp6;
      memcpy(&icmp6, frame.data() + kIPOffset + sizeof(ip6_hdr), sizeof(icmp6));
      if (icmp6.icmp6_type == ND_NEIGHBOR_SOLICIT) {
        ASSERT_THAT(write(fd, neighbor_advert.data(), neighbor_advert.size()),
                    SyscallSucceedsWithValue(neighbor_advert.size()));
      }
      continue;
    }
    if (memcmp(&ip6.ip6_dst, &destination, sizeof(destination)) != 0) {
      continue;
    }
    *shape = {ip6.ip6_nxt, n - static_cast<ssize_t>(kIPOffset)};
    return;
  }
}

void RunIPv6OrdinaryMTUProbe(int pmtud, size_t payload_size, bool want_error) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  ASSERT_EQ(link.mtu, 1500u);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct in6_addr local_addr;
  struct in6_addr destination;
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &destination), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  auto request = MakeRouteWithMetrics(link.index, AF_INET6, &destination,
                                      {IntegerRouteMetric(RTAX_MTU, 1280)});
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nlsk, 1, request.data(), request.size()));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = local_addr,
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = destination,
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_MTU_DISCOVER, &pmtud,
                         sizeof(pmtud)),
              SyscallSucceeds());
  int one = 1;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_RECVERR, &one, sizeof(one)),
              SyscallSucceeds());
  std::vector<char> data(payload_size);
  const ssize_t sent = send(sock.get(), data.data(), data.size(), 0);
  if (want_error) {
    EXPECT_THAT(sent, SyscallFailsWithErrno(EMSGSIZE));
    if (sent >= 0) {
      return;
    }
    ASSERT_NO_FATAL_FAILURE(ExpectNoIPv6UDPPackets(fd.get(), destination));
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(ReadErrorInfo(sock.get())), 1500u);
    return;
  }
  ASSERT_THAT(sent, SyscallSucceedsWithValue(payload_size));
  std::string neighbor_advert =
      CreateNeighborAdvertisement(destination, local_addr);
  IPv6PacketShape first;
  ASSERT_NO_FATAL_FAILURE(
      ReadIPv6PacketShape(fd.get(), destination, neighbor_advert, &first));
  EXPECT_EQ(first.next_header, IPPROTO_UDP);
  EXPECT_EQ(first.size, static_cast<ssize_t>(payload_size + 48));
}

TEST_F(TuntapTest, IPv6ProbeOrdinaryUsesDeviceMTU) {
  RunIPv6OrdinaryMTUProbe(IP_PMTUDISC_PROBE, 1400, false /* want_error */);
}

TEST_F(TuntapTest, IPv6InterfaceOrdinaryUsesDeviceMTU) {
  RunIPv6OrdinaryMTUProbe(IP_PMTUDISC_INTERFACE, 1400, false /* want_error */);
}

TEST_F(TuntapTest, IPv6OmitOrdinaryUsesDeviceMTU) {
  RunIPv6OrdinaryMTUProbe(IP_PMTUDISC_OMIT, 1400, false /* want_error */);
}

TEST_F(TuntapTest, IPv6ProbeOrdinaryRejectsOversize) {
  RunIPv6OrdinaryMTUProbe(IP_PMTUDISC_PROBE, 1473, true /* want_error */);
}

TEST_F(TuntapTest, IPv6InterfaceOrdinaryRejectsOversize) {
  RunIPv6OrdinaryMTUProbe(IP_PMTUDISC_INTERFACE, 1473, true /* want_error */);
}

TEST_F(TuntapTest, IPv6LocalErrorScope) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  struct in6_addr local_addr;
  struct in6_addr peer_addr;
  ASSERT_EQ(inet_pton(AF_INET6, "fe80::1", &local_addr), 1);
  ASSERT_EQ(inet_pton(AF_INET6, "fe80::2", &peer_addr), 1);
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, 64, &local_addr,
                                   sizeof(local_addr)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in6 local = {
      .sin6_family = AF_INET6,
      .sin6_addr = local_addr,
      .sin6_scope_id = static_cast<uint32_t>(link.index),
  };
  BindIPv6WhenAssigned(sock.get(), local);
  struct sockaddr_in6 remote = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(42),
      .sin6_addr = peer_addr,
      .sin6_scope_id = static_cast<uint32_t>(link.index),
  };
  ASSERT_THAT(connect(sock.get(), AsSockAddr(&remote), sizeof(remote)),
              SyscallSucceeds());
  int one = 1;
  ASSERT_THAT(setsockopt(sock.get(), SOL_IPV6, IPV6_RECVERR, &one, sizeof(one)),
              SyscallSucceeds());
  std::vector<char> data(65528);
  EXPECT_THAT(send(sock.get(), data.data(), data.size(), 0),
              SyscallFailsWithErrno(EMSGSIZE));

  struct sockaddr_storage error_addr = {};
  char data_buf[1];
  struct iovec iov = {.iov_base = data_buf, .iov_len = sizeof(data_buf)};
  char control[CMSG_SPACE(sizeof(sock_extended_err))] = {};
  struct msghdr msg = {};
  msg.msg_name = &error_addr;
  msg.msg_namelen = sizeof(error_addr);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  ASSERT_THAT(
      RetryEINTR(recvmsg)(sock.get(), &msg, MSG_ERRQUEUE | MSG_DONTWAIT),
      SyscallSucceeds());
  ASSERT_EQ(error_addr.ss_family, AF_INET6);
  const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(&error_addr);
  EXPECT_EQ(memcmp(&sin6->sin6_addr, &peer_addr, sizeof(peer_addr)), 0);
  EXPECT_EQ(sin6->sin6_port, htons(42));
  EXPECT_EQ(sin6->sin6_scope_id, 0u)
      << "MSG_ERRQUEUE destination scope must not leak the outgoing interface";
}

TEST_F(TuntapTest, TCPHeaderSizedRouteMTUDoesNotWrapMSS) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(AddHostRouteWithMTU(nlsk, link.index, kTapPeerIPAddr, 20));
  FileDescriptor sender = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
  sockaddr_in connect_addr = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(
      connect(sender.get(), AsSockAddr(&connect_addr), sizeof(connect_addr)),
      SyscallFailsWithErrno(EINPROGRESS));

  std::string arp_reply =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  uint16_t mss = 0;
  bool syn_seen = false;
  for (int attempt = 0; attempt < 10 && mss == 0; ++attempt) {
    struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
    const int poll_result = RetryEINTR(poll)(&pfd, 1, 1000);
    if (poll_result == 0) {
      break;
    }
    ASSERT_THAT(poll_result, SyscallSucceedsWithValue(1));
    std::vector<char> frame(4096);
    const ssize_t n = read(fd.get(), frame.data(), frame.size());
    ASSERT_THAT(n, SyscallSucceeds());
    ASSERT_GE(n, static_cast<ssize_t>(sizeof(pihdr)));
    pihdr pi;
    memcpy(&pi, frame.data(), sizeof(pi));
    if (pi.pi_protocol == htons(ETH_P_ARP)) {
      ASSERT_THAT(write(fd.get(), arp_reply.data(), arp_reply.size()),
                  SyscallSucceedsWithValue(arp_reply.size()));
      continue;
    }
    constexpr size_t kIPOffset = sizeof(pihdr) + sizeof(ethhdr);
    if (pi.pi_protocol != htons(ETH_P_IP) ||
        n < static_cast<ssize_t>(kIPOffset + sizeof(iphdr) + 20)) {
      continue;
    }
    iphdr ip;
    memcpy(&ip, frame.data() + kIPOffset, sizeof(ip));
    if (ip.protocol != IPPROTO_TCP || ip.daddr != kTapPeerIPAddr) {
      continue;
    }
    const size_t tcp_offset = kIPOffset + ip.ihl * 4;
    if (n < static_cast<ssize_t>(tcp_offset + 20)) {
      continue;
    }
    const auto* tcp =
        reinterpret_cast<const uint8_t*>(frame.data() + tcp_offset);
    if ((tcp[13] & TH_SYN) == 0) {
      continue;
    }
    syn_seen = true;
    const size_t tcp_header_size = (tcp[12] >> 4) * 4;
    ASSERT_GE(tcp_header_size, 20u);
    ASSERT_LE(tcp_header_size, 60u);
    ASSERT_GE(n, static_cast<ssize_t>(tcp_offset + tcp_header_size));
    for (size_t offset = 20; offset < tcp_header_size;) {
      const uint8_t kind = tcp[offset];
      if (kind == 0) {
        break;
      }
      if (kind == 1) {
        ++offset;
        continue;
      }
      ASSERT_LT(offset + 1, tcp_header_size);
      const uint8_t length = tcp[offset + 1];
      ASSERT_GE(length, 2u);
      ASSERT_LE(offset + length, tcp_header_size);
      if (kind == 2) {
        ASSERT_EQ(length, 4u);
        mss = (static_cast<uint16_t>(tcp[offset + 2]) << 8) | tcp[offset + 3];
        break;
      }
      offset += length;
    }
  }
  EXPECT_FALSE(syn_seen);
}

// TCPBlockingConnectFailsArpResolution tests for TCP connect to fail on link
// address resolution failure to a routable, but non existent peer.
TEST_F(TuntapTest, TCPBlockingConnectFailsArpResolution) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor sender =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));

  const auto tuntap = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  sockaddr_in connect_addr = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sender.get(),
                      reinterpret_cast<const struct sockaddr*>(&connect_addr),
                      sizeof(connect_addr)),
              SyscallFailsWithErrno(EHOSTUNREACH));
}

// TCPNonBlockingConnectFailsArpResolution tests for TCP non-blocking connect to
// to trigger an error event to be notified to poll on link address resolution
// failure to a routable, but non existent peer.
TEST_F(TuntapTest, TCPNonBlockingConnectFailsArpResolution) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor sender = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));

  const auto tuntap = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  sockaddr_in connect_addr = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(connect(sender.get(),
                      reinterpret_cast<const struct sockaddr*>(&connect_addr),
                      sizeof(connect_addr)),
              SyscallFailsWithErrno(EINPROGRESS));

  constexpr int kTimeout = 10000;
  struct pollfd pfd = {
      .fd = sender.get(),
      .events = POLLIN | POLLOUT,
  };
  ASSERT_THAT(poll(&pfd, 1, kTimeout), SyscallSucceedsWithValue(1));
  ASSERT_EQ(pfd.revents, POLLIN | POLLOUT | POLLHUP | POLLERR);

  ASSERT_THAT(connect(sender.get(),
                      reinterpret_cast<const struct sockaddr*>(&connect_addr),
                      sizeof(connect_addr)),
              SyscallFailsWithErrno(EHOSTUNREACH));
}

// Write hang bug found by syskaller: b/155928773
// https://syzkaller.appspot.com/bug?id=065b893bd8d1d04a4e0a1d53c578537cde1efe99
TEST_F(TuntapTest, WriteHangBug155928773) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto tuntap = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));

  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapIPAddr},
  };
  // Return values do not matter in this test.
  connect(sock.get(), AsSockAddr(&remote), sizeof(remote));
  write(sock.get(), "hello", 5);
}

// Test that raw packet sockets do not need/include link headers when
// sending/receiving packets to/from pure L3 (e.g. TUN) interfaces.
TEST_F(TuntapTest, RawPacketSocket) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  auto [tun, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTunName, kTapIPAddr, false /* tap */, true /* no_pi */));
  FileDescriptor packet_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP)));

  constexpr int kInfiniteTimeout = -1;

  uint8_t hardware_address_length = 0;
  if (IsRunningOnGvisor()) {
    // TODO(https://gvisor.dev/issue/6530): Do not assume all interfaces have
    // an ethernet address.
    hardware_address_length = ETH_ALEN;
  }

  {
    const ping_ip_pkt ping_req = CreatePingIPPacket(kTapPeerIPAddr, kTapIPAddr);
    ASSERT_THAT(write(tun.get(), &ping_req, sizeof(ping_req)),
                SyscallSucceedsWithValue(sizeof(ping_req)));
    // Wait for the packet socket to become readable.
    pollfd pfd = {
        .fd = packet_sock.get(),
        .events = POLLIN,
    };
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kInfiniteTimeout),
                SyscallSucceedsWithValue(1));

    char read_buf[sizeof(ping_req) + 1];
    struct sockaddr_ll src;
    socklen_t src_len = sizeof(src);
    ASSERT_THAT(recvfrom(packet_sock.get(), read_buf, sizeof(read_buf), 0,
                         reinterpret_cast<struct sockaddr*>(&src), &src_len),
                SyscallSucceedsWithValue(sizeof(ping_req)));
    EXPECT_EQ(memcmp(read_buf, &ping_req, sizeof(ping_req)), 0);
    ASSERT_EQ(src_len, sizeof(src));
    EXPECT_EQ(src.sll_family, AF_PACKET);
    EXPECT_EQ(ntohs(src.sll_protocol), ETH_P_IP);
    EXPECT_EQ(src.sll_ifindex, link.index);
    EXPECT_EQ(src.sll_pkttype, PACKET_HOST);
    EXPECT_EQ(src.sll_halen, hardware_address_length);
    if (IsRunningOnGvisor()) {
      // TODO(https://gvisor.dev/issue/6531): Check this field for the right
      // hardware type.
      EXPECT_EQ(src.sll_hatype, 0);
    } else {
      EXPECT_EQ(src.sll_hatype, ARPHRD_NONE);
    }
  }

  {
    const struct sockaddr_ll dest = {
        .sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_IP),
        .sll_ifindex = link.index,
        .sll_halen = hardware_address_length,
    };

    const ping_ip_pkt ping_req = CreatePingIPPacket(kTapIPAddr, kTapPeerIPAddr);
    ASSERT_THAT(
        sendto(packet_sock.get(), &ping_req, sizeof(ping_req), 0,
               reinterpret_cast<const struct sockaddr*>(&dest), sizeof(dest)),
        SyscallSucceedsWithValue(sizeof(ping_req)));

    // Loop until we receive the packet we expect - the kernel may send packets
    // we do not care about.
    while (true) {
      // Wait for the TUN interface to become readable.
      pollfd pfd = {
          .fd = tun.get(),
          .events = POLLIN,
      };
      ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kInfiniteTimeout),
                  SyscallSucceedsWithValue(1));

      char read_buf[sizeof(ping_req) + 1];
      int n = read(tun.get(), &read_buf, sizeof(read_buf));
      ASSERT_THAT(n, SyscallSucceeds());
      if (n == sizeof(ping_req) &&
          memcmp(read_buf, &ping_req, sizeof(ping_req)) == 0) {
        break;
      }
    }
  }
}

TEST_F(TuntapTest, SaveRestoreAfterNetnsMove) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  constexpr char kName[] = "tun_move";
  FileDescriptor tun;
  {
    // Only checkpoint after the device has moved back to the original stack.
    const DisableSave disable_save;
    const FileDescriptor original_netns =
        ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
    Cleanup restore_netns([&] {
      ASSERT_THAT(setns(original_netns.get(), CLONE_NEWNET), SyscallSucceeds());
    });
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());

    tun = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
    struct ifreq ifr = {};
    ifr.ifr_flags = IFF_TUN;
    strncpy(ifr.ifr_name, kName, IFNAMSIZ);
    ASSERT_THAT(ioctl(tun.get(), TUNSETIFF, &ifr), SyscallSucceeds());
    const auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(kName));
    const FileDescriptor nlsk =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
    struct {
      struct nlmsghdr hdr;
      struct ifinfomsg msg;
      struct rtattr netns;
      int fd;
    } req = {};
    req.hdr.nlmsg_len = sizeof(req);
    req.hdr.nlmsg_type = RTM_NEWLINK;
    req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.hdr.nlmsg_seq = 1;
    req.msg.ifi_family = AF_UNSPEC;
    req.msg.ifi_index = link.index;
    req.netns.rta_type = IFLA_NET_NS_FD;
    req.netns.rta_len = RTA_LENGTH(sizeof(req.fd));
    req.fd = original_netns.get();
    ASSERT_NO_ERRNO(NetlinkRequestAckOrError(nlsk, req.hdr.nlmsg_seq, &req,
                                             req.hdr.nlmsg_len));
    ASSERT_THAT(setns(original_netns.get(), CLONE_NEWNET), SyscallSucceeds());
    restore_netns.Release();
  }

  MaybeSave();

  const auto link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(kName));
  EXPECT_EQ(link.kind, "tun");
  ASSERT_NO_ERRNO(LinkChangeFlags(link.index, IFF_UP, IFF_UP));
  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const struct in_addr addr = {.s_addr = kTapIPAddr};
  ASSERT_NO_ERRNO(
      LinkAddLocalAddr(nlsk, link.index, AF_INET, 24, &addr, sizeof(addr)));

  // Restore must bind teardown to the destination stack and its new NIC ID.
  tun.reset();
  EXPECT_THAT(DumpLinkNames(), IsPosixErrorOkAndHolds(
                                   ::testing::Not(::testing::Contains(kName))));
}

TEST_F(TuntapTest, SaveRestorePreservesAddressesAndPendingPackets) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  const auto& [fd, link] = ASSERT_NO_ERRNO_AND_VALUE(OpenAndAttachTunTap(
      kTapName, kTapIPAddr, true /* tap */, false /* no_pi */));

  FileDescriptor nlsk =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  struct in6_addr dev_ipv6_addr = {};
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", &dev_ipv6_addr), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, /*prefixlen=*/64,
                                   &dev_ipv6_addr, sizeof(dev_ipv6_addr)));

  // Send a UDP packet to an unresolved peer IP so that link resolution is in
  // the Incomplete state with a queued packet across save/restore.
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  struct sockaddr_in remote = {
      .sin_family = AF_INET,
      .sin_port = htons(42),
      .sin_addr = {.s_addr = kTapPeerIPAddr},
  };
  ASSERT_THAT(
      sendto(sock.get(), "hello", 5, 0, AsSockAddr(&remote), sizeof(remote)),
      SyscallSucceedsWithValue(5));

  MaybeSave();

  // Verify that adding and deleting IPv4 and IPv6 addresses on the preserved
  // interface works after restore (exercising IGMP, MLD, NDP, and DAD).
  const struct in_addr extra_ipv4_addr = {.s_addr = htonl(0x0a000003)};
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET, /*prefixlen=*/24,
                                   &extra_ipv4_addr, sizeof(extra_ipv4_addr)));
  ASSERT_NO_ERRNO(LinkDelLocalAddr(nlsk, link.index, AF_INET, /*prefixlen=*/24,
                                   &extra_ipv4_addr, sizeof(extra_ipv4_addr)));

  struct in6_addr extra_ipv6_addr = {};
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::2", &extra_ipv6_addr), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, link.index, AF_INET6, /*prefixlen=*/64,
                                   &extra_ipv6_addr, sizeof(extra_ipv6_addr)));
  ASSERT_NO_ERRNO(LinkDelLocalAddr(nlsk, link.index, AF_INET6, /*prefixlen=*/64,
                                   &extra_ipv6_addr, sizeof(extra_ipv6_addr)));

  // Verify that creating another interface after restore assigns a
  // non-colliding name and NIC ID.
  FileDescriptor fd2 = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevNetTun, O_RDWR));
  struct ifreq ifr2 = {};
  ifr2.ifr_flags = IFF_TAP;
  ASSERT_THAT(ioctl(fd2.get(), TUNSETIFF, &ifr2), SyscallSucceedsWithValue(0));
  struct ifreq ifr2_get = {};
  ASSERT_THAT(ioctl(fd2.get(), TUNGETIFF, &ifr2_get),
              SyscallSucceedsWithValue(0));
  EXPECT_NE(std::string(ifr2_get.ifr_name), std::string(kTapName));

  // Complete ARP resolution and verify that the UDP packet queued before
  // MaybeSave() is transmitted without re-sending.
  std::string arp_rep =
      CreateArpPacket(kMacB, kTapPeerIPAddr, kMacA, kTapIPAddr);
  struct udp_pkt {
    pihdr pi;
    ethhdr eth;
    iphdr ip;
    char payload[64];
  } __attribute__((packed));
  union inpkt {
    pihdr pi;
    arp_pkt arp;
    udp_pkt udp;
  };
  bool arp_replied = false;
  while (true) {
    inpkt r = {};
    ssize_t n;
    ASSERT_THAT(n = read(fd.get(), &r, sizeof(r)), SyscallSucceeds());
    if (n < static_cast<ssize_t>(sizeof(pihdr))) {
      continue;
    }
    if (!arp_replied && n >= static_cast<ssize_t>(sizeof(arp_pkt)) &&
        r.pi.pi_protocol == htons(ETH_P_ARP)) {
      ASSERT_THAT(write(fd.get(), arp_rep.data(), arp_rep.size()),
                  SyscallSucceedsWithValue(arp_rep.size()));
      arp_replied = true;
    } else if (n >= static_cast<ssize_t>(sizeof(pihdr) + sizeof(ethhdr) +
                                         sizeof(iphdr)) &&
               r.pi.pi_protocol == htons(ETH_P_IP) &&
               r.udp.ip.protocol == IPPROTO_UDP &&
               r.udp.ip.daddr == kTapPeerIPAddr) {
      break;
    }
  }
}

}  // namespace testing
}  // namespace gvisor
