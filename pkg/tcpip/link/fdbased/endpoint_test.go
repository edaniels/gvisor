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

//go:build linux
// +build linux

package fdbased

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	mtu        = 1500
	laddr      = tcpip.LinkAddress("\x11\x22\x33\x44\x55\x66")
	raddr      = tcpip.LinkAddress("\x77\x88\x99\xaa\xbb\xcc")
	proto      = 10
	csumOffset = 48
	gsoMSS     = 500
)

type packetInfo struct {
	Proto    tcpip.NetworkProtocolNumber
	Contents *stack.PacketBuffer
}

type packetContents struct {
	LinkHeader      []byte
	NetworkHeader   []byte
	TransportHeader []byte
	Data            []byte
}

func checkPacketInfoEqual(t *testing.T, got, want packetInfo) {
	t.Helper()
	if diff := cmp.Diff(
		want, got,
		cmp.Transformer("ExtractPacketBuffer", func(pk *stack.PacketBuffer) *packetContents {
			if pk == nil {
				return nil
			}
			return &packetContents{
				LinkHeader:      pk.LinkHeader().Slice(),
				NetworkHeader:   pk.NetworkHeader().Slice(),
				TransportHeader: pk.TransportHeader().Slice(),
				Data:            pk.Data().AsRange().ToSlice(),
			}
		}),
	); diff != "" {
		t.Errorf("unexpected packetInfo (-want +got):\n%s", diff)
	}
}

type testContext struct {
	t        *testing.T
	readFDs  []int
	writeFDs []int
	ep       stack.LinkEndpoint
	ch       chan packetInfo
	done     chan struct{}
}

func newContext(t *testing.T, opt *Options) *testContext {
	firstFDPair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("Socketpair failed: %v", err)
	}
	secondFDPair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("Socketpair failed: %v", err)
	}

	done := make(chan struct{}, 2)
	opt.ClosedFunc = func(tcpip.Error) {
		done <- struct{}{}
	}

	opt.FDs = []int{firstFDPair[1], secondFDPair[1]}
	ep, err := New(opt)
	if err != nil {
		t.Fatalf("Failed to create FD endpoint: %v", err)
	}

	c := &testContext{
		t:        t,
		readFDs:  []int{firstFDPair[0], secondFDPair[0]},
		writeFDs: opt.FDs,
		ep:       ep,
		ch:       make(chan packetInfo, 100),
		done:     done,
	}

	ep.Attach(c)

	return c
}

func (c *testContext) cleanup() {
	for _, fd := range c.readFDs {
		unix.Close(fd)
	}
	<-c.done
	<-c.done
	for _, fd := range c.writeFDs {
		unix.Close(fd)
	}
}

func (c *testContext) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	c.ch <- packetInfo{protocol, pkt.Clone()}
}

func (c *testContext) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	c.t.Fatal("DeliverLinkPacket not implemented")
}

func TestNoEthernetProperties(t *testing.T) {
	c := newContext(t, &Options{MTU: mtu})
	defer c.cleanup()

	if want, v := uint16(0), c.ep.MaxHeaderLength(); want != v {
		t.Fatalf("MaxHeaderLength() = %v, want %v", v, want)
	}

	if want, v := uint32(mtu), c.ep.MTU(); want != v {
		t.Fatalf("MTU() = %v, want %v", v, want)
	}
}

func TestEthernetProperties(t *testing.T) {
	c := newContext(t, &Options{EthernetHeader: true, MTU: mtu})
	defer c.cleanup()

	if want, v := uint16(header.EthernetMinimumSize), c.ep.MaxHeaderLength(); want != v {
		t.Fatalf("MaxHeaderLength() = %v, want %v", v, want)
	}

	if want, v := uint32(mtu), c.ep.MTU(); want != v {
		t.Fatalf("MTU() = %v, want %v", v, want)
	}
}

func TestAddress(t *testing.T) {
	addrs := []tcpip.LinkAddress{"", "abc", "def"}
	for _, a := range addrs {
		t.Run(fmt.Sprintf("Address: %q", a), func(t *testing.T) {
			c := newContext(t, &Options{Address: a, MTU: mtu})
			defer c.cleanup()

			if want, v := a, c.ep.LinkAddress(); want != v {
				t.Fatalf("LinkAddress() = %v, want %v", v, want)
			}
		})
	}
}

func TestSetAddress(t *testing.T) {
	addrs := []tcpip.LinkAddress{"abc", "def"}
	c := newContext(t, &Options{Address: laddr, MTU: mtu})
	defer c.cleanup()
	for _, addr := range addrs {
		c.ep.SetLinkAddress(addr)

		if want, v := addr, c.ep.LinkAddress(); want != v {
			t.Errorf("LinkAddress() = %v, want %v", v, want)
		}
	}
}

func TestMTU(t *testing.T) {
	mtus := []uint32{200, 300}
	c := newContext(t, &Options{MTU: mtu})
	defer c.cleanup()
	for _, m := range mtus {
		c.ep.SetMTU(m)

		if want, v := m, c.ep.MTU(); want != v {
			t.Errorf("MTU() = %v, want %v", v, want)
		}
	}
}

func testWritePacket(t *testing.T, plen int, eth bool, gsoMaxSize uint32, hash uint32) {
	c := newContext(t, &Options{Address: laddr, MTU: mtu, EthernetHeader: eth, GSOMaxSize: gsoMaxSize})
	defer c.cleanup()

	// Build payload.
	payload := make([]byte, plen)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read(payload): %s", err)
	}

	// Build packet buffer.
	const netHdrLen = 100
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(c.ep.MaxHeaderLength()) + netHdrLen,
		Payload:            buffer.MakeWithData(payload),
	})
	defer pkt.DecRef()
	pkt.Hash = hash
	// Every PacketBuffer must have these set:
	// See nic.writePacket.
	pkt.EgressRoute.LocalLinkAddress = laddr
	pkt.EgressRoute.RemoteLinkAddress = raddr
	pkt.NetworkProtocolNumber = proto

	// Build header.
	b := pkt.NetworkHeader().Push(netHdrLen)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read(b): %s", err)
	}

	// Write.
	want := append(append([]byte{}, b...), payload...)
	const l3HdrLen = header.IPv6MinimumSize
	if gsoMaxSize != 0 {
		pkt.GSOOptions = stack.GSO{
			Type:       stack.GSOTCPv6,
			NeedsCsum:  true,
			CsumOffset: csumOffset,
			MSS:        gsoMSS,
			L3HdrLen:   l3HdrLen,
		}
	}

	c.ep.AddHeader(pkt)

	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if _, err := c.ep.WritePackets(pkts); err != nil {
		t.Fatalf("WritePackets failed: %s", err)
	}

	// Read from the corresponding FD, then compare with what we wrote.
	b = make([]byte, mtu)
	fd := c.readFDs[hash%uint32(len(c.readFDs))]
	n, err := unix.Read(fd, b)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	b = b[:n]
	if gsoMaxSize != 0 {
		vnetHdr := *(*virtioNetHdr)(unsafe.Pointer(&b[0]))
		if vnetHdr.flags&_VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 {
			t.Fatalf("virtioNetHdr.flags %v  doesn't contain %v", vnetHdr.flags, _VIRTIO_NET_HDR_F_NEEDS_CSUM)
		}
		const csumStart = header.EthernetMinimumSize + l3HdrLen
		if vnetHdr.csumStart != csumStart {
			t.Fatalf("vnetHdr.csumStart = %v, want %v", vnetHdr.csumStart, csumStart)
		}
		if vnetHdr.csumOffset != csumOffset {
			t.Fatalf("vnetHdr.csumOffset = %v, want %v", vnetHdr.csumOffset, csumOffset)
		}
		gsoType := uint8(0)
		if plen > gsoMSS {
			gsoType = _VIRTIO_NET_HDR_GSO_TCPV6
		}
		if vnetHdr.gsoType != gsoType {
			t.Fatalf("vnetHdr.gsoType = %v, want %v", vnetHdr.gsoType, gsoType)
		}
		b = b[virtioNetHdrSize:]
	}
	if eth {
		h := header.Ethernet(b)
		b = b[header.EthernetMinimumSize:]

		if a := h.SourceAddress(); a != laddr {
			t.Fatalf("SourceAddress() = %v, want %v", a, laddr)
		}

		if a := h.DestinationAddress(); a != raddr {
			t.Fatalf("DestinationAddress() = %v, want %v", a, raddr)
		}

		if et := h.Type(); et != proto {
			t.Fatalf("Type() = %v, want %v", et, proto)
		}
	}
	if len(b) != len(want) {
		t.Fatalf("Read returned %v bytes, want %v", len(b), len(want))
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("Read returned %x, want %x", b, want)
	}
}

func TestWritePacket(t *testing.T) {
	lengths := []int{0, 100, 1000}
	eths := []bool{true, false}
	gsos := []uint32{0, 32768}

	for _, eth := range eths {
		for _, plen := range lengths {
			for _, gso := range gsos {
				t.Run(
					fmt.Sprintf("Eth=%v,PayloadLen=%v,GSOMaxSize=%v", eth, plen, gso),
					func(t *testing.T) {
						testWritePacket(t, plen, eth, gso, 0)
					},
				)
			}
		}
	}
}

func TestHashedWritePacket(t *testing.T) {
	lengths := []int{0, 100, 1000}
	eths := []bool{true, false}
	gsos := []uint32{0, 32768}
	hashes := []uint32{0, 1}
	for _, eth := range eths {
		for _, plen := range lengths {
			for _, gso := range gsos {
				for _, hash := range hashes {
					t.Run(
						fmt.Sprintf("Eth=%v,PayloadLen=%v,GSOMaxSize=%v,Hash=%d", eth, plen, gso, hash),
						func(t *testing.T) {
							testWritePacket(t, plen, eth, gso, hash)
						},
					)
				}
			}
		}
	}
}

func TestPreserveSrcAddress(t *testing.T) {
	baddr := tcpip.LinkAddress("\xcc\xbb\xaa\x77\x88\x99")

	c := newContext(t, &Options{Address: laddr, MTU: mtu, EthernetHeader: true})
	defer c.cleanup()

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		// WritePacket panics given a prependable with anything less than
		// the minimum size of the ethernet header.
		// TODO(b/153685824): Figure out if this should use c.ep.MaxHeaderLength().
		ReserveHeaderBytes: header.EthernetMinimumSize,
	})
	defer pkt.DecRef()
	// Every PacketBuffer must have these set:
	// See nic.writePacket.
	pkt.NetworkProtocolNumber = proto
	// Set LocalLinkAddress in route to the value of the bridged address.
	pkt.EgressRoute.LocalLinkAddress = baddr
	pkt.EgressRoute.RemoteLinkAddress = raddr
	c.ep.AddHeader(pkt)

	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if _, err := c.ep.WritePackets(pkts); err != nil {
		t.Fatalf("WritePackets failed: %s", err)
	}

	// Read from the FD, then compare with what we wrote.
	b := make([]byte, mtu)
	n, err := unix.Read(c.readFDs[0], b)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	b = b[:n]
	h := header.Ethernet(b)

	if a := h.SourceAddress(); a != baddr {
		t.Fatalf("SourceAddress() = %v, want %v", a, baddr)
	}
}

func TestDeliverPacket(t *testing.T) {
	lengths := []int{100, 1000}
	eths := []bool{true, false}

	for _, eth := range eths {
		for _, plen := range lengths {
			t.Run(fmt.Sprintf("Eth=%v,PayloadLen=%v", eth, plen), func(t *testing.T) {
				c := newContext(t, &Options{Address: laddr, MTU: mtu, EthernetHeader: eth})
				defer c.cleanup()

				// Build packet.
				all := make([]byte, plen)
				if _, err := rand.Read(all); err != nil {
					t.Fatalf("rand.Read(all): %s", err)
				}
				// Make it look like an IPv4 packet.
				all[0] = 0x40
				if !eth {
					// Without an Ethernet header the dispatcher takes the
					// network protocol from the IPv4 header, which it only
					// parses if the header length is valid.
					all[0] = 0x45
				}

				wantPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					ReserveHeaderBytes: header.EthernetMinimumSize,
					Payload:            buffer.MakeWithData(all),
				})
				defer wantPkt.DecRef()
				if eth {
					hdr := header.Ethernet(wantPkt.LinkHeader().Push(header.EthernetMinimumSize))
					hdr.Encode(&header.EthernetFields{
						SrcAddr: raddr,
						DstAddr: laddr,
						Type:    proto,
					})
					all = append(hdr, all...)
				}

				// Write packet via the file descriptor.
				if _, err := unix.Write(c.readFDs[0], all); err != nil {
					t.Fatalf("Write failed: %v", err)
				}

				// Receive packet through the endpoint.
				select {
				case pi := <-c.ch:
					defer pi.Contents.DecRef()
					want := packetInfo{
						Proto:    proto,
						Contents: wantPkt,
					}
					if !eth {
						want.Proto = header.IPv4ProtocolNumber
					}
					checkPacketInfoEqual(t, pi, want)
				case <-time.After(10 * time.Second):
					t.Fatalf("Timed out waiting for packet")
				}
			})
		}
	}
}

func TestBufConfigMaxLength(t *testing.T) {
	got := 0
	for _, i := range BufConfig {
		got += i
	}
	want := header.MaxIPPacketSize // maximum TCP packet size
	if got < want {
		t.Errorf("total buffer size is invalid: got %d, want >= %d", got, want)
	}
}

func TestBufConfigFirst(t *testing.T) {
	// The stack assumes that the TCP/IP header is entirely contained in the first view.
	// Therefore, the first view needs to be large enough to contain the maximum TCP/IP
	// header, which is 120 bytes (60 bytes for IP + 60 bytes for TCP).
	want := 120
	got := BufConfig[0]
	if got < want {
		t.Errorf("first view has an invalid size: got %d, want >= %d", got, want)
	}
}

var capLengthTestCases = []struct {
	comment     string
	config      []int
	n           int
	wantUsed    int
	wantLengths []int
}{
	{
		comment:     "Single slice",
		config:      []int{256},
		n:           128,
		wantUsed:    1,
		wantLengths: []int{128},
	},
	{
		comment:     "Multiple slices",
		config:      []int{128, 256},
		n:           256,
		wantUsed:    2,
		wantLengths: []int{128, 128},
	},
	{
		comment:     "Entire buffer",
		config:      []int{128, 256},
		n:           384,
		wantUsed:    2,
		wantLengths: []int{128, 256},
	},
	{
		comment:     "Entire buffer but not on the last slice",
		config:      []int{128, 256, 512},
		n:           384,
		wantUsed:    2,
		wantLengths: []int{128, 256},
	},
}

func TestIovecBuffer(t *testing.T) {
	for _, c := range capLengthTestCases {
		t.Run(c.comment, func(t *testing.T) {
			b := newIovecBuffer(c.config, false /* skipsVnetHdr */)
			defer b.release()

			// Test initial allocation.
			iovecs := b.nextIovecs()
			if got, want := len(iovecs), len(c.config); got != want {
				t.Fatalf("len(iovecs) = %d, want %d", got, want)
			}

			// Make a copy as iovecs points to internal slice. We will need this state
			// later.
			oldIovecs := append([]unix.Iovec(nil), iovecs...)

			// Test the buffer that get pulled.
			buf := b.pullBuffer(c.n)
			defer buf.Release()
			var lengths []int
			buf.Apply(func(v *buffer.View) {
				lengths = append(lengths, v.Size())
			})
			if !slices.Equal(lengths, c.wantLengths) {
				t.Errorf("Pulled view lengths = %v, want %v", lengths, c.wantLengths)
			}

			// Test that new views get reallocated.
			for i, newIov := range b.nextIovecs() {
				if i < c.wantUsed {
					if newIov.Base == oldIovecs[i].Base {
						t.Errorf("b.views[%d] should have been reallocated", i)
					}
				} else {
					if newIov.Base != oldIovecs[i].Base {
						t.Errorf("b.views[%d] should not have been reallocated", i)
					}
				}
			}
		})
	}
}

func TestIovecBufferSkipVnetHdr(t *testing.T) {
	for _, test := range []struct {
		desc    string
		readN   int
		wantLen int
	}{
		{
			desc:    "nothing read",
			readN:   0,
			wantLen: 0,
		},
		{
			desc:    "smaller than vnet header",
			readN:   virtioNetHdrSize - 1,
			wantLen: 0,
		},
		{
			desc:    "header skipped",
			readN:   virtioNetHdrSize + 512,
			wantLen: 512,
		},
	} {
		t.Run(test.desc, func(t *testing.T) {
			b := newIovecBuffer([]int{128, 256, 512, 1024}, true)
			defer b.release()
			// Pretend a read happened.
			b.nextIovecs()
			buf := b.pullBuffer(test.readN)
			defer buf.Release()
			if got, want := int(buf.Size()), test.wantLen; got != want {
				t.Errorf("b.pullView(%d).Size() = %d; want %d", test.readN, got, want)
			}
			if got, want := len(buf.Flatten()), test.wantLen; got != want {
				t.Errorf("b.pullView(%d).ToOwnedView() has length %d; want %d", test.readN, got, want)
			}
		})
	}
}

func TestIovecBufferReleaseTwice(t *testing.T) {
	b := newIovecBuffer(BufConfig, false /* skipsVnetHdr */)
	b.nextIovecs()
	b.release()
	b.release()
}

func TestRecvMMsgDispatchAfterRelease(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("Socketpair = %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	ethHdr := []byte{
		1, 2, 3, 4, 5, 60,
		1, 2, 3, 4, 5, 61,
		8, 0,
	}
	netHdr := []byte{0x40, 0, 0, 0}
	frame := append(append([]byte(nil), ethHdr...), netHdr...)
	sink := &fakeNetworkDispatcher{}
	d, err := newRecvMMsgDispatcher(fds[0], &endpoint{
		addr:    tcpip.LinkAddress(ethHdr[:header.EthernetAddressSize]),
		hdrSize: len(ethHdr),
	})
	if err != nil {
		t.Fatalf("newRecvMMsgDispatcher = %v", err)
	}
	defer d.close()
	defer d.release()
	defer sink.releasePackets()
	var processors processorManager
	processors.start(1, false, sink)

	// The first dispatch sends 1 packet, filling up one message header.
	// The second dispatch sends 2 packets, filling up two message headers.
	// With a proper release, 3 packets should be received.
	for _, n := range []int{1, 2} {
		for i := 0; i < n; i++ {
			if err := unix.Sendmsg(fds[1], frame, nil, nil, 0); err != nil {
				t.Fatalf("Sendmsg = %v", err)
			}
		}
		if ok, err := d.dispatch(&processors); !ok || err != nil {
			t.Fatalf("d.dispatch(&processors) = %v, %v", ok, err)
		}
		d.release()
	}

	if got, want := len(sink.pkts), 3; got != want {
		t.Fatalf("len(sink.pkts) = %d, want %d", got, want)
	}
	for i, pkt := range sink.pkts {
		if got, want := pkt.Data().Size(), len(netHdr); got != want {
			t.Errorf("sink.pkts[%d].Data().Size() = %d, want %d", i, got, want)
		}
	}
}

// fakeNetworkDispatcher delivers packets to pkts.
type fakeNetworkDispatcher struct {
	pkts []*stack.PacketBuffer
}

func (d *fakeNetworkDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.pkts = append(d.pkts, pkt.Clone())
}

func (*fakeNetworkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	panic("not implemented")
}

func (d *fakeNetworkDispatcher) releasePackets() {
	for _, pkt := range d.pkts {
		pkt.DecRef()
	}
}

func TestDispatchPacketFormat(t *testing.T) {
	// A virtioNetHdr for TCPv4 segments of 1448 bytes coalesced by the host.
	groVnetHdr := (&virtioNetHdr{gsoType: _VIRTIO_NET_HDR_GSO_TCPV4, gsoSize: 1448}).marshal()
	for _, test := range []struct {
		name          string
		newDispatcher func(fd int, e *endpoint) (linkDispatcher, error)
		vnetHdr       []byte
		ethHdr        []byte
		netHdr        []byte
	}{
		{
			name:          "readVDispatcher",
			newDispatcher: newReadVDispatcher,
			ethHdr: []byte{
				1, 2, 3, 4, 5, 60,
				1, 2, 3, 4, 5, 61,
				8, 0,
			},
			netHdr: []byte{0x40, 0, 0, 0},
		},
		{
			name:          "recvMMsgDispatcher",
			newDispatcher: newRecvMMsgDispatcher,
			ethHdr: []byte{
				1, 2, 3, 4, 5, 60,
				1, 2, 3, 4, 5, 61,
				8, 0,
			},
			netHdr: []byte{0x40, 0, 0, 0},
		},
		{
			name:          "readVDispatcherHostGRO",
			newDispatcher: newReadVDispatcher,
			vnetHdr:       groVnetHdr,
			ethHdr: []byte{
				1, 2, 3, 4, 5, 60,
				1, 2, 3, 4, 5, 61,
				8, 0,
			},
			netHdr: []byte{0x40, 0, 0, 0},
		},
		{
			name:          "recvMMsgDispatcherHostGRO",
			newDispatcher: newRecvMMsgDispatcher,
			vnetHdr:       groVnetHdr,
			ethHdr: []byte{
				1, 2, 3, 4, 5, 60,
				1, 2, 3, 4, 5, 61,
				8, 0,
			},
			netHdr: []byte{0x40, 0, 0, 0},
		},
		{
			name:          "readVDispatcherNoEth",
			newDispatcher: newReadVDispatcher,
			// Links without an Ethernet header rely on the IPv4 header to
			// determine the network protocol, so it must be well formed.
			netHdr: []byte{
				0x45, 0, 0, 24, // Version/IHL, DSCP/ECN, total length.
				0, 0, 0, 0, // ID, flags and fragment offset.
				64, byte(header.TCPProtocolNumber), 0, 0, // TTL, protocol, checksum.
				192, 168, 0, 1, // Src addr.
				192, 168, 0, 2, // Dst addr.

				// TCP source and destination ports.
				0, 80, 0, 81,
			},
		},
		{
			name:          "readVDispatcherNoEthIPv6",
			newDispatcher: newReadVDispatcher,
			netHdr: []byte{
				0x60, 0, 0, 0, // IPv6 Preamble
				0, 0x04, 0, 0, // IPv6 Preamble
				byte(header.IPv6HopByHopOptionsExtHdrIdentifier), // Next header
				0xff,                   // Hop limit
				0, 0, 0, 0, 0, 0, 0, 0, // Src addr
				0, 0, 0, 0, 0, 0, 0, 0,
				0, 0, 0, 0, 0, 0, 0, 0, // Dst addr
				0, 0, 0, 0, 0, 0, 0, 0,

				// Hop by hop extension header.
				byte(header.IPv6DestinationOptionsExtHdrIdentifier),
				0x8,              // Length.
				0, 0, 0, 0, 0, 0, // Padding.

				// Destination options extension header.
				0,                // Next header (none)
				0x8,              // Length.
				0, 0, 0, 0, 0, 0, // Padding.

				// payload data.
				1, 2, 3, 4,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Create a socket pair to send/recv.
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatal(err)
			}

			data := append(append(test.vnetHdr, test.ethHdr...), test.netHdr...)
			err = unix.Sendmsg(fds[1], data, nil, nil, 0)
			if err != nil {
				t.Fatal(err)
			}

			// Create and run dispatcher once.
			sink := &fakeNetworkDispatcher{}
			var addr tcpip.LinkAddress
			if len(test.ethHdr) > 0 {
				addr = tcpip.LinkAddress(test.ethHdr[:header.EthernetAddressSize])
			}
			gsoKind := stack.GSONotSupported
			if len(test.vnetHdr) > 0 {
				gsoKind = stack.HostGSOSupported
			}
			ep := &endpoint{
				addr:    addr,
				hdrSize: len(test.ethHdr),
				gsoKind: gsoKind,
			}
			d, err := test.newDispatcher(fds[0], ep)
			if err != nil {
				t.Fatal(err)
			}
			defer d.release()
			var m processorManager
			m.start(1, false, sink)
			if ok, err := d.dispatch(&m); !ok || err != nil {
				t.Fatalf("d.dispatch() = %v, %v", ok, err)
			}

			// Verify packet.
			if got, want := len(sink.pkts), 1; got != want {
				t.Fatalf("len(sink.pkts) = %d, want %d", got, want)
			}
			pkt := sink.pkts[0]
			defer pkt.DecRef()
			if len(test.ethHdr) > 0 {
				if got, want := len(pkt.LinkHeader().Slice()), header.EthernetMinimumSize; got != want {
					t.Errorf("pkt.LinkHeader().View().Size() = %d, want %d", got, want)
				}
			}
			if got, want := pkt.Data().Size(), len(test.netHdr); got != want {
				t.Errorf("pkt.Data().Size() = %d, want %d", got, want)
			}
			wantProto := header.IPv4ProtocolNumber
			if header.IPVersion(test.netHdr[:]) == header.IPv6Version {
				wantProto = header.IPv6ProtocolNumber
			}
			if pkt.NetworkProtocolNumber != wantProto {
				t.Errorf("pkt.NetworkProtocolNumber = %d, want %d", pkt.NetworkProtocolNumber, wantProto)
			}
			var wantGROSegmentSize uint16
			if len(test.vnetHdr) > 0 {
				wantGROSegmentSize = 1448
			}
			if pkt.GROSegmentSize != wantGROSegmentSize {
				t.Errorf("pkt.GROSegmentSize = %d, want %d", pkt.GROSegmentSize, wantGROSegmentSize)
			}
		})
	}
}

// hostGSOFrame returns an Ethernet frame with an IP header of the given version
// and transport protocol, followed by payloadSize zero bytes. An IPv4 header
// carries ipv4Options.
func hostGSOFrame(version int, protocol tcpip.TransportProtocolNumber, payloadSize int, ipv4Options ...header.IPv4SerializableOption) []byte {
	eth := []byte{1, 2, 3, 4, 5, 60, 1, 2, 3, 4, 5, 61, 0x08, 0x00}
	var ip []byte
	switch version {
	case header.IPv4Version:
		opts := header.IPv4OptionsSerializer(ipv4Options)
		ip = make([]byte, header.IPv4MinimumSize+int(opts.Length()))
		header.IPv4(ip).Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip) + payloadSize),
			TTL:         64,
			Protocol:    uint8(protocol),
			SrcAddr:     netip.MustParseAddr("10.0.0.1"),
			DstAddr:     netip.MustParseAddr("10.0.0.2"),
			Options:     opts,
		})
	case header.IPv6Version:
		eth[12], eth[13] = 0x86, 0xdd
		ip = make([]byte, header.IPv6MinimumSize)
		header.IPv6(ip).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(payloadSize),
			TransportProtocol: protocol,
			HopLimit:          64,
			SrcAddr:           netip.MustParseAddr("fd00::1"),
			DstAddr:           netip.MustParseAddr("fd00::2"),
		})
	}
	return slices.Concat(eth, ip, make([]byte, payloadSize))
}

type ipv6ExtHdrSpec struct {
	id   header.IPv6ExtensionHeaderIdentifier
	size int
}

// hostGSOFrameWithIPv6ExtHdrs returns an Ethernet frame carrying an IPv6 header
// followed by extHdrs, then payloadSize zero bytes for protocol.
func hostGSOFrameWithIPv6ExtHdrs(protocol tcpip.TransportProtocolNumber, payloadSize int, extHdrs ...ipv6ExtHdrSpec) []byte {
	extTotal := 0
	for _, eh := range extHdrs {
		extTotal += eh.size
	}
	firstNext := protocol
	if len(extHdrs) > 0 {
		firstNext = tcpip.TransportProtocolNumber(extHdrs[0].id)
	}
	frame := hostGSOFrame(header.IPv6Version, firstNext, extTotal+payloadSize)
	offset := header.EthernetMinimumSize + header.IPv6MinimumSize
	for i, eh := range extHdrs {
		next := protocol
		if i+1 < len(extHdrs) {
			next = tcpip.TransportProtocolNumber(extHdrs[i+1].id)
		}
		buf := frame[offset : offset+eh.size]
		buf[0] = uint8(next)
		if eh.id != header.IPv6FragmentExtHdrIdentifier {
			buf[1] = uint8(eh.size/8 - 1)
		}
		offset += eh.size
	}
	return frame
}

// hostGSOIPv4Fragment returns an Ethernet frame carrying an IPv4 UDP fragment
// with the given flags and fragment offset.
func hostGSOIPv4Fragment(flags uint8, fragmentOffset uint16, payloadSize int) []byte {
	eth := []byte{1, 2, 3, 4, 5, 60, 1, 2, 3, 4, 5, 61, 0x08, 0x00}
	ip := make([]byte, header.IPv4MinimumSize)
	header.IPv4(ip).Encode(&header.IPv4Fields{
		TotalLength:    uint16(len(ip) + payloadSize),
		ID:             1,
		Flags:          flags,
		FragmentOffset: fragmentOffset,
		TTL:            64,
		Protocol:       uint8(header.UDPProtocolNumber),
		SrcAddr:        netip.MustParseAddr("10.0.0.1"),
		DstAddr:        netip.MustParseAddr("10.0.0.2"),
	})
	return slices.Concat(eth, ip, make([]byte, payloadSize))
}

// TestDispatchHostGRODatagramSize checks the TCP segment and UDP datagram sizes
// that dispatchers record for packets that the host coalesced, as Linux
// describes them in the virtioNetHdr of a packet socket.
func TestDispatchHostGRODatagramSize(t *testing.T) {
	// Offsets of headers in an Ethernet frame with an IPv4 header. A VXLAN
	// packet carries an Ethernet frame behind its UDP and VXLAN headers.
	const (
		udpV4     = header.EthernetMinimumSize + header.IPv4MinimumSize
		udpV6     = header.EthernetMinimumSize + header.IPv6MinimumSize
		innerIPv4 = udpV4 + header.UDPMinimumSize + 8 + header.EthernetMinimumSize
		innerL4   = innerIPv4 + header.IPv4MinimumSize
	)
	// An extension header sized so csumStart fits in BufConfig[0] while
	// csumStart+header.UDPMinimumSize crosses into the next view.
	extHdrAtFirstViewBoundary := (BufConfig[0] - udpV6) &^ 7
	// Two chained extension headers whose second header starts past BufConfig[0],
	// so pulling up the second header merges views unless rejected beforehand.
	chainedExtPastFirstView := []ipv6ExtHdrSpec{
		{id: header.IPv6DestinationOptionsExtHdrIdentifier, size: 80},
		{id: header.IPv6DestinationOptionsExtHdrIdentifier, size: 8},
	}
	malformedIHL4 := hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000)
	malformedIHL4[header.EthernetMinimumSize] = 0x44
	truncatedExtHdr := hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{
		id:   header.IPv6DestinationOptionsExtHdrIdentifier,
		size: 16,
	})
	for _, test := range []struct {
		name          string
		vnetHdr       virtioNetHdr
		frame         []byte
		noLinkHeader  bool
		wantSegment   uint16
		wantDatagram  uint16
		wantFirstView int
	}{
		{
			name:          "UDPv4",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV4, csumOffset: 6},
			frame:         hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000),
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			// IP_OPTIONS with a Router Alert option makes the IPv4 header 24 bytes.
			name:          "UDPv4 with options",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV4 + 4, csumOffset: 6},
			frame:         hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000, &header.IPv4SerializableRouterAlertOption{}),
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv4 without link header",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: header.IPv4MinimumSize, csumOffset: 6},
			frame:         hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000)[header.EthernetMinimumSize:],
			noLinkHeader:  true,
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6, csumOffset: 6},
			frame:         hostGSOFrame(header.IPv6Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000),
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6 with hop-by-hop options",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 8, csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{id: header.IPv6HopByHopOptionsExtHdrIdentifier, size: 8}),
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6 with routing header",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 16, csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{id: header.IPv6RoutingExtHdrIdentifier, size: 16}),
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6 with destination options at first view boundary",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: uint16(udpV6 + extHdrAtFirstViewBoundary), csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{id: header.IPv6DestinationOptionsExtHdrIdentifier, size: extHdrAtFirstViewBoundary}),
			wantDatagram:  1000,
			wantFirstView: BufConfig[0],
		},
		{
			name:    "UDPv6 with chained extension headers past first view",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 104, csumOffset: 6},
			frame: hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000,
				ipv6ExtHdrSpec{id: header.IPv6HopByHopOptionsExtHdrIdentifier, size: 80},
				ipv6ExtHdrSpec{id: header.IPv6RoutingExtHdrIdentifier, size: 16},
				ipv6ExtHdrSpec{id: header.IPv6DestinationOptionsExtHdrIdentifier, size: 8},
			),
			wantDatagram: 1000,
		},
		{
			name:          "UDPv6 with fragment header",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 8, csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{id: header.IPv6FragmentExtHdrIdentifier, size: 8}),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6 with truncated extension header",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 8, csumOffset: 6},
			frame:         truncatedExtHdr,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6 with destination options and checksum start past first view",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: uint16(BufConfig[0] + 64), csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{id: header.IPv6DestinationOptionsExtHdrIdentifier, size: 8}),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDPv6 tunnel with csumStart past first view",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: uint16(BufConfig[0] + 4), csumOffset: 6},
			frame:         hostGSOFrame(header.IPv6Version, header.UDPProtocolNumber, header.UDPMinimumSize+3200),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDP in VXLAN",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: uint16(BufConfig[0] + 64), csumOffset: 6},
			frame:         hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, innerL4-udpV4+header.UDPMinimumSize+3000),
			wantFirstView: BufConfig[0],
		},
		{
			name:        "TCP in VXLAN",
			vnetHdr:     virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_TCPV4, gsoSize: 1448, csumStart: innerL4, csumOffset: 16},
			frame:       hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, innerL4-udpV4+header.TCPMinimumSize+3*1448),
			wantSegment: 1448,
		},
		{
			name:          "UDP without checksum to complete",
			vnetHdr:       virtioNetHdr{flags: 2 /* VIRTIO_NET_HDR_F_DATA_VALID */, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 88, csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, chainedExtPastFirstView...),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDP with the checksum offset of TCP",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 88, csumOffset: 16},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, chainedExtPastFirstView...),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "UDP with zero gsoSize",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 0, csumStart: udpV6 + 88, csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, chainedExtPastFirstView...),
			wantFirstView: BufConfig[0],
		},
		{
			name:    "UDP GSO type on TCP",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV4, csumOffset: 6},
			frame:   hostGSOFrame(header.IPv4Version, header.TCPProtocolNumber, header.UDPMinimumSize+3000),
		},
		{
			name:          "IPv4 first fragment",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 500, csumStart: udpV4, csumOffset: 6},
			frame:         hostGSOIPv4Fragment(header.IPv4FlagMoreFragments, 0, header.UDPMinimumSize+1000),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "IPv4 non-first fragment",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 500, csumStart: udpV4, csumOffset: 6},
			frame:         hostGSOIPv4Fragment(0, 1008, 1000),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "IPv4 header shorter than minimum",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: header.EthernetMinimumSize + 16, csumOffset: 6},
			frame:         malformedIHL4,
			wantFirstView: BufConfig[0],
		},
		{
			name:          "truncated UDP header",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 88, csumOffset: 6},
			frame:         hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize-1, chainedExtPastFirstView...),
			wantFirstView: BufConfig[0],
		},
		{
			name:          "csumStart inside link header",
			vnetHdr:       virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: header.EthernetMinimumSize - 1, csumOffset: 6},
			frame:         hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000),
			wantFirstView: BufConfig[0],
		},
	} {
		for _, dispatcher := range []struct {
			name string
			new  func(fd int, e *endpoint) (linkDispatcher, error)
		}{
			{name: "readV", new: newReadVDispatcher},
			{name: "recvMMsg", new: newRecvMMsgDispatcher},
		} {
			t.Run(fmt.Sprintf("%s/%s", test.name, dispatcher.name), func(t *testing.T) {
				fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fds[0])
				defer unix.Close(fds[1])
				if err := unix.Sendmsg(fds[1], slices.Concat(test.vnetHdr.marshal(), test.frame), nil, nil, 0); err != nil {
					t.Fatal(err)
				}

				sink := &fakeNetworkDispatcher{}
				ep := &endpoint{gsoKind: stack.HostGSOSupported}
				if !test.noLinkHeader {
					ep.addr = tcpip.LinkAddress(test.frame[:header.EthernetAddressSize])
					ep.hdrSize = header.EthernetMinimumSize
				}
				d, err := dispatcher.new(fds[0], ep)
				if err != nil {
					t.Fatal(err)
				}
				defer d.close()
				defer d.release()
				var m processorManager
				m.start(1, false, sink)
				if ok, err := d.dispatch(&m); !ok || err != nil {
					t.Fatalf("d.dispatch() = %v, %v", ok, err)
				}
				if got := len(sink.pkts); got != 1 {
					t.Fatalf("len(sink.pkts) = %d, want 1", got)
				}
				pkt := sink.pkts[0]
				defer pkt.DecRef()
				if pkt.GROSegmentSize != test.wantSegment {
					t.Errorf("pkt.GROSegmentSize = %d, want %d", pkt.GROSegmentSize, test.wantSegment)
				}
				if pkt.GRODatagramSize != test.wantDatagram {
					t.Errorf("pkt.GRODatagramSize = %d, want %d", pkt.GRODatagramSize, test.wantDatagram)
				}
				if test.wantFirstView > 0 {
					vl, _ := pkt.AsViewList()
					if vl.Empty() {
						t.Fatalf("empty view list, want first view size %d", test.wantFirstView)
					}
					if got := vl.Front().Size(); got != test.wantFirstView {
						t.Errorf("first view size = %d, want %d", got, test.wantFirstView)
					}
				}
			})
		}
	}
}

func countEventFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir(/proc/self/fd) = %v", err)
	}
	n := 0
	for _, e := range entries {
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && strings.Contains(target, "anon_inode:[eventfd]") {
			n++
		}
	}
	return n
}

// TestCloseReleasesStopFDs checks that removing an endpoint releases the
// eventfds its dispatchers use to stop, in every dispatch mode.
func TestCloseReleasesStopFDs(t *testing.T) {
	for _, mode := range []PacketDispatchMode{Readv, RecvMMsg} {
		before := countEventFDs(t)
		for i := 0; i < 10; i++ {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
			if err != nil {
				t.Fatalf("Socketpair = %v", err)
			}
			ep, err := New(&Options{FDs: []int{fds[0]}, MTU: 1500, PacketDispatchMode: mode})
			if err != nil {
				t.Fatalf("New(mode=%d) = %v", mode, err)
			}
			// Mirror nic.remove: attach, then detach (which stops and
			// waits for the dispatch goroutines), then close.
			ep.Attach(&fakeNetworkDispatcher{})
			ep.Attach(nil)
			ep.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
		}
		if after := countEventFDs(t); after != before {
			t.Errorf("mode %d: eventfds before=%d after=%d, want equal", mode, before, after)
		}
	}
}

func TestIovecBufferRetainsPackets(t *testing.T) {
	for _, size := range []int{0, 128, 129, 1500, 9000} {
		for _, vnet := range []bool{false, true} {
			t.Run(fmt.Sprintf("size=%d/vnet=%t", size, vnet), func(t *testing.T) {
				recv := newIovecBuffer(BufConfig, vnet)
				defer recv.release()
				n := size
				if vnet {
					n += virtioNetHdrSize
				}
				input := make([]byte, n)
				for i := range input {
					input[i] = byte(i ^ (i >> 8))
				}
				remaining := input
				for _, iov := range recv.nextIovecs() {
					copied := copy(unsafe.Slice(iov.Base, int(iov.Len)), remaining)
					remaining = remaining[copied:]
				}
				pkt := recv.pullBuffer(n)
				defer pkt.Release()
				for _, iov := range recv.nextIovecs() {
					clear(unsafe.Slice(iov.Base, int(iov.Len)))
				}
				if got, want := pkt.Flatten(), input[len(input)-size:]; !bytes.Equal(got, want) {
					t.Fatalf("received payload changed after refill: got %x, want %x", got, want)
				}
			})
		}
	}
}

// chanDispatcher delivers each packet to a channel.
type chanDispatcher struct {
	ch chan *stack.PacketBuffer
}

func (d *chanDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.ch <- pkt.Clone()
}

func (d *chanDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// TestRecvMMsgPeerClose verifies that the RecvMMsg dispatcher delivers
// queued packets and stops when the peer of a SOCK_SEQPACKET socket closes.
func TestRecvMMsgPeerClose(t *testing.T) {
	for _, closeBeforeAttach := range []bool{true, false} {
		t.Run(fmt.Sprintf("closeBeforeAttach=%t", closeBeforeAttach), func(t *testing.T) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("Socketpair = %v", err)
			}
			defer unix.Close(fds[0])
			peerClosed := false
			closePeer := func() {
				if !peerClosed {
					peerClosed = true
					_ = unix.Close(fds[1])
				}
			}
			defer closePeer()

			closed := make(chan tcpip.Error, 1)
			ep, err := New(&Options{
				FDs:                  []int{fds[0]},
				MTU:                  mtu,
				PacketDispatchMode:   RecvMMsg,
				ProcessorsPerChannel: 1,
				ClosedFunc:           func(err tcpip.Error) { closed <- err },
			})
			if err != nil {
				t.Fatalf("New = %v", err)
			}
			// Attach(nil) stops and waits for the dispatch goroutine before
			// Close releases the stop eventfd and before fds[0] is closed.
			defer func() {
				ep.Attach(nil)
				ep.Close()
			}()

			// Queue two IPv4 packets before closing the peer.
			const numPkts = 2
			pkt := make([]byte, 40)
			pkt[0] = 0x45
			for i := 0; i < numPkts; i++ {
				if _, err := unix.Write(fds[1], pkt); err != nil {
					t.Fatalf("Write(%d) = %v", i, err)
				}
			}
			if closeBeforeAttach {
				closePeer()
			}
			sink := &chanDispatcher{ch: make(chan *stack.PacketBuffer, 10)}
			ep.Attach(sink)

			for i := 0; i < numPkts; i++ {
				select {
				case got := <-sink.ch:
					if got.Size() != len(pkt) {
						t.Errorf("packet %d: delivered size = %d, want %d", i, got.Size(), len(pkt))
					}
					got.DecRef()
				case <-time.After(10 * time.Second):
					t.Fatalf("timed out waiting for packet %d sent before the peer closed", i)
				}
			}
			if !closeBeforeAttach {
				closePeer()
			}

			select {
			case err := <-closed:
				switch err.(type) {
				case *tcpip.ErrClosedForReceive, *tcpip.ErrConnectionReset:
				default:
					t.Errorf("ClosedFunc got %v, want ErrClosedForReceive or ErrConnectionReset", err)
				}
				// When the peer closes before Attach, recvmmsg returns the
				// queued packets followed by zero-length messages. The
				// dispatcher then stops with ErrClosedForReceive and does not
				// reach ppoll.
				if _, ok := err.(*tcpip.ErrClosedForReceive); closeBeforeAttach && !ok {
					t.Errorf("ClosedFunc got %v, want ErrClosedForReceive", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("dispatcher did not stop after the peer closed")
			}
		})
	}
}

// TestRecvMMsgEmptyDatagram verifies that the RecvMMsg dispatcher drops a
// zero-length datagram on a SOCK_DGRAM socket and keeps reading. The empty
// datagram is sent first so that it is the first message recvmmsg returns.
func TestRecvMMsgEmptyDatagram(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair = %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	closed := make(chan tcpip.Error, 1)
	ep, err := New(&Options{
		FDs:                  []int{fds[0]},
		MTU:                  mtu,
		PacketDispatchMode:   RecvMMsg,
		ProcessorsPerChannel: 1,
		ClosedFunc:           func(err tcpip.Error) { closed <- err },
	})
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	sink := &chanDispatcher{ch: make(chan *stack.PacketBuffer, 10)}
	ep.Attach(sink)
	defer func() {
		ep.Attach(nil)
		ep.Close()
	}()

	if err := unix.Sendto(fds[1], nil, 0, nil); err != nil {
		t.Fatalf("Sendto(empty datagram) = %v", err)
	}
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	if _, err := unix.Write(fds[1], pkt); err != nil {
		t.Fatalf("Write = %v", err)
	}

	select {
	case got := <-sink.ch:
		if got.Size() != len(pkt) {
			t.Errorf("delivered size = %d, want %d", got.Size(), len(pkt))
		}
		got.DecRef()
	case err := <-closed:
		t.Fatalf("dispatcher stopped with %v after an empty datagram", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the packet sent after an empty datagram")
	}
}

// pausedBatchReader lets detach run while the worker has taken one packet,
// another is queued, and the FD reader still has a packet to enqueue.
type pausedBatchReader struct {
	delivered chan struct{}
	resume    chan struct{}
	stopped   chan struct{}
	released  chan struct{}
}

func (r *pausedBatchReader) dispatch(m *processorManager) (bool, tcpip.Error) {
	queue := func(onRelease func()) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{OnRelease: onRelease})
		pkt.NetworkProtocolNumber = header.ARPProtocolNumber
		m.queuePacket(pkt, true)
		pkt.DecRef()
	}
	released := func() { r.released <- struct{}{} }
	queue(func() {
		close(r.delivered)
		<-r.resume
		released()
	})
	queue(released)
	m.wakeReady()
	<-r.stopped
	queue(released)
	m.wakeReady()
	return false, nil
}

func (r *pausedBatchReader) Stop()  { close(r.stopped) }
func (*pausedBatchReader) release() {}
func (*pausedBatchReader) close()   {}

func TestDetachedReceiveBatch(t *testing.T) {
	reader := &pausedBatchReader{
		delivered: make(chan struct{}),
		resume:    make(chan struct{}),
		stopped:   make(chan struct{}),
		released:  make(chan struct{}, 3),
	}
	ep := &endpoint{inboundDispatchers: []linkDispatcher{reader}, processorsPerChannel: 2}
	sink := &fakeNetworkDispatcher{}
	defer sink.releasePackets()

	ep.Attach(sink)
	<-reader.delivered
	ep.Attach(nil)
	close(reader.resume)
	for range 3 {
		<-reader.released
	}
	if got := len(sink.pkts); got != 1 {
		t.Errorf("delivered %d packets across detach, want only the first", got)
	}
}

func TestInjectableAttachment(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	ep, err := NewInjectable(fds[0], mtu, stack.CapabilityNone)
	if err != nil {
		t.Fatal(err)
	}
	inject := func(data string) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte(data))})
		defer pkt.DecRef()
		ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
	}
	sink := &fakeNetworkDispatcher{}
	defer sink.releasePackets()

	ep.Attach(sink)
	if !ep.IsAttached() {
		t.Error("IsAttached returned false after attaching the dispatcher")
	}
	inject("attached")
	ep.Attach(nil)
	if ep.IsAttached() {
		t.Error("IsAttached returned true after detaching the dispatcher")
	}
	inject("detached")
	if len(sink.pkts) != 1 {
		t.Fatalf("received %d packets, want 1", len(sink.pkts))
	}
	if got := string(sink.pkts[0].Data().AsRange().ToSlice()); got != "attached" {
		t.Errorf("received %q, want attached", got)
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}

func BenchmarkIovecBuffer(b *testing.B) {
	for _, size := range []int{64, 1500, 9000} {
		for _, vnet := range []bool{false, true} {
			b.Run(fmt.Sprintf("size=%d/vnet=%t", size, vnet), func(b *testing.B) {
				recv := newIovecBuffer(BufConfig, vnet)
				defer recv.release()
				var pending [MaxMsgsPerRecv]buffer.Buffer
				defer func() {
					for i := range pending {
						pending[i].Release()
					}
				}()
				n := size
				if vnet {
					n += virtioNetHdrSize
				}
				payload := make([]byte, n)
				recv.nextIovecs()
				b.ReportAllocs()
				b.SetBytes(int64(size))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					slot := i % len(pending)
					pending[slot].Release()
					remaining := payload
					for _, iov := range recv.nextIovecs() {
						copied := copy(unsafe.Slice(iov.Base, int(iov.Len)), remaining)
						remaining = remaining[copied:]
						if len(remaining) == 0 {
							break
						}
					}
					if len(remaining) != 0 {
						b.Fatal("receive buffers cannot hold payload")
					}
					pending[slot] = recv.pullBuffer(n)
				}
			})
		}
	}
}
