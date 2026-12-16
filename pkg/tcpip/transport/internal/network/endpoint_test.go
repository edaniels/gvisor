// Copyright 2021 The gVisor Authors.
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

package network_test

import (
	"fmt"
	"net/netip"
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport"
	"gvisor.dev/gvisor/pkg/tcpip/transport/internal/network"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	ipv4NICAddr    = netip.AddrFrom4([4]byte{1, 2, 3, 4})
	ipv6NICAddr    = netip.MustParseAddr("a::1")
	ipv4RemoteAddr = netip.AddrFrom4([4]byte{6, 7, 8, 9})
	ipv6RemoteAddr = netip.MustParseAddr("b::1")
)

func TestEndpointStateTransitions(t *testing.T) {
	const nicID = 1

	data := []byte{1, 2, 4, 5}
	v4Checker := func(t *testing.T, v *buffer.View) {
		checker.IPv4(t, v,
			checker.SrcAddr(ipv4NICAddr),
			checker.DstAddr(ipv4RemoteAddr),
			checker.IPPayload(data),
		)
	}

	v6Checker := func(t *testing.T, v *buffer.View) {
		checker.IPv6(t, v,
			checker.SrcAddr(ipv6NICAddr),
			checker.DstAddr(ipv6RemoteAddr),
			checker.IPPayload(data),
		)
	}

	tests := []struct {
		name                    string
		netProto                tcpip.NetworkProtocolNumber
		expectedMaxHeaderLength uint16
		expectedNetProto        tcpip.NetworkProtocolNumber
		expectedLocalAddr       netip.Addr
		bindAddr                netip.Addr
		expectedBoundAddr       netip.Addr
		remoteAddr              netip.Addr
		expectedRemoteAddr      netip.Addr
		checker                 func(*testing.T, *buffer.View)
		resume                  bool
	}{
		{
			name:                    "IPv4",
			netProto:                ipv4.ProtocolNumber,
			expectedMaxHeaderLength: header.IPv4MaximumHeaderSize,
			expectedNetProto:        ipv4.ProtocolNumber,
			expectedLocalAddr:       ipv4NICAddr,
			bindAddr:                header.IPv4AllSystems,
			expectedBoundAddr:       header.IPv4AllSystems,
			remoteAddr:              ipv4RemoteAddr,
			expectedRemoteAddr:      ipv4RemoteAddr,
			checker:                 v4Checker,
			resume:                  false,
		},
		{
			name:                    "IPv6",
			netProto:                ipv6.ProtocolNumber,
			expectedMaxHeaderLength: header.IPv6FixedHeaderSize,
			expectedNetProto:        ipv6.ProtocolNumber,
			expectedLocalAddr:       ipv6NICAddr,
			bindAddr:                header.IPv6AllNodesMulticastAddress,
			expectedBoundAddr:       header.IPv6AllNodesMulticastAddress,
			remoteAddr:              ipv6RemoteAddr,
			expectedRemoteAddr:      ipv6RemoteAddr,
			checker:                 v6Checker,
			resume:                  false,
		},
		{
			name:                    "IPv4-mapped-IPv6",
			netProto:                ipv6.ProtocolNumber,
			expectedMaxHeaderLength: header.IPv4MaximumHeaderSize,
			expectedNetProto:        ipv4.ProtocolNumber,
			expectedLocalAddr:       ipv4NICAddr,
			bindAddr:                netip.MustParseAddr("::ffff:e000:0001"),
			expectedBoundAddr:       header.IPv4AllSystems,
			remoteAddr:              netip.MustParseAddr("::ffff:0607:0809"),
			expectedRemoteAddr:      ipv4RemoteAddr,
			checker:                 v4Checker,
			resume:                  false,
		},
		{
			name:                    "IPv4-resume",
			netProto:                ipv4.ProtocolNumber,
			expectedMaxHeaderLength: header.IPv4MaximumHeaderSize,
			expectedNetProto:        ipv4.ProtocolNumber,
			expectedLocalAddr:       ipv4NICAddr,
			bindAddr:                header.IPv4AllSystems,
			expectedBoundAddr:       header.IPv4AllSystems,
			remoteAddr:              ipv4RemoteAddr,
			expectedRemoteAddr:      ipv4RemoteAddr,
			checker:                 v4Checker,
			resume:                  true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
				Clock:              &faketime.NullClock{},
			})
			defer s.Destroy()
			e := channel.New(1, header.IPv6MinimumMTU, "")
			if err := s.CreateNIC(nicID, e); err != nil {
				t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
			}

			ipv4ProtocolAddr := tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: tcpip.FullPrefix(ipv4NICAddr),
			}
			if err := s.AddProtocolAddress(nicID, ipv4ProtocolAddr, stack.AddressProperties{}); err != nil {
				t.Fatalf("s.AddProtocolAddress(%d, %+v, {}: %s", nicID, ipv4ProtocolAddr, err)
			}
			ipv6ProtocolAddr := tcpip.ProtocolAddress{
				Protocol:          ipv6.ProtocolNumber,
				AddressWithPrefix: tcpip.FullPrefix(ipv6NICAddr),
			}

			if err := s.AddProtocolAddress(nicID, ipv6ProtocolAddr, stack.AddressProperties{}); err != nil {
				t.Fatalf("s.AddProtocolAddress(%d, %+v, {}): %s", nicID, ipv6ProtocolAddr, err)
			}

			s.SetRouteTable([]tcpip.Route{
				{Destination: tcpip.FullPrefix(ipv4RemoteAddr).Masked(), NIC: nicID},
				{Destination: tcpip.FullPrefix(ipv6RemoteAddr).Masked(), NIC: nicID},
			})

			var ops tcpip.SocketOptions
			var ep network.Endpoint
			var wq waiter.Queue
			ep.Init(s, test.netProto, udp.ProtocolNumber, &ops, &wq)
			defer ep.Close()
			if state := ep.State(); state != transport.DatagramEndpointStateInitial {
				t.Fatalf("got ep.State() = %s, want = %s", state, transport.DatagramEndpointStateInitial)
			}

			bindAddr := tcpip.FullAddress{Addr: test.bindAddr}
			if err := ep.Bind(bindAddr); err != nil {
				t.Fatalf("ep.Bind(%#v): %s", bindAddr, err)
			}
			if state := ep.State(); state != transport.DatagramEndpointStateBound {
				t.Fatalf("got ep.State() = %s, want = %s", state, transport.DatagramEndpointStateBound)
			}
			if diff := cmp.Diff(tcpip.FullAddress{Addr: test.expectedBoundAddr}, ep.GetLocalAddress(), cmpopts.EquateComparable(netip.Addr{})); diff != "" {
				t.Errorf("ep.GetLocalAddress() mismatch (-want +got):\n%s", diff)
			}
			if addr, connected := ep.GetRemoteAddress(); connected {
				t.Errorf("got ep.GetRemoteAddress() = (true, %#v), want = (false, _)", addr)
			}

			connectAddr := tcpip.FullAddress{Addr: test.remoteAddr}
			if err := ep.Connect(connectAddr); err != nil {
				t.Fatalf("ep.Connect(%#v): %s", connectAddr, err)
			}
			if state := ep.State(); state != transport.DatagramEndpointStateConnected {
				t.Fatalf("got ep.State() = %s, want = %s", state, transport.DatagramEndpointStateConnected)
			}
			if diff := cmp.Diff(tcpip.FullAddress{Addr: test.expectedLocalAddr}, ep.GetLocalAddress(), cmpopts.EquateComparable(netip.Addr{})); diff != "" {
				t.Errorf("ep.GetLocalAddress() mismatch (-want +got):\n%s", diff)
			}
			if addr, connected := ep.GetRemoteAddress(); !connected {
				t.Errorf("got ep.GetRemoteAddress() = (false, _), want = (true, %#v)", connectAddr)
			} else if diff := cmp.Diff(tcpip.FullAddress{Addr: test.expectedRemoteAddr}, addr, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
				t.Errorf("remote address mismatch (-want +got):\n%s", diff)
			}

			ctx, err := ep.AcquireContextForWrite(tcpip.WriteOptions{})
			if err != nil {
				t.Fatalf("ep.AcquireContexForWrite({}): %s", err)
			}
			defer ctx.Release()
			info := ctx.PacketInfo()
			if diff := cmp.Diff(network.WritePacketInfo{
				NetProto:                    test.expectedNetProto,
				LocalAddress:                test.expectedLocalAddr,
				RemoteAddress:               test.expectedRemoteAddr,
				MaxHeaderLength:             test.expectedMaxHeaderLength,
				RequiresTXTransportChecksum: true,
			}, info, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
				t.Errorf("write packet info mismatch (-want +got):\n%s", diff)
			}
			injectPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: int(info.MaxHeaderLength),
				Payload:            buffer.MakeWithData(data),
			})
			defer injectPkt.DecRef()
			if err := ctx.WritePacket(injectPkt, false /* headerIncluded */); err != nil {
				t.Fatalf("ctx.WritePacket(_, false): %s", err)
			}
			if pkt := e.Read(); pkt == nil {
				t.Fatalf("expected packet to be read from link endpoint")
			} else {
				payload := stack.PayloadSince(pkt.NetworkHeader())
				defer payload.Release()
				test.checker(t, payload)
				pkt.DecRef()
			}

			if test.resume {
				// Remove all the routes so that Resume(..) fails.
				removed := s.RemoveRoutes(func(r tcpip.Route) bool {
					return r.NIC == nicID
				})
				if removed != 2 {
					t.Fatalf("wrong number of routes removed, got: %v, want: 2", removed)
				}
				if err := ep.Resume(s); err == nil {
					t.Fatalf("wrong error, got: nil, want: not nil")
				}
			}

			ep.Close()
			if state := ep.State(); state != transport.DatagramEndpointStateClosed {
				t.Fatalf("got ep.State() = %s, want = %s", state, transport.DatagramEndpointStateClosed)
			}
		})
	}
}

func TestBindNICID(t *testing.T) {
	const nicID = 1

	tests := []struct {
		name     string
		netProto tcpip.NetworkProtocolNumber
		bindAddr netip.Addr
		unicast  bool
	}{
		{
			name:     "IPv4 multicast",
			netProto: ipv4.ProtocolNumber,
			bindAddr: header.IPv4AllSystems,
			unicast:  false,
		},
		{
			name:     "IPv6 multicast",
			netProto: ipv6.ProtocolNumber,
			bindAddr: header.IPv6AllNodesMulticastAddress,
			unicast:  false,
		},
		{
			name:     "IPv4 unicast",
			netProto: ipv4.ProtocolNumber,
			bindAddr: ipv4NICAddr,
			unicast:  true,
		},
		{
			name:     "IPv6 unicast",
			netProto: ipv6.ProtocolNumber,
			bindAddr: ipv6NICAddr,
			unicast:  true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, testBindNICID := range []tcpip.NICID{0, nicID} {
				t.Run(fmt.Sprintf("BindNICID=%d", testBindNICID), func(t *testing.T) {
					s := stack.New(stack.Options{
						NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
						TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
						Clock:              &faketime.NullClock{},
					})
					defer s.Destroy()
					if err := s.CreateNIC(nicID, loopback.New()); err != nil {
						t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
					}

					ipv4ProtocolAddr := tcpip.ProtocolAddress{
						Protocol:          ipv4.ProtocolNumber,
						AddressWithPrefix: tcpip.FullPrefix(ipv4NICAddr),
					}
					if err := s.AddProtocolAddress(nicID, ipv4ProtocolAddr, stack.AddressProperties{}); err != nil {
						t.Fatalf("s.AddProtocolAddress(%d, %+v, {}): %s", nicID, ipv4ProtocolAddr, err)
					}
					ipv6ProtocolAddr := tcpip.ProtocolAddress{
						Protocol:          ipv6.ProtocolNumber,
						AddressWithPrefix: tcpip.FullPrefix(ipv6NICAddr),
					}
					if err := s.AddProtocolAddress(nicID, ipv6ProtocolAddr, stack.AddressProperties{}); err != nil {
						t.Fatalf("s.AddProtocolAddress(%d, %+v, {}): %s", nicID, ipv6ProtocolAddr, err)
					}

					var ops tcpip.SocketOptions
					var ep network.Endpoint
					var wq waiter.Queue
					ep.Init(s, test.netProto, udp.ProtocolNumber, &ops, &wq)
					defer ep.Close()
					if ep.WasBound() {
						t.Fatal("got ep.WasBound() = true, want = false")
					}
					wantInfo := stack.TransportEndpointInfo{NetProto: test.netProto, TransProto: udp.ProtocolNumber}
					if diff := cmp.Diff(wantInfo, ep.Info(), cmpopts.EquateComparable(netip.Addr{}, netip.AddrPort{})); diff != "" {
						t.Fatalf("ep.Info() mismatch (-want +got):\n%s", diff)
					}

					bindAddr := tcpip.FullAddress{Addr: test.bindAddr, NIC: testBindNICID}
					if err := ep.Bind(bindAddr); err != nil {
						t.Fatalf("ep.Bind(%#v): %s", bindAddr, err)
					}
					if !ep.WasBound() {
						t.Error("got ep.WasBound() = false, want = true")
					}
					wantInfo.ID = stack.TransportEndpointID{Local: netip.AddrPortFrom(bindAddr.Addr, 0)}
					wantInfo.BindAddr = bindAddr.Addr
					wantInfo.BindNICID = bindAddr.NIC
					if test.unicast {
						wantInfo.RegisterNICID = nicID
					} else {
						wantInfo.RegisterNICID = bindAddr.NIC
					}
					if diff := cmp.Diff(wantInfo, ep.Info(), cmpopts.EquateComparable(netip.Addr{}, netip.AddrPort{})); diff != "" {
						t.Errorf("ep.Info() mismatch (-want +got):\n%s", diff)
					}
				})
			}
		})
	}
}

func TestPathMTUOption(t *testing.T) {
	const nicID = 1

	tests := []struct {
		name       string
		netProto   tcpip.NetworkProtocolNumber
		nicMTU     uint32
		remoteAddr netip.Addr
		wantMTU    int
		wantErr    tcpip.Error
	}{
		{
			name:       "IPv4",
			netProto:   ipv4.ProtocolNumber,
			nicMTU:     1500,
			remoteAddr: ipv4RemoteAddr,
			wantMTU:    1500,
		},
		{
			name:       "IPv4 NIC MTU at minimum",
			netProto:   ipv4.ProtocolNumber,
			nicMTU:     header.IPv4MinimumMTU,
			remoteAddr: ipv4RemoteAddr,
			wantMTU:    header.IPv4MinimumMTU,
		},
		{
			name:       "IPv6 NIC MTU at minimum",
			netProto:   ipv6.ProtocolNumber,
			nicMTU:     header.IPv6MinimumMTU,
			remoteAddr: ipv6RemoteAddr,
			wantMTU:    header.IPv6MinimumMTU,
		},
		{
			name:       "IPv4 NIC MTU below minimum",
			netProto:   ipv4.ProtocolNumber,
			nicMTU:     header.IPv4MinimumMTU - 1,
			remoteAddr: ipv4RemoteAddr,
			wantMTU:    -1,
			wantErr:    &tcpip.ErrNotConnected{},
		},
		{
			name:       "IPv6 NIC MTU below minimum",
			netProto:   ipv6.ProtocolNumber,
			nicMTU:     header.IPv6MinimumMTU - 1,
			remoteAddr: ipv6RemoteAddr,
			wantMTU:    -1,
			wantErr:    &tcpip.ErrNotConnected{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
				Clock:              &faketime.NullClock{},
			})
			defer s.Destroy()
			if err := s.CreateNIC(nicID, channel.New(1, test.nicMTU, "")); err != nil {
				t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
			}
			for _, addr := range []tcpip.ProtocolAddress{
				{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(ipv4NICAddr)},
				{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(ipv6NICAddr)},
			} {
				if err := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("s.AddProtocolAddress(%d, %+v, {}): %s", nicID, addr, err)
				}
			}
			s.SetRouteTable([]tcpip.Route{
				{Destination: tcpip.FullPrefix(ipv4RemoteAddr).Masked(), NIC: nicID},
				{Destination: tcpip.FullPrefix(ipv6RemoteAddr).Masked(), NIC: nicID},
			})

			var ops tcpip.SocketOptions
			var ep network.Endpoint
			var wq waiter.Queue
			ep.Init(s, test.netProto, udp.ProtocolNumber, &ops, &wq)
			defer ep.Close()
			connectAddr := tcpip.FullAddress{Addr: test.remoteAddr}
			if err := ep.Connect(connectAddr); err != nil {
				t.Fatalf("ep.Connect(%#v): %s", connectAddr, err)
			}

			mtu, err := ep.GetSockOptInt(tcpip.PathMTUOption)
			if mtu != test.wantMTU || !cmp.Equal(err, test.wantErr) {
				t.Errorf("got ep.GetSockOptInt(PathMTUOption) = (%d, %v), want = (%d, %v)", mtu, err, test.wantMTU, test.wantErr)
			}
		})
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}
