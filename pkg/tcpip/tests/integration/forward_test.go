// Copyright 2020 The gVisor Authors.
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

package forward_test

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/link/veth"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/tests/utils"
	"gvisor.dev/gvisor/pkg/tcpip/testutil"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const ttl = 64

func rxICMPv4EchoRequest(e *channel.Endpoint, src, dst tcpip.Address) {
	utils.RxICMPv4EchoRequest(e, src, dst, ttl)
}

func rxICMPv6EchoRequest(e *channel.Endpoint, src, dst tcpip.Address) {
	utils.RxICMPv6EchoRequest(e, src, dst, ttl)
}

func forwardedICMPv4EchoRequestChecker(t *testing.T, v *buffer.View, src, dst tcpip.Address) {
	checker.IPv4(t, v,
		checker.SrcAddr(src),
		checker.DstAddr(dst),
		checker.TTL(ttl-1),
		checker.ICMPv4(
			checker.ICMPv4Type(header.ICMPv4Echo)))
}

func forwardedICMPv6EchoRequestChecker(t *testing.T, v *buffer.View, src, dst tcpip.Address) {
	checker.IPv6(t, v,
		checker.SrcAddr(src),
		checker.DstAddr(dst),
		checker.TTL(ttl-1),
		checker.ICMPv6(
			checker.ICMPv6Type(header.ICMPv6EchoRequest)))
}

func TestForwarding(t *testing.T) {
	const listenPort = 8080

	type endpointAndAddresses struct {
		serverEP         tcpip.Endpoint
		serverAddr       tcpip.Address
		serverReadableCH chan struct{}

		clientEP         tcpip.Endpoint
		clientAddr       tcpip.Address
		clientReadableCH chan struct{}
	}

	newEP := func(t *testing.T, s *stack.Stack, transProto tcpip.TransportProtocolNumber, netProto tcpip.NetworkProtocolNumber) (tcpip.Endpoint, chan struct{}) {
		t.Helper()
		var wq waiter.Queue
		we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
		wq.EventRegister(&we)
		ep, err := s.NewEndpoint(transProto, netProto, &wq)
		if err != nil {
			t.Fatalf("s.NewEndpoint(%d, %d, _): %s", transProto, netProto, err)
		}

		t.Cleanup(func() {
			wq.EventUnregister(&we)
		})

		return ep, ch
	}

	tests := []struct {
		name       string
		epAndAddrs func(t *testing.T, host1Stack, routerStack, host2Stack *stack.Stack, proto tcpip.TransportProtocolNumber) endpointAndAddresses
	}{
		{
			name: "IPv4 host1 server with host2 client",
			epAndAddrs: func(t *testing.T, host1Stack, routerStack, host2Stack *stack.Stack, proto tcpip.TransportProtocolNumber) endpointAndAddresses {
				ep1, ep1WECH := newEP(t, host1Stack, proto, ipv4.ProtocolNumber)
				ep2, ep2WECH := newEP(t, host2Stack, proto, ipv4.ProtocolNumber)
				return endpointAndAddresses{
					serverEP:         ep1,
					serverAddr:       utils.Host1IPv4Addr.AddressWithPrefix.Address,
					serverReadableCH: ep1WECH,

					clientEP:         ep2,
					clientAddr:       utils.Host2IPv4Addr.AddressWithPrefix.Address,
					clientReadableCH: ep2WECH,
				}
			},
		},
		{
			name: "IPv6 host2 server with host1 client",
			epAndAddrs: func(t *testing.T, host1Stack, routerStack, host2Stack *stack.Stack, proto tcpip.TransportProtocolNumber) endpointAndAddresses {
				ep1, ep1WECH := newEP(t, host2Stack, proto, ipv6.ProtocolNumber)
				ep2, ep2WECH := newEP(t, host1Stack, proto, ipv6.ProtocolNumber)
				return endpointAndAddresses{
					serverEP:         ep1,
					serverAddr:       utils.Host2IPv6Addr.AddressWithPrefix.Address,
					serverReadableCH: ep1WECH,

					clientEP:         ep2,
					clientAddr:       utils.Host1IPv6Addr.AddressWithPrefix.Address,
					clientReadableCH: ep2WECH,
				}
			},
		},
		{
			name: "IPv4 host2 server with routerNIC1 client",
			epAndAddrs: func(t *testing.T, host1Stack, routerStack, host2Stack *stack.Stack, proto tcpip.TransportProtocolNumber) endpointAndAddresses {
				ep1, ep1WECH := newEP(t, host2Stack, proto, ipv4.ProtocolNumber)
				ep2, ep2WECH := newEP(t, routerStack, proto, ipv4.ProtocolNumber)
				return endpointAndAddresses{
					serverEP:         ep1,
					serverAddr:       utils.Host2IPv4Addr.AddressWithPrefix.Address,
					serverReadableCH: ep1WECH,

					clientEP:         ep2,
					clientAddr:       utils.RouterNIC1IPv4Addr.AddressWithPrefix.Address,
					clientReadableCH: ep2WECH,
				}
			},
		},
		{
			name: "IPv6 routerNIC2 server with host1 client",
			epAndAddrs: func(t *testing.T, host1Stack, routerStack, host2Stack *stack.Stack, proto tcpip.TransportProtocolNumber) endpointAndAddresses {
				ep1, ep1WECH := newEP(t, routerStack, proto, ipv6.ProtocolNumber)
				ep2, ep2WECH := newEP(t, host1Stack, proto, ipv6.ProtocolNumber)
				return endpointAndAddresses{
					serverEP:         ep1,
					serverAddr:       utils.RouterNIC2IPv6Addr.AddressWithPrefix.Address,
					serverReadableCH: ep1WECH,

					clientEP:         ep2,
					clientAddr:       utils.Host1IPv6Addr.AddressWithPrefix.Address,
					clientReadableCH: ep2WECH,
				}
			},
		},
	}

	subTests := []struct {
		name               string
		proto              tcpip.TransportProtocolNumber
		expectedConnectErr tcpip.Error
		setupServer        func(t *testing.T, ep tcpip.Endpoint)
		setupServerConn    func(t *testing.T, ep tcpip.Endpoint, ch <-chan struct{}, clientAddr tcpip.FullAddress) (tcpip.Endpoint, chan struct{})
		needRemoteAddr     bool
	}{
		{
			name:               "UDP",
			proto:              udp.ProtocolNumber,
			expectedConnectErr: nil,
			setupServerConn: func(t *testing.T, ep tcpip.Endpoint, _ <-chan struct{}, clientAddr tcpip.FullAddress) (tcpip.Endpoint, chan struct{}) {
				t.Helper()

				if err := ep.Connect(clientAddr); err != nil {
					t.Fatalf("ep.Connect(%#v): %s", clientAddr, err)
				}
				return nil, nil
			},
			needRemoteAddr: true,
		},
		{
			name:               "TCP",
			proto:              tcp.ProtocolNumber,
			expectedConnectErr: &tcpip.ErrConnectStarted{},
			setupServer: func(t *testing.T, ep tcpip.Endpoint) {
				t.Helper()

				if err := ep.Listen(1); err != nil {
					t.Fatalf("ep.Listen(1): %s", err)
				}
			},
			setupServerConn: func(t *testing.T, ep tcpip.Endpoint, ch <-chan struct{}, clientAddr tcpip.FullAddress) (tcpip.Endpoint, chan struct{}) {
				t.Helper()

				var addr tcpip.FullAddress
				for {
					newEP, wq, err := ep.Accept(&addr)
					if _, ok := err.(*tcpip.ErrWouldBlock); ok {
						<-ch
						continue
					}
					if err != nil {
						t.Fatalf("ep.Accept(_): %s", err)
					}
					if diff := cmp.Diff(clientAddr, addr, checker.IgnoreCmpPath(
						"NIC",
					)); diff != "" {
						t.Errorf("accepted address mismatch (-want +got):\n%s", diff)
					}

					we, newCH := waiter.NewChannelEntry(waiter.ReadableEvents)
					wq.EventRegister(&we)
					return newEP, newCH
				}
			},
			needRemoteAddr: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, subTest := range subTests {
				t.Run(subTest.name, func(t *testing.T) {
					stackOpts := stack.Options{
						NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol, ipv6.NewProtocol},
						TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
					}

					host1Stack := stack.New(stackOpts)
					defer host1Stack.Destroy()
					routerStack := stack.New(stackOpts)
					defer routerStack.Destroy()
					host2Stack := stack.New(stackOpts)
					defer host2Stack.Destroy()
					utils.SetupRoutedStacks(t, host1Stack, routerStack, host2Stack)

					epsAndAddrs := test.epAndAddrs(t, host1Stack, routerStack, host2Stack, subTest.proto)
					defer epsAndAddrs.serverEP.Close()
					defer epsAndAddrs.clientEP.Close()

					serverAddr := tcpip.FullAddress{Addr: epsAndAddrs.serverAddr, Port: listenPort}
					if err := epsAndAddrs.serverEP.Bind(serverAddr); err != nil {
						t.Fatalf("epsAndAddrs.serverEP.Bind(%#v): %s", serverAddr, err)
					}
					clientAddr := tcpip.FullAddress{Addr: epsAndAddrs.clientAddr}
					if err := epsAndAddrs.clientEP.Bind(clientAddr); err != nil {
						t.Fatalf("epsAndAddrs.clientEP.Bind(%#v): %s", clientAddr, err)
					}

					if subTest.setupServer != nil {
						subTest.setupServer(t, epsAndAddrs.serverEP)
					}
					{
						err := epsAndAddrs.clientEP.Connect(serverAddr)
						if diff := cmp.Diff(subTest.expectedConnectErr, err); diff != "" {
							t.Fatalf("unexpected error from epsAndAddrs.clientEP.Connect(%#v), (-want, +got):\n%s", serverAddr, diff)
						}
					}
					if addr, err := epsAndAddrs.clientEP.GetLocalAddress(); err != nil {
						t.Fatalf("epsAndAddrs.clientEP.GetLocalAddress(): %s", err)
					} else {
						clientAddr = addr
						clientAddr.NIC = 0
					}

					serverEP := epsAndAddrs.serverEP
					serverCH := epsAndAddrs.serverReadableCH
					if ep, ch := subTest.setupServerConn(t, serverEP, serverCH, clientAddr); ep != nil {
						defer ep.Close()
						serverEP = ep
						serverCH = ch
					}

					write := func(ep tcpip.Endpoint, data []byte) {
						t.Helper()

						var r bytes.Reader
						r.Reset(data)
						var wOpts tcpip.WriteOptions
						n, err := ep.Write(&r, wOpts)
						if err != nil {
							t.Fatalf("ep.Write(_, %#v): %s", wOpts, err)
						}
						if want := int64(len(data)); n != want {
							t.Fatalf("got ep.Write(_, %#v) = (%d, _), want = (%d, _)", wOpts, n, want)
						}
					}

					data := []byte{1, 2, 3, 4}
					write(epsAndAddrs.clientEP, data)

					read := func(ch chan struct{}, ep tcpip.Endpoint, data []byte, expectedFrom tcpip.FullAddress) {
						t.Helper()

						var buf bytes.Buffer
						var res tcpip.ReadResult
						for {
							var err tcpip.Error
							opts := tcpip.ReadOptions{NeedRemoteAddr: subTest.needRemoteAddr}
							res, err = ep.Read(&buf, opts)
							if _, ok := err.(*tcpip.ErrWouldBlock); ok {
								<-ch
								continue
							}
							if err != nil {
								t.Fatalf("ep.Read(_, %d, %#v): %s", len(data), opts, err)
							}
							break
						}

						readResult := tcpip.ReadResult{
							Count: len(data),
							Total: len(data),
						}
						if subTest.needRemoteAddr {
							readResult.RemoteAddr = expectedFrom
						}
						if diff := cmp.Diff(readResult, res, checker.IgnoreCmpPath(
							"ControlMessages",
							"RemoteAddr.NIC",
						)); diff != "" {
							t.Errorf("ep.Read: unexpected result (-want +got):\n%s", diff)
						}
						if diff := cmp.Diff(buf.Bytes(), data); diff != "" {
							t.Errorf("received data mismatch (-want +got):\n%s", diff)
						}

						if t.Failed() {
							t.FailNow()
						}
					}

					read(serverCH, serverEP, data, clientAddr)

					data = []byte{5, 6, 7, 8, 9, 10, 11, 12}
					write(serverEP, data)
					read(epsAndAddrs.clientReadableCH, epsAndAddrs.clientEP, data, serverAddr)
				})
			}
		})
	}
}

type fillableLinkEndpoint struct {
	*channel.Endpoint
	full bool
}

func (e *fillableLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.full {
		return 0, &tcpip.ErrNoBufferSpace{}
	}

	return e.Endpoint.WritePackets(pkts)
}

func TestUnicastForwarding(t *testing.T) {
	const (
		nicID1 = 1
		nicID2 = 2
	)

	var (
		ipv4LinkLocalUnicastAddr = testutil.MustParse4("169.254.0.10")
		ipv6LinkLocalUnicastAddr = testutil.MustParse6("fe80::a")
	)

	tests := []struct {
		name             string
		netProto         tcpip.NetworkProtocolNumber
		srcAddr, dstAddr tcpip.Address
		rx               func(*channel.Endpoint, tcpip.Address, tcpip.Address)
		expectForward    bool
		checker          func(*testing.T, *buffer.View)
	}{
		{
			name:          "IPv4 link-local source",
			netProto:      ipv4.ProtocolNumber,
			srcAddr:       ipv4LinkLocalUnicastAddr,
			dstAddr:       utils.RemoteIPv4Addr,
			rx:            rxICMPv4EchoRequest,
			expectForward: true,
			checker: func(t *testing.T, v *buffer.View) {
				forwardedICMPv4EchoRequestChecker(t, v, ipv4LinkLocalUnicastAddr, utils.RemoteIPv4Addr)
			},
		},
		{
			name:          "IPv4 link-local destination",
			netProto:      ipv4.ProtocolNumber,
			srcAddr:       utils.RemoteIPv4Addr,
			dstAddr:       ipv4LinkLocalUnicastAddr,
			rx:            rxICMPv4EchoRequest,
			expectForward: true,
			checker: func(t *testing.T, v *buffer.View) {
				forwardedICMPv4EchoRequestChecker(t, v, utils.RemoteIPv4Addr, ipv4LinkLocalUnicastAddr)
			},
		},
		{
			name:          "IPv4 non-link-local unicast",
			netProto:      ipv4.ProtocolNumber,
			srcAddr:       utils.RemoteIPv4Addr,
			dstAddr:       utils.Ipv4Addr2.AddressWithPrefix.Address,
			rx:            rxICMPv4EchoRequest,
			expectForward: true,
			checker: func(t *testing.T, v *buffer.View) {
				forwardedICMPv4EchoRequestChecker(t, v, utils.RemoteIPv4Addr, utils.Ipv4Addr2.AddressWithPrefix.Address)
			},
		},
		{
			name:          "IPv6 link-local source",
			netProto:      ipv6.ProtocolNumber,
			srcAddr:       ipv6LinkLocalUnicastAddr,
			dstAddr:       utils.RemoteIPv6Addr,
			rx:            rxICMPv6EchoRequest,
			expectForward: false,
		},
		{
			name:          "IPv6 link-local destination",
			netProto:      ipv6.ProtocolNumber,
			srcAddr:       utils.RemoteIPv6Addr,
			dstAddr:       ipv6LinkLocalUnicastAddr,
			rx:            rxICMPv6EchoRequest,
			expectForward: false,
		},
		{
			name:          "IPv6 non-link-local unicast",
			netProto:      ipv6.ProtocolNumber,
			srcAddr:       utils.RemoteIPv6Addr,
			dstAddr:       utils.Ipv6Addr2.AddressWithPrefix.Address,
			rx:            rxICMPv6EchoRequest,
			expectForward: true,
			checker: func(t *testing.T, v *buffer.View) {
				forwardedICMPv6EchoRequestChecker(t, v, utils.RemoteIPv6Addr, utils.Ipv6Addr2.AddressWithPrefix.Address)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, full := range []bool{true, false} {
				t.Run(fmt.Sprintf("Full=%t", full), func(t *testing.T) {
					s := stack.New(stack.Options{
						NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
						TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
					})

					e1 := channel.New(1, header.IPv6MinimumMTU, "")
					defer e1.Close()
					if err := s.CreateNIC(nicID1, e1); err != nil {
						t.Fatalf("s.CreateNIC(%d, _): %s", nicID1, err)
					}

					e2 := fillableLinkEndpoint{Endpoint: channel.New(1, header.IPv6MinimumMTU, ""), full: full}
					defer e2.Close()
					if err := s.CreateNIC(nicID2, &e2); err != nil {
						t.Fatalf("s.CreateNIC(%d, _): %s", nicID2, err)
					}

					protocolAddrV4 := tcpip.ProtocolAddress{
						Protocol:          ipv4.ProtocolNumber,
						AddressWithPrefix: utils.Ipv4Addr,
					}
					if err := s.AddProtocolAddress(nicID2, protocolAddrV4, stack.AddressProperties{}); err != nil {
						t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID2, protocolAddrV4, err)
					}
					protocolAddrV6 := tcpip.ProtocolAddress{
						Protocol:          ipv6.ProtocolNumber,
						AddressWithPrefix: utils.Ipv6Addr,
					}
					if err := s.AddProtocolAddress(nicID2, protocolAddrV6, stack.AddressProperties{}); err != nil {
						t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID2, protocolAddrV6, err)
					}

					if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
						t.Fatalf("s.SetForwardingDefaultAndAllNICs(%d, true): %s", ipv4.ProtocolNumber, err)
					}
					if err := s.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true); err != nil {
						t.Fatalf("s.SetForwardingDefaultAndAllNICs(%d, true): %s", ipv6.ProtocolNumber, err)
					}

					s.SetRouteTable([]tcpip.Route{
						{
							Destination: header.IPv4EmptySubnet,
							NIC:         nicID2,
						},
						{
							Destination: header.IPv6EmptySubnet,
							NIC:         nicID2,
						},
					})

					test.rx(e1, test.srcAddr, test.dstAddr)

					expectForward := test.expectForward && !full
					p := e2.Read()
					if (p != nil) != expectForward {
						t.Fatalf("got e2.Read() = %#v, want = (_ == nil) = %t", p, expectForward)
					}

					if expectForward {
						payload := stack.PayloadSince(p.NetworkHeader())
						defer payload.Release()
						test.checker(t, payload)
						p.DecRef()
					}

					checkOutgoingDeviceNoBufferSpaceCounter := func(nicID tcpip.NICID, expectErr bool) {
						t.Helper()

						expectCounter := uint64(0)
						if expectErr {
							expectCounter = 1
						}

						netEP, err := s.GetNetworkEndpoint(nicID, test.netProto)
						if err != nil {
							t.Fatalf("s.GetNetworkEndpoint(%d, %d): %s", nicID, test.netProto, err)
						}

						stats := netEP.Stats()
						ipStats, ok := stats.(stack.IPNetworkEndpointStats)
						if !ok {
							t.Fatalf("%#v is not a %T", stats, ipStats)
						}

						if got := ipStats.IPStats().Forwarding.OutgoingDeviceNoBufferSpace.Value(); got != expectCounter {
							t.Errorf("got ipStats.IPStats().Forwarding.OutgoingDeviceNoBufferSpace.Value() = %d, want = %d", got, expectCounter)
						}
					}
					checkOutgoingDeviceNoBufferSpaceCounter(nicID1, test.expectForward && full)
					checkOutgoingDeviceNoBufferSpaceCounter(nicID2, false)
				})
			}
		})
	}
}

func TestPerInterfaceForwarding(t *testing.T) {
	const (
		nicID1 = 1
		nicID2 = 2
	)

	tests := []struct {
		name             string
		srcAddr, dstAddr tcpip.Address
		rx               func(*channel.Endpoint, tcpip.Address, tcpip.Address)
		checker          func(*testing.T, *buffer.View)
	}{
		{
			name:    "IPv4 unicast",
			srcAddr: utils.RemoteIPv4Addr,
			dstAddr: utils.Ipv4Addr2.AddressWithPrefix.Address,
			rx:      rxICMPv4EchoRequest,
			checker: func(t *testing.T, v *buffer.View) {
				forwardedICMPv4EchoRequestChecker(t, v, utils.RemoteIPv4Addr, utils.Ipv4Addr2.AddressWithPrefix.Address)
			},
		},
		{
			name:    "IPv6 unicast",
			srcAddr: utils.RemoteIPv6Addr,
			dstAddr: utils.Ipv6Addr2.AddressWithPrefix.Address,
			rx:      rxICMPv6EchoRequest,
			checker: func(t *testing.T, v *buffer.View) {
				forwardedICMPv6EchoRequestChecker(t, v, utils.RemoteIPv6Addr, utils.Ipv6Addr2.AddressWithPrefix.Address)
			},
		},
	}

	netProtos := [...]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols: []stack.NetworkProtocolFactory{
					// ARP is not used in this test but it is a network protocol that does
					// not support forwarding. We install the protocol to make sure that
					// forwarding information for a NIC is only reported for network
					// protocols that support forwarding.
					arp.NewProtocol,

					ipv4.NewProtocol,
					ipv6.NewProtocol,
				},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})

			e1 := channel.New(1, header.IPv6MinimumMTU, "")
			defer e1.Close()
			if err := s.CreateNIC(nicID1, e1); err != nil {
				t.Fatalf("s.CreateNIC(%d, _): %s", nicID1, err)
			}

			e2 := channel.New(1, header.IPv6MinimumMTU, "")
			defer e2.Close()
			if err := s.CreateNIC(nicID2, e2); err != nil {
				t.Fatalf("s.CreateNIC(%d, _): %s", nicID2, err)
			}

			for _, add := range [...]struct {
				nicID tcpip.NICID
				addr  tcpip.ProtocolAddress
			}{
				{
					nicID: nicID1,
					addr:  utils.RouterNIC1IPv4Addr,
				},
				{
					nicID: nicID1,
					addr:  utils.RouterNIC1IPv6Addr,
				},
				{
					nicID: nicID2,
					addr:  utils.RouterNIC2IPv4Addr,
				},
				{
					nicID: nicID2,
					addr:  utils.RouterNIC2IPv6Addr,
				},
			} {
				if err := s.AddProtocolAddress(add.nicID, add.addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("s.AddProtocolAddress(%d, %+v, {}): %s", add.nicID, add.addr, err)
				}
			}

			// Only enable forwarding on NIC1 and make sure that only packets arriving
			// on NIC1 are forwarded.
			for _, netProto := range netProtos {
				if _, err := s.SetNICForwarding(nicID1, netProto, true); err != nil {
					t.Fatalf("s.SetNICForwarding(%d, %d, true): %s", nicID1, netProtos, err)
				}
			}

			nicsInfo := s.NICInfo()
			for _, subTest := range [...]struct {
				nicID            tcpip.NICID
				nicEP            *channel.Endpoint
				otherNICID       tcpip.NICID
				otherNICEP       *channel.Endpoint
				expectForwarding bool
			}{
				{
					nicID:            nicID1,
					nicEP:            e1,
					otherNICID:       nicID2,
					otherNICEP:       e2,
					expectForwarding: true,
				},
				{
					nicID:            nicID2,
					nicEP:            e2,
					otherNICID:       nicID1,
					otherNICEP:       e1,
					expectForwarding: false,
				},
			} {
				t.Run(fmt.Sprintf("Packet arriving at NIC%d", subTest.nicID), func(t *testing.T) {
					nicInfo, ok := nicsInfo[subTest.nicID]
					if !ok {
						t.Errorf("expected NIC info for NIC %d; got = %#v", subTest.nicID, nicsInfo)
					} else {
						forwarding := make(map[tcpip.NetworkProtocolNumber]bool)
						for _, netProto := range netProtos {
							forwarding[netProto] = subTest.expectForwarding
						}

						if diff := cmp.Diff(forwarding, nicInfo.Forwarding); diff != "" {
							t.Errorf("nicsInfo[%d].Forwarding mismatch (-want +got):\n%s", subTest.nicID, diff)
						}
					}

					s.SetRouteTable([]tcpip.Route{
						{
							Destination: header.IPv4EmptySubnet,
							NIC:         subTest.otherNICID,
						},
						{
							Destination: header.IPv6EmptySubnet,
							NIC:         subTest.otherNICID,
						},
					})

					test.rx(subTest.nicEP, test.srcAddr, test.dstAddr)
					if p := subTest.nicEP.Read(); p != nil {
						t.Errorf("unexpectedly got a response from the interface the packet arrived on: %#v", p)
						p.DecRef()
					}
					p := subTest.otherNICEP.Read()
					if (p != nil) != subTest.expectForwarding {
						t.Errorf("got otherNICEP.Read() = (%#v, %t), want = (_, %t)", p, ok, subTest.expectForwarding)
					}
					if p != nil {
						payload := stack.PayloadSince(p.NetworkHeader())
						defer payload.Release()
						test.checker(t, payload)
						p.DecRef()
					}
				})
			}
		})
	}
}

// TestForwardingTCPDoesNotPreserveGSO checks that forwarding a TCP packet with
// software-GSO metadata still fragments it and preserves its checksum.
func TestForwardingTCPDoesNotPreserveGSO(t *testing.T) {
	const (
		leftNICID  = 1
		rightNICID = 2
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer s.Destroy()
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}
	senderAddr := testutil.MustParse4("192.0.2.1")
	routerLeftAddr := testutil.MustParse4("192.0.2.2")
	routerRightAddr := testutil.MustParse4("198.51.100.1")
	receiverAddr := testutil.MustParse4("198.51.100.2")
	routerLeft := channel.New(4, 1500, "")
	defer routerLeft.Close()
	routerRight := channel.New(4, 1280, "")
	defer routerRight.Close()
	for _, nic := range []struct {
		id   tcpip.NICID
		ep   stack.LinkEndpoint
		addr tcpip.Address
	}{
		{id: leftNICID, ep: routerLeft, addr: routerLeftAddr},
		{id: rightNICID, ep: routerRight, addr: routerRightAddr},
	} {
		if err := s.CreateNIC(nic.id, nic.ep); err != nil {
			t.Fatalf("CreateNIC(%d): %v", nic.id, err)
		}
		if err := s.AddProtocolAddress(nic.id, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: nic.addr, PrefixLen: 24},
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d): %v", nic.id, err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: (tcpip.AddressWithPrefix{Address: routerLeftAddr, PrefixLen: 24}).Subnet(), NIC: leftNICID},
		{Destination: (tcpip.AddressWithPrefix{Address: routerRightAddr, PrefixLen: 24}).Subnet(), NIC: rightNICID},
	})

	payload := make([]byte, 1400)
	for i := range payload {
		payload[i] = byte(i)
	}
	frame := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	ip := header.IPv4(frame)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(frame)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     senderAddr,
		DstAddr:     receiverAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcpHeader := header.TCP(ip.Payload())
	tcpHeader.Encode(&header.TCPFields{
		SrcPort:    1000,
		DstPort:    80,
		SeqNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 65535,
	})
	copy(tcpHeader.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, senderAddr, receiverAddr, uint16(header.TCPMinimumSize+len(payload)))
	xsum = checksum.Combine(xsum, checksum.Checksum(payload, 0))
	tcpHeader.SetChecksum(^tcpHeader.CalculateChecksum(xsum))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.TCPProtocolNumber
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, NeedsCsum: true}
	routerLeft.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()

	wantSizes := []int{1276, 184}
	reassembled := make([]byte, header.TCPMinimumSize+len(payload))
	for i, wantSize := range wantSizes {
		forwarded := routerRight.Read()
		if forwarded == nil {
			t.Fatalf("forwarded packet %d missing", i)
		}
		if got := forwarded.Size(); got != wantSize {
			t.Errorf("forwarded packet %d size = %d, want %d", i, got, wantSize)
		}
		if got := forwarded.GSOOptions.Type; got != stack.GSONone {
			t.Errorf("forwarded packet %d GSO type = %v, want GSONone", i, got)
		}
		ip := header.IPv4(forwarded.NetworkHeader().Slice())
		fragment := forwarded.Data().AsRange().ToSlice()
		copy(reassembled[int(ip.FragmentOffset()):], fragment)
		forwarded.DecRef()
	}
	if forwarded := routerRight.Read(); forwarded != nil {
		forwarded.DecRef()
		t.Error("got an extra forwarded packet, want two")
	}
	tcpHeader = header.TCP(reassembled)
	if !tcpHeader.IsChecksumValid(senderAddr, receiverAddr, checksum.Checksum(reassembled[header.TCPMinimumSize:], 0), uint16(len(payload))) {
		t.Error("reassembled TCP checksum is invalid")
	}
}

// TestForwardingPreservesChecksumSuppression checks that forwarding does not
// make a deliberately unchecked UDP6 datagram valid to an ordinary receiver.
func TestForwardingPreservesChecksumSuppression(t *testing.T) {
	const (
		leftNICID    = 1
		rightNICID   = 2
		receiverPort = 1234
	)
	newStack := func() *stack.Stack {
		return stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
	}
	router := newStack()
	defer router.Destroy()
	receiver := newStack()
	defer receiver.Destroy()
	if err := router.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}

	senderAddr := testutil.MustParse6("2001:db8:1::1")
	routerLeftAddr := testutil.MustParse6("2001:db8:1::2")
	routerRightAddr := testutil.MustParse6("2001:db8:2::1")
	receiverAddr := testutil.MustParse6("2001:db8:2::2")
	routerLeft := channel.New(4, 1500, "")
	defer routerLeft.Close()
	routerRight := channel.New(4, 1500, "")
	defer routerRight.Close()
	receiverLink := channel.New(4, 1500, "")
	receiverLink.LinkEPCapabilities = stack.CapabilityRXChecksumOffload | stack.CapabilityTXChecksumOffload
	defer receiverLink.Close()
	for _, nic := range []struct {
		id   tcpip.NICID
		ep   *channel.Endpoint
		addr tcpip.Address
	}{
		{id: leftNICID, ep: routerLeft, addr: routerLeftAddr},
		{id: rightNICID, ep: routerRight, addr: routerRightAddr},
	} {
		if err := router.CreateNIC(nic.id, nic.ep); err != nil {
			t.Fatalf("router.CreateNIC: %v", err)
		}
		if err := router.AddProtocolAddress(nic.id, tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: nic.addr, PrefixLen: 64},
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("router.AddProtocolAddress: %v", err)
		}
	}
	router.SetRouteTable([]tcpip.Route{
		{Destination: (tcpip.AddressWithPrefix{Address: routerLeftAddr, PrefixLen: 64}).Subnet(), NIC: leftNICID},
		{Destination: (tcpip.AddressWithPrefix{Address: routerRightAddr, PrefixLen: 64}).Subnet(), NIC: rightNICID},
	})
	if err := receiver.CreateNIC(leftNICID, receiverLink); err != nil {
		t.Fatalf("receiver.CreateNIC: %v", err)
	}
	if err := receiver.AddProtocolAddress(leftNICID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("receiver.AddProtocolAddress: %v", err)
	}

	var receiverWQ waiter.Queue
	receiverEP, err := receiver.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &receiverWQ)
	if err != nil {
		t.Fatalf("receiver.NewEndpoint: %v", err)
	}
	defer receiverEP.Close()
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: receiverAddr, Port: receiverPort}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}

	for _, write := range []struct {
		payload    byte
		suppressed bool
	}{
		{payload: 'A', suppressed: true},
		{payload: 'B', suppressed: false},
	} {
		payload := []byte{write.payload}
		frame := make([]byte, header.IPv6MinimumSize+header.UDPMinimumSize+len(payload))
		ip := header.IPv6(frame)
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(header.UDPMinimumSize + len(payload)),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           senderAddr,
			DstAddr:           receiverAddr,
		})
		udpHdr := header.UDP(ip.Payload())
		udpHdr.Encode(&header.UDPFields{
			SrcPort: 1000,
			DstPort: receiverPort,
			Length:  uint16(header.UDPMinimumSize + len(payload)),
		})
		copy(udpHdr.Payload(), payload)
		if !write.suppressed {
			xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, senderAddr, receiverAddr, uint16(header.UDPMinimumSize+len(payload)))
			xsum = checksum.Combine(xsum, checksum.Checksum(payload, 0))
			udpHdr.SetChecksum(^udpHdr.CalculateChecksum(xsum))
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
		pkt.TransportChecksumSuppressed = write.suppressed
		routerLeft.InjectInbound(ipv6.ProtocolNumber, pkt)
		pkt.DecRef()
		forwarded := routerRight.Read()
		if forwarded == nil {
			t.Fatalf("forwarded packet %q missing", write.payload)
		}
		if forwarded.TransportProtocolNumber != header.UDPProtocolNumber {
			t.Fatalf("forwarded packet %q protocol = %d, want UDP", write.payload, forwarded.TransportProtocolNumber)
		}
		if !write.suppressed {
			udpHdr := header.UDP(forwarded.TransportHeader().Slice())
			if !udpHdr.IsChecksumValid(senderAddr, receiverAddr, forwarded.Data().Checksum()) {
				t.Fatalf("ordinary forwarded packet has invalid checksum %#x", udpHdr.Checksum())
			}
		}
		inbound := forwarded.CloneToInbound()
		if got := inbound.TransportChecksumSuppressed; got != write.suppressed {
			t.Fatalf("inbound suppression for %q = %t, want %t", write.payload, got, write.suppressed)
		}
		receiverLink.InjectInbound(ipv6.ProtocolNumber, inbound)
		inbound.DecRef()
		forwarded.DecRef()
	}
	var received bytes.Buffer
	result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
	if err != nil {
		t.Fatalf("receiver.Read: %v", err)
	}
	if result.Count != 1 || !bytes.Equal(received.Bytes(), []byte{'B'}) {
		t.Errorf("receiver got %q, want only B", received.Bytes())
	}
	received.Reset()
	if _, err := receiverEP.Read(&received, tcpip.ReadOptions{}); err == nil {
		t.Error("receiver accepted an additional datagram")
	} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Errorf("second receiver.Read error = %T, want ErrWouldBlock", err)
	}
}

// TestForwardedUDPUsesRouterMTUWithCollidingNICIDs checks that forwarding never uses the sender stack's device MTU.
func TestForwardedUDPUsesRouterMTUWithCollidingNICIDs(t *testing.T) {
	for _, test := range []struct {
		name          string
		routerRightID tcpip.NICID
	}{
		{name: "differentNICID", routerRightID: 2},
		{name: "sameNICID", routerRightID: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			const (
				senderNICID  = 1
				routerLeftID = 3
				receiverPort = 1234
			)
			newStack := func() *stack.Stack {
				return stack.New(stack.Options{
					NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
					TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
				})
			}
			sender := newStack()
			defer sender.Destroy()
			router := newStack()
			defer router.Destroy()
			if err := router.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true); err != nil {
				t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
			}

			senderAddr := testutil.MustParse6("2001:db8:1::1")
			routerLeftAddr := testutil.MustParse6("2001:db8:1::2")
			routerRightAddr := testutil.MustParse6("2001:db8:2::1")
			receiverAddr := testutil.MustParse6("2001:db8:2::2")
			senderPipe, routerLeft := pipe.New("", "", 1500)
			routerRight := channel.New(4, 1280, "")
			defer routerRight.Close()
			if err := sender.CreateNIC(senderNICID, senderPipe); err != nil {
				t.Fatalf("sender.CreateNIC: %v", err)
			}
			if err := sender.AddProtocolAddress(senderNICID, tcpip.ProtocolAddress{
				Protocol:          ipv6.ProtocolNumber,
				AddressWithPrefix: tcpip.AddressWithPrefix{Address: senderAddr, PrefixLen: 64},
			}, stack.AddressProperties{}); err != nil {
				t.Fatalf("sender.AddProtocolAddress: %v", err)
			}
			sender.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: senderNICID}})
			for _, nic := range []struct {
				id   tcpip.NICID
				ep   stack.LinkEndpoint
				addr tcpip.Address
			}{
				{id: routerLeftID, ep: routerLeft, addr: routerLeftAddr},
				{id: test.routerRightID, ep: routerRight, addr: routerRightAddr},
			} {
				if err := router.CreateNIC(nic.id, nic.ep); err != nil {
					t.Fatalf("router.CreateNIC(%d): %v", nic.id, err)
				}
				if err := router.AddProtocolAddress(nic.id, tcpip.ProtocolAddress{
					Protocol:          ipv6.ProtocolNumber,
					AddressWithPrefix: tcpip.AddressWithPrefix{Address: nic.addr, PrefixLen: 64},
				}, stack.AddressProperties{}); err != nil {
					t.Fatalf("router.AddProtocolAddress(%d): %v", nic.id, err)
				}
			}
			router.SetRouteTable([]tcpip.Route{
				{Destination: (tcpip.AddressWithPrefix{Address: routerLeftAddr, PrefixLen: 64}).Subnet(), NIC: routerLeftID},
				{Destination: (tcpip.AddressWithPrefix{Address: routerRightAddr, PrefixLen: 64}).Subnet(), NIC: test.routerRightID},
			})

			senderEP, err := sender.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &waiter.Queue{})
			if err != nil {
				t.Fatalf("sender.NewEndpoint: %v", err)
			}
			defer senderEP.Close()
			if err := senderEP.SetSockOptInt(tcpip.IPv6MTUDiscoverOption, int(tcpip.PMTUDiscoveryProbe)); err != nil {
				t.Fatalf("SetSockOptInt(IPv6MTUDiscoverOption): %v", err)
			}
			if err := senderEP.Connect(tcpip.FullAddress{Addr: receiverAddr, Port: receiverPort}); err != nil {
				t.Fatalf("sender.Connect: %v", err)
			}
			write := func(length int) {
				t.Helper()
				n, err := senderEP.Write(bytes.NewReader(make([]byte, length)), tcpip.WriteOptions{})
				if n != int64(length) || err != nil {
					t.Fatalf("sender.Write(%d) = (%d, %v), want (%d, nil)", length, n, err, length)
				}
			}
			write(100)
			control := routerRight.Read()
			if control == nil {
				t.Fatal("small control packet missing")
			}
			if got := control.Size(); got != 148 {
				t.Errorf("small control size = %d, want 148", got)
			}
			control.DecRef()

			write(1400)
			if forwarded := routerRight.Read(); forwarded != nil {
				defer forwarded.DecRef()
				t.Errorf("1400-byte datagram was forwarded with size %d over 1280-byte egress MTU, want no packet", forwarded.Size())
			}
		})
	}
}

type notifyingDispatcher struct {
	stack.NetworkDispatcher
	done chan struct{}
	once sync.Once
}

func (d *notifyingDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
	d.once.Do(func() { close(d.done) })
}

func (d *notifyingDispatcher) DeliverLinkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.NetworkDispatcher.DeliverLinkPacket(protocol, pkt)
}

type notifyingLinkEndpoint struct {
	stack.LinkEndpoint
	done chan struct{}
}

func (e *notifyingLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.LinkEndpoint.Attach(&notifyingDispatcher{NetworkDispatcher: dispatcher, done: e.done})
}

// TestBridgePreservesChecksumSuppression checks that flooded and FDB-directed
// bridge copies do not make deliberately unchecked UDP6 datagrams valid.
func TestBridgePreservesChecksumSuppression(t *testing.T) {
	const (
		senderNICID   = 1
		bridgeNICID   = 2
		bridgePort1ID = 3
		bridgePort2ID = 4
		receiverNICID = 1
		port          = 1234
	)
	newStack := func() *stack.Stack {
		return stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
	}
	sender := newStack()
	defer sender.Destroy()
	bridgeStack := newStack()
	defer bridgeStack.Destroy()
	receiver := newStack()
	defer receiver.Destroy()

	senderAddr := testutil.MustParse6("2001:db8::1")
	receiverAddr := testutil.MustParse6("2001:db8::2")
	senderLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	bridgeLinkAddr1 := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	bridgeLinkAddr2 := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x03")
	receiverLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x04")
	senderLink, bridgeLink1 := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer senderLink.Close()
	defer bridgeLink1.Close()
	bridgeLink2, receiverLink := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer bridgeLink2.Close()
	defer receiverLink.Close()
	senderLink.SetLinkAddress(senderLinkAddr)
	bridgeLink1.SetLinkAddress(bridgeLinkAddr1)
	bridgeLink2.SetLinkAddress(bridgeLinkAddr2)
	receiverLink.SetLinkAddress(receiverLinkAddr)

	bridgeEndpoint := stack.NewBridgeEndpoint(1500)
	if err := bridgeStack.CreateNIC(bridgeNICID, bridgeEndpoint); err != nil {
		t.Fatalf("bridgeStack.CreateNIC: %v", err)
	}
	floodDelivered := make(chan struct{})
	notifyingLink := &notifyingLinkEndpoint{LinkEndpoint: bridgeLink1, done: floodDelivered}
	for _, port := range []struct {
		id   tcpip.NICID
		link stack.LinkEndpoint
	}{
		{id: bridgePort1ID, link: notifyingLink},
		{id: bridgePort2ID, link: bridgeLink2},
	} {
		if err := bridgeStack.CreateNIC(port.id, ethernet.New(port.link)); err != nil {
			t.Fatalf("bridgeStack.CreateNIC(%d): %v", port.id, err)
		}
		if err := bridgeStack.SetNICCoordinator(port.id, bridgeNICID); err != nil {
			t.Fatalf("bridgeStack.SetNICCoordinator(%d): %v", port.id, err)
		}
	}
	if err := sender.CreateNIC(senderNICID, ethernet.New(senderLink)); err != nil {
		t.Fatalf("sender.CreateNIC: %v", err)
	}
	if err := sender.AddProtocolAddress(senderNICID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: senderAddr, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("sender.AddProtocolAddress: %v", err)
	}
	sender.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: senderNICID}})
	if err := sender.AddStaticNeighbor(senderNICID, ipv6.ProtocolNumber, receiverAddr, receiverLinkAddr); err != nil {
		t.Fatalf("sender.AddStaticNeighbor: %v", err)
	}
	if err := receiver.CreateNIC(receiverNICID, ethernet.New(receiverLink)); err != nil {
		t.Fatalf("receiver.CreateNIC: %v", err)
	}
	if err := receiver.AddProtocolAddress(receiverNICID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("receiver.AddProtocolAddress: %v", err)
	}
	receiver.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: receiverNICID}})
	if err := receiver.AddStaticNeighbor(receiverNICID, ipv6.ProtocolNumber, senderAddr, senderLinkAddr); err != nil {
		t.Fatalf("receiver.AddStaticNeighbor: %v", err)
	}

	var receiverWQ waiter.Queue
	receiverEvent, receiverReadable := waiter.NewChannelEntry(waiter.ReadableEvents)
	receiverWQ.EventRegister(&receiverEvent)
	defer receiverWQ.EventUnregister(&receiverEvent)
	senderEP, err := sender.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("sender.NewEndpoint: %v", err)
	}
	defer senderEP.Close()
	if err := senderEP.Bind(tcpip.FullAddress{Addr: senderAddr, Port: port}); err != nil {
		t.Fatalf("sender.Bind: %v", err)
	}
	if err := senderEP.Connect(tcpip.FullAddress{Addr: receiverAddr, Port: port}); err != nil {
		t.Fatalf("sender.Connect: %v", err)
	}
	receiverEP, err := receiver.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &receiverWQ)
	if err != nil {
		t.Fatalf("receiver.NewEndpoint: %v", err)
	}
	defer receiverEP.Close()
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: receiverAddr, Port: port}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}
	write := func(payload byte, suppressed bool) {
		t.Helper()
		n, err := senderEP.Write(bytes.NewReader([]byte{payload}), tcpip.WriteOptions{
			ControlMessages: tcpip.SendableControlMessages{NoCheck6Tx: suppressed},
		})
		if n != 1 || err != nil {
			t.Fatalf("sender.Write(%q) = (%d, %v), want (1, nil)", payload, n, err)
		}
	}

	write('A', true)
	select {
	case <-floodDelivered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for flooded delivery")
	}
	seedFrame := make([]byte, header.EthernetMinimumSize)
	header.Ethernet(seedFrame).Encode(&header.EthernetFields{
		SrcAddr: receiverLinkAddr,
		DstAddr: senderLinkAddr,
		Type:    header.IPv6ProtocolNumber,
	})
	seed := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(seedFrame)})
	bridgeLink2.InjectInbound(ipv6.ProtocolNumber, seed)
	seed.DecRef()
	if got := bridgeEndpoint.FindFDBEntry(receiverLinkAddr).PortLinkAddress(); got != bridgeLinkAddr2 {
		t.Fatalf("FDB receiver port = %s, want %s", got, bridgeLinkAddr2)
	}

	write('C', true)
	write('D', false)
	select {
	case <-receiverReadable:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the ordinary datagram")
	}
	var received bytes.Buffer
	result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
	if err != nil {
		t.Fatalf("receiver.Read: %v", err)
	}
	if result.Count != 1 || !bytes.Equal(received.Bytes(), []byte{'D'}) {
		t.Errorf("receiver got %q, want only D", received.Bytes())
	}
	received.Reset()
	if _, err := receiverEP.Read(&received, tcpip.ReadOptions{}); err == nil {
		t.Error("receiver accepted an additional datagram")
	} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Errorf("second receiver.Read error = %T, want ErrWouldBlock", err)
	}
}

// TestPipePreservesChecksumSuppression checks that pipe delivery does not make
// a deliberately unchecked UDP6 datagram valid to an ordinary receiver. It also
// checks router accounting for forwarded segmented and ordinary packets.
func TestPipePreservesChecksumSuppression(t *testing.T) {
	const (
		leftNICID    = 1
		rightNICID   = 2
		receiverPort = 1234
	)
	newStack := func() *stack.Stack {
		return stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
	}
	sender := newStack()
	defer sender.Destroy()
	router := newStack()
	defer router.Destroy()
	receiver := newStack()
	defer receiver.Destroy()
	if err := router.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}

	senderAddr := testutil.MustParse6("2001:db8:1::1")
	routerLeftAddr := testutil.MustParse6("2001:db8:1::2")
	routerRightAddr := testutil.MustParse6("2001:db8:2::1")
	receiverAddr := testutil.MustParse6("2001:db8:2::2")
	senderPipe, routerLeft := pipe.New("", "", 1500)
	routerRight, receiverPipe := pipe.New("", "", 1500)
	if err := sender.CreateNIC(leftNICID, senderPipe); err != nil {
		t.Fatalf("sender.CreateNIC: %v", err)
	}
	if err := sender.AddProtocolAddress(leftNICID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: senderAddr, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("sender.AddProtocolAddress: %v", err)
	}
	sender.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: leftNICID}})
	for _, nic := range []struct {
		id   tcpip.NICID
		ep   *pipe.Endpoint
		addr tcpip.Address
	}{
		{id: leftNICID, ep: routerLeft, addr: routerLeftAddr},
		{id: rightNICID, ep: routerRight, addr: routerRightAddr},
	} {
		if err := router.CreateNIC(nic.id, nic.ep); err != nil {
			t.Fatalf("router.CreateNIC: %v", err)
		}
		if err := router.AddProtocolAddress(nic.id, tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: nic.addr, PrefixLen: 64},
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("router.AddProtocolAddress: %v", err)
		}
	}
	router.SetRouteTable([]tcpip.Route{
		{Destination: (tcpip.AddressWithPrefix{Address: routerLeftAddr, PrefixLen: 64}).Subnet(), NIC: leftNICID},
		{Destination: (tcpip.AddressWithPrefix{Address: routerRightAddr, PrefixLen: 64}).Subnet(), NIC: rightNICID},
	})
	if err := receiver.CreateNIC(leftNICID, receiverPipe); err != nil {
		t.Fatalf("receiver.CreateNIC: %v", err)
	}
	if err := receiver.AddProtocolAddress(leftNICID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("receiver.AddProtocolAddress: %v", err)
	}

	var receiverWQ waiter.Queue
	receiverEvent, receiverReadable := waiter.NewChannelEntry(waiter.ReadableEvents)
	receiverWQ.EventRegister(&receiverEvent)
	defer receiverWQ.EventUnregister(&receiverEvent)
	receiverEP, err := receiver.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &receiverWQ)
	if err != nil {
		t.Fatalf("receiver.NewEndpoint: %v", err)
	}
	defer receiverEP.Close()
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: receiverAddr, Port: receiverPort}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}
	senderEP, err := sender.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("sender.NewEndpoint: %v", err)
	}
	defer senderEP.Close()
	if err := senderEP.Connect(tcpip.FullAddress{Addr: receiverAddr, Port: receiverPort}); err != nil {
		t.Fatalf("sender.Connect: %v", err)
	}
	for _, write := range []struct {
		payload    byte
		suppressed bool
	}{
		{payload: 'A', suppressed: true},
		{payload: 'B', suppressed: false},
	} {
		n, err := senderEP.Write(bytes.NewReader([]byte{write.payload}), tcpip.WriteOptions{
			ControlMessages: tcpip.SendableControlMessages{NoCheck6Tx: write.suppressed},
		})
		if n != 1 || err != nil {
			t.Fatalf("sender.Write(%q) = (%d, %v), want (1, nil)", write.payload, n, err)
		}
	}
	select {
	case <-receiverReadable:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the ordinary datagram")
	}
	var received bytes.Buffer
	result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
	if err != nil {
		t.Fatalf("receiver.Read: %v", err)
	}
	if result.Count != 1 || !bytes.Equal(received.Bytes(), []byte{'B'}) {
		t.Errorf("receiver got %q, want only B", received.Bytes())
	}
	received.Reset()
	if _, err := receiverEP.Read(&received, tcpip.ReadOptions{}); err == nil {
		t.Error("receiver accepted an additional datagram")
	} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Errorf("second receiver.Read error = %T, want ErrWouldBlock", err)
	}

	for _, test := range []struct {
		name    string
		writes  [][]byte
		gsoSize uint16
	}{
		{name: "segmented", writes: [][]byte{[]byte("AB")}, gsoSize: 1},
		{name: "ordinary", writes: [][]byte{[]byte("C"), []byte("D")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			routerBefore := router.Stats().IP.PacketsSent.Value()
			senderBefore := sender.Stats().UDP.PacketsSent.Value()
			for _, payload := range test.writes {
				n, err := senderEP.Write(bytes.NewReader(payload), tcpip.WriteOptions{
					ControlMessages: tcpip.SendableControlMessages{GSOSize: test.gsoSize, NoCheck6Tx: false},
				})
				if n != int64(len(payload)) || err != nil {
					t.Fatalf("sender.Write(%q) = (%d, %v), want (%d, nil)", payload, n, err, len(payload))
				}
			}
			if got := router.Stats().IP.PacketsSent.Value() - routerBefore; got != 2 {
				t.Errorf("router PacketsSent grew by %d, want 2", got)
			}
			if got, want := sender.Stats().UDP.PacketsSent.Value()-senderBefore, uint64(len(test.writes)); got != want {
				t.Errorf("sender PacketsSent grew by %d, want %d", got, want)
			}
			for _, payload := range test.writes {
				for _, want := range payload {
					received.Reset()
					result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
					if err != nil {
						t.Fatalf("receiver.Read: %v", err)
					}
					if result.Count != 1 || !bytes.Equal(received.Bytes(), []byte{want}) {
						t.Errorf("receiver got %q, want %q", received.Bytes(), []byte{want})
					}
				}
			}
		})
	}
}
