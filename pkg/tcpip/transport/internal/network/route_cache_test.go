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

package network

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestConnectedRouteReplacement(t *testing.T) {
	for _, test := range []struct {
		name           string
		netProto       tcpip.NetworkProtocolNumber
		factory        stack.NetworkProtocolFactory
		localAddress   tcpip.Address
		remoteAddress  tcpip.Address
		networkHdrSize uint32
	}{
		{
			name:           "IPv4",
			netProto:       ipv4.ProtocolNumber,
			factory:        ipv4.NewProtocol,
			localAddress:   tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
			remoteAddress:  tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
			networkHdrSize: header.IPv4MinimumSize,
		},
		{
			name:           "IPv6",
			netProto:       ipv6.ProtocolNumber,
			factory:        ipv6.NewProtocol,
			localAddress:   tcpip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			remoteAddress:  tcpip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}),
			networkHdrSize: header.IPv6MinimumSize,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const nicID = 1
			s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{test.factory}})
			defer s.Destroy()
			if err := s.CreateNIC(nicID, channel.New(1, 1500, "")); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
				Protocol:          test.netProto,
				AddressWithPrefix: test.localAddress.WithPrefix(),
			}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			route := tcpip.Route{Destination: test.remoteAddress.WithPrefix().Subnet(), NIC: nicID, MTU: 1500}
			s.SetRouteTable([]tcpip.Route{route})
			var ops tcpip.SocketOptions
			var endpoint Endpoint
			endpoint.Init(s, test.netProto, 99, &ops, &waiter.Queue{})
			defer endpoint.Close()
			if err := endpoint.Connect(tcpip.FullAddress{Addr: test.remoteAddress}); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			originalRoute := endpoint.connectedRoute
			reconstructions := 0
			for i := 0; i < 100; i++ {
				ctx, err := endpoint.AcquireContextForWrite(tcpip.WriteOptions{})
				if err != nil {
					t.Fatalf("AcquireContextForWrite(%d): %v", i, err)
				}
				if ctx.route != originalRoute {
					reconstructions++
				}
				ctx.Release()
			}
			if reconstructions != 0 {
				t.Errorf("unchanged route reconstructions = %d, want 0", reconstructions)
			}
			route.MTU = 1280
			route.MTULocked = true
			s.ReplaceRoute(route)
			ctx, err := endpoint.AcquireContextForWrite(tcpip.WriteOptions{})
			if err != nil {
				t.Fatalf("AcquireContextForWrite after replacement: %v", err)
			}
			if ctx.route == originalRoute {
				t.Error("connected route was not reconstructed after replacement")
			}
			if got, want := ctx.MTU(), 1280-test.networkHdrSize; got != want {
				t.Errorf("replacement MTU = %d, want %d", got, want)
			}
			if !ctx.route.HasLockedMTU() {
				t.Error("replacement route MTU is not locked")
			}
			ctx.Release()
			replacementRoute := endpoint.connectedRoute
			subsequentReconstructions := 0
			for i := 0; i < 100; i++ {
				ctx, err := endpoint.AcquireContextForWrite(tcpip.WriteOptions{})
				if err != nil {
					t.Fatalf("AcquireContextForWrite after replacement (%d): %v", i, err)
				}
				if ctx.route != replacementRoute {
					subsequentReconstructions++
				}
				ctx.Release()
			}
			if subsequentReconstructions != 0 {
				t.Errorf("replacement route reconstructions = %d, want 0", subsequentReconstructions)
			}
			t.Logf("ROUTE CACHE family=%q unchanged_acquires=100 reconstructions=%d replacement_reconstructions=1 subsequent_reconstructions=%d", test.name, reconstructions, subsequentReconstructions)
		})
	}
}

func TestConnectedRouteWriteAfterNICRemoval(t *testing.T) {
	const nicID = 1
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	defer s.Destroy()
	link := channel.New(1, 1500, "")
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	localAddress := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	remoteAddress := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: localAddress.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: remoteAddress.WithPrefix().Subnet(), NIC: nicID, MTU: 1500}})
	var ops tcpip.SocketOptions
	var endpoint Endpoint
	endpoint.Init(s, ipv4.ProtocolNumber, 99, &ops, &waiter.Queue{})
	defer endpoint.Close()
	if err := endpoint.Connect(tcpip.FullAddress{Addr: remoteAddress}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	generation := s.RouteGeneration()
	if err := s.RemoveNIC(nicID); err != nil {
		t.Fatalf("RemoveNIC: %v", err)
	}
	if got := s.RouteGeneration(); got == generation {
		t.Errorf("route generation remained %d after NIC routes were removed", got)
	}
	ctx, err := endpoint.AcquireContextForWrite(tcpip.WriteOptions{})
	if err == nil {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{})
		err = ctx.WritePacket(pkt, false)
		pkt.DecRef()
		ctx.Release()
	}
	if _, ok := err.(*tcpip.ErrNetworkUnreachable); !ok {
		t.Errorf("write after NIC removal error = %T %v, want ErrNetworkUnreachable", err, err)
	}
}
