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

package stack

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// TestBridgeShouldLearnLocked checks the conditions that DeliverNetworkPacket
// checks again once it holds bridge.mu for writing, after the port or the
// bridge's addresses may have changed.
func TestBridgeShouldLearnLocked(t *testing.T) {
	const (
		remote    = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
		multicast = tcpip.LinkAddress("\x01\x00\x5e\x00\x00\x01")
		portAddr  = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	)
	b := NewBridgeEndpoint(1500)
	port := &bridgePort{bridge: b, nic: &nic{id: 1}}
	removed := &bridgePort{bridge: b, nic: &nic{id: 2}}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.ports[port.nic.id] = port

	if !b.shouldLearnLocked(port, remote) {
		t.Errorf("shouldLearnLocked(port, %s) = false, want true", remote)
	}
	if b.shouldLearnLocked(removed, remote) {
		t.Errorf("shouldLearnLocked(removed port, %s) = true, want false", remote)
	}
	if b.shouldLearnLocked(port, multicast) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false for a multicast address", multicast)
	}
	if b.shouldLearnLocked(port, b.addr) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false for the bridge's address", b.addr)
	}
	b.localAddrs[portAddr]++
	if b.shouldLearnLocked(port, portAddr) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false for a port's address", portAddr)
	}
	b.addFDBEntryLocked(remote, port, 0)
	if b.shouldLearnLocked(port, remote) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false once learned", remote)
	}
}

func TestBridgeForwardingRetainsUDPWriteAggregate(t *testing.T) {
	const (
		sourceNICID = 1
		destNICID   = 2
		bridgeNICID = 3
		protocol    = 55
	)
	sourceLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	destLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	remoteSourceAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x11")
	remoteDestAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12")
	for _, test := range []struct {
		name   string
		fdbHit bool
	}{
		{name: "FDB miss"},
		{name: "FDB hit", fdbHit: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := New(Options{})
			defer s.Destroy()
			sourceLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: sourceLinkAddr}
			destLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: destLinkAddr}
			bridge := NewBridgeEndpoint(1500)
			if err := s.CreateNIC(sourceNICID, sourceLink); err != nil {
				t.Fatalf("CreateNIC(source): %v", err)
			}
			if err := s.CreateNIC(destNICID, destLink); err != nil {
				t.Fatalf("CreateNIC(destination): %v", err)
			}
			if err := s.CreateNIC(bridgeNICID, bridge); err != nil {
				t.Fatalf("CreateNIC(bridge): %v", err)
			}
			for _, nicID := range []tcpip.NICID{sourceNICID, destNICID} {
				if err := s.SetNICCoordinator(nicID, bridgeNICID); err != nil {
					t.Fatalf("SetNICCoordinator(%d): %v", nicID, err)
				}
			}
			if test.fdbHit {
				bridge.mu.Lock()
				bridge.addFDBEntryLocked(remoteDestAddr, bridge.ports[destNICID], 0)
				bridge.mu.Unlock()
			}

			released := 0
			pkt := NewPacketBuffer(PacketBufferOptions{
				ReserveHeaderBytes: header.EthernetMinimumSize,
				Payload:            buffer.MakeWithData([]byte("udp")),
				OnRelease: func() {
					released++
				},
			})
			header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize)).Encode(&header.EthernetFields{
				SrcAddr: remoteSourceAddr,
				DstAddr: remoteDestAddr,
				Type:    protocol,
			})
			pkt.NetworkProtocolNumber = protocol
			pkt.TransportProtocolNumber = header.UDPProtocolNumber
			pkt.GSOOptions.WriteResult = NewUDPWriteResult()
			sourceLink.InjectInbound(protocol, pkt)
			var forwarded *PacketBuffer
			select {
			case forwarded = <-destLink.C:
			default:
				t.Fatal("bridge did not forward the packet")
			}
			pkt.DecRef()
			if released != 0 {
				t.Fatalf("aggregate released with a bridge forwarding copy = %d, want 0", released)
			}
			forwarded.DecRef()
			if released != 1 {
				t.Errorf("aggregate released after forwarding copy release = %d, want 1", released)
			}
		})
	}
}

func packetDataBasePtr(pkt *PacketBuffer) *byte {
	buf := pkt.ToBuffer()
	defer buf.Release()
	views := buf.AsViewList()
	return views.Front().BasePtr()
}

func TestBridgeForwardingOrdinaryPacketUsesSharedBacking(t *testing.T) {
	const (
		sourceNICID = 1
		destNICID   = 2
		bridgeNICID = 3
		protocol    = 55
	)
	sourceLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	destLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	remoteSourceAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x11")
	remoteDestAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12")
	s := New(Options{})
	defer s.Destroy()
	sourceLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: sourceLinkAddr}
	destLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: destLinkAddr}
	bridge := NewBridgeEndpoint(1500)
	if err := s.CreateNIC(sourceNICID, sourceLink); err != nil {
		t.Fatalf("CreateNIC(source): %v", err)
	}
	if err := s.CreateNIC(destNICID, destLink); err != nil {
		t.Fatalf("CreateNIC(destination): %v", err)
	}
	if err := s.CreateNIC(bridgeNICID, bridge); err != nil {
		t.Fatalf("CreateNIC(bridge): %v", err)
	}
	for _, nicID := range []tcpip.NICID{sourceNICID, destNICID} {
		if err := s.SetNICCoordinator(nicID, bridgeNICID); err != nil {
			t.Fatalf("SetNICCoordinator(%d): %v", nicID, err)
		}
	}
	released := 0
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize,
		Payload:            buffer.MakeWithData([]byte("udp")),
		OnRelease: func() {
			released++
		},
	})
	header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize)).Encode(&header.EthernetFields{
		SrcAddr: remoteSourceAddr,
		DstAddr: remoteDestAddr,
		Type:    protocol,
	})
	pkt.NetworkProtocolNumber = protocol
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	wantBase := packetDataBasePtr(pkt)
	sourceLink.InjectInbound(protocol, pkt)
	var forwarded *PacketBuffer
	select {
	case forwarded = <-destLink.C:
	default:
		t.Fatal("bridge did not forward the packet")
	}
	if got := packetDataBasePtr(forwarded); got != wantBase {
		t.Errorf("forwarded backing pointer = %p, want shared %p", got, wantBase)
	}
	pkt.DecRef()
	if released != 1 {
		t.Errorf("ordinary packet release count = %d, want 1", released)
	}
	if got := forwarded.Data().AsRange().ToSlice(); !bytes.HasSuffix(got, []byte("udp")) {
		t.Errorf("forwarded payload = %q, want UDP suffix", got)
	}
	forwarded.DecRef()
}

func BenchmarkBridgeWritePacketsOrdinary(b *testing.B) {
	const (
		destNICID   = 2
		bridgeNICID = 3
	)
	s := New(Options{})
	defer s.Destroy()
	destLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500}
	bridge := NewBridgeEndpoint(1500)
	if err := s.CreateNIC(destNICID, destLink); err != nil {
		b.Fatalf("CreateNIC(destination): %v", err)
	}
	if err := s.CreateNIC(bridgeNICID, bridge); err != nil {
		b.Fatalf("CreateNIC(bridge): %v", err)
	}
	if err := s.SetNICCoordinator(destNICID, bridgeNICID); err != nil {
		b.Fatalf("SetNICCoordinator(%d): %v", destNICID, err)
	}
	pkt := NewPacketBuffer(PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 1200))})
	defer pkt.DecRef()
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var pkts PacketBufferList
		pkts.PushBack(pkt)
		bridge.WritePackets(pkts)
		forwarded := <-destLink.C
		forwarded.DecRef()
	}
}
