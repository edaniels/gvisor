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

package packet

import (
	"bytes"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newPacketUDPGSOAggregate(payload []byte, segmentSize uint16) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MaximumHeaderSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(payload),
	})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	udpHeader := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	udpHeader.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	pkt.GSOOptions = stack.GSO{
		Type:        stack.GSOGvisor,
		MSS:         segmentSize,
		WriteResult: stack.NewUDPWriteResult(),
	}
	return pkt
}

func packetQueueState(e *endpoint) (int, int, int) {
	e.rcvMu.Lock()
	defer e.rcvMu.Unlock()
	capacity := 0
	for item := e.rcvList.Front(); item != nil; item = item.Next() {
		views, _ := item.data.AsViewList()
		for view := views.Front(); view != nil; view = view.Next() {
			capacity += view.Capacity()
		}
	}
	return e.rcvList.Len(), e.rcvBufSize, capacity
}

// TestPacketUDPGSOReceiveUsesBoundedStorage checks that cooked packet capture
// does not retain aggregate backing after producer references are released.
func TestPacketUDPGSOReceiveUsesBoundedStorage(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer s.Destroy()
	ch := channel.New(256, 1500, "")
	if err := s.CreateNICWithOptions(1, ch, stack.NICOptions{DeliverLinkPackets: true}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	rawEndpoint := NewEndpoint(s, true, header.IPv4ProtocolNumber, &waiter.Queue{})
	e := rawEndpoint.(*endpoint)
	defer e.Close()
	const receiveLimit = 2 * (header.IPv4MinimumSize + header.UDPMinimumSize + 512)
	e.ops.SetReceiveBufferSize(receiveLimit, false /* notify */)

	payload := make([]byte, 65024)
	for i := range payload {
		payload[i] = byte(i)
	}
	deliver := func() {
		t.Helper()
		aggregate := newPacketUDPGSOAggregate(payload, 512)
		segments := stack.SegmentUDPGSO(aggregate)
		for _, segment := range segments {
			inbound := segment.CloneToInbound()
			ch.InjectInbound(ipv4.ProtocolNumber, inbound)
			inbound.DecRef()
			segment.DecRef()
		}
		aggregate.DecRef()
	}
	readDatagram := func(wantOffset int) {
		t.Helper()
		var received bytes.Buffer
		result, err := e.Read(&received, tcpip.ReadOptions{})
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		wantSize := header.IPv4MinimumSize + header.UDPMinimumSize + 512
		if result.Count != wantSize || !bytes.Equal(received.Bytes()[len(received.Bytes())-512:], payload[wantOffset:wantOffset+512]) {
			t.Errorf("Read at offset %d returned count %d or wrong payload", wantOffset, result.Count)
		}
	}

	deliver()
	queued, _, _ := packetQueueState(e)
	if got := queued; got != 2 {
		t.Fatalf("queued packets after first aggregate = %d, want 2", got)
	}
	readDatagram(0)
	deliver()
	queued, receiveBytes, gotBacking := packetQueueState(e)
	if got := queued; got != 2 {
		t.Fatalf("queued packets after second aggregate = %d, want 2", got)
	}
	if got := receiveBytes; got != receiveLimit {
		t.Errorf("receive bytes = %d, want %d", got, receiveLimit)
	}
	t.Logf("queued backing capacity = %d bytes", gotBacking)
	if limit := 2048; gotBacking > limit {
		t.Errorf("queued backing capacity = %d, want at most %d", gotBacking, limit)
	}
	readDatagram(512)
	readDatagram(0)
}

// TestPacketUDPGSOReceiveReleasesCaptureBuffers checks capture buffer ownership
// after all producer and consumer references are released.
func TestPacketUDPGSOReceiveReleasesCaptureBuffers(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	ch := channel.New(2, 1500, "")
	if err := s.CreateNICWithOptions(1, ch, stack.NICOptions{DeliverLinkPackets: true}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	rawEndpoint := NewEndpoint(s, true, header.IPv4ProtocolNumber, &waiter.Queue{})
	e := rawEndpoint.(*endpoint)
	aggregate := newPacketUDPGSOAggregate(make([]byte, 1024), 512)
	segments := stack.SegmentUDPGSO(aggregate)
	for _, segment := range segments {
		inbound := segment.CloneToInbound()
		ch.InjectInbound(ipv4.ProtocolNumber, inbound)
		inbound.DecRef()
		segment.DecRef()
	}
	aggregate.DecRef()
	for i := 0; i < 2; i++ {
		var received bytes.Buffer
		if _, err := e.Read(&received, tcpip.ReadOptions{}); err != nil {
			t.Fatalf("Read %d: %v", i, err)
		}
	}
	e.Close()
	s.Destroy()
	refs.DoRepeatedLeakCheck()
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}
