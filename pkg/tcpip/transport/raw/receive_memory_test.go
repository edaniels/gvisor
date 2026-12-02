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

package raw

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newRawUDPGSOAggregate(payload []byte, segmentSize uint16) *stack.PacketBuffer {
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

func rawQueueState(e *endpoint) (int, int, int) {
	e.rcvMu.Lock()
	defer e.rcvMu.Unlock()
	capacity := 0
	for packet := e.rcvList.Front(); packet != nil; packet = packet.Next() {
		views, _ := packet.data.AsViewList()
		for view := views.Front(); view != nil; view = view.Next() {
			capacity += view.Capacity()
		}
	}
	return e.rcvList.Len(), e.rcvBufSize, capacity
}

// TestRawUDPGSOReceiveUsesBoundedStorage checks that raw receive-owned packets
// do not retain aggregate backing after all sender references are released.
func TestRawUDPGSOReceiveUsesBoundedStorage(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer s.Destroy()
	rawEndpoint, err := newEndpoint(s, header.IPv4ProtocolNumber, header.UDPProtocolNumber, &waiter.Queue{}, false)
	if err != nil {
		t.Fatalf("newEndpoint: %v", err)
	}
	e := rawEndpoint.(*endpoint)
	e.associated = true
	e.waiterQueue = &waiter.Queue{}
	defer func() {
		e.associated = false
		e.Close()
	}()
	const receiveLimit = 2 * (header.IPv4MinimumSize + header.UDPMinimumSize + 512)
	e.ops.SetReceiveBufferSize(receiveLimit, false /* notify */)

	payload := make([]byte, 65024)
	for i := range payload {
		payload[i] = byte(i)
	}
	deliver := func() {
		t.Helper()
		aggregate := newRawUDPGSOAggregate(payload, 512)
		segments := stack.SegmentUDPGSO(aggregate)
		for _, segment := range segments {
			e.HandlePacket(segment)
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
	queued, _, _ := rawQueueState(e)
	if got := queued; got != 2 {
		t.Fatalf("queued packets after first aggregate = %d, want 2", got)
	}
	readDatagram(0)
	deliver()
	queued, receiveBytes, backing := rawQueueState(e)
	if got := queued; got != 2 {
		t.Fatalf("queued packets after second aggregate = %d, want 2", got)
	}
	if got := receiveBytes; got != receiveLimit {
		t.Errorf("receive bytes = %d, want %d", got, receiveLimit)
	}
	if got, want := backing, 2048; got != want {
		t.Errorf("queued backing capacity = %d, want %d", got, want)
	}
	readDatagram(512)
	readDatagram(0)
}
