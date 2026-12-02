// Copyright 2024 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package pipe

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestSetAddress(t *testing.T) {
	addrs := []tcpip.LinkAddress{"abc", "def"}
	e := &Endpoint{
		linkAddr: "xyz",
		mtu:      1234,
	}
	for _, addr := range addrs {
		e.SetLinkAddress(addr)

		if want, v := addr, e.LinkAddress(); want != v {
			t.Errorf("LinkAddress() = %v, want %v", v, want)
		}
	}
}

func TestMTU(t *testing.T) {
	mtus := []uint32{1000, 2000}
	e := &Endpoint{
		mtu: 10,
	}
	for _, mtu := range mtus {
		e.SetMTU(mtu)

		if want, v := mtu, e.MTU(); want != v {
			t.Errorf("MTU() = %v, want %v", v, want)
		}
	}
}

type captureDispatcher struct {
	packet *stack.PacketBuffer
}

func (d *captureDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.packet = pkt.IncRef()
}

func (*captureDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

type discardDispatcher struct{}

func (*discardDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}
func (*discardDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer)    {}

func packetDataBasePtr(pkt *stack.PacketBuffer) *byte {
	buf := pkt.ToBuffer()
	defer buf.Release()
	views := buf.AsViewList()
	return views.Front().BasePtr()
}

func newWritePacket(payload []byte, charged bool, released *int) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(payload),
		OnRelease: func() {
			(*released)++
		},
	})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	if charged {
		pkt.GSOOptions.WriteResult = stack.NewUDPWriteResult()
	}
	return pkt
}

func TestWritePacketsOrdinaryUsesSharedBacking(t *testing.T) {
	released := 0
	pkt := newWritePacket([]byte("ordinary"), false, &released)
	wantBase := packetDataBasePtr(pkt)
	dispatcher := &captureDispatcher{}
	e1, e2 := New("a", "b", 1500)
	e2.Attach(dispatcher)
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if n, err := e1.WritePackets(pkts); n != 1 || err != nil {
		t.Fatalf("WritePackets = (%d, %v), want (1, nil)", n, err)
	}
	if dispatcher.packet == nil {
		t.Fatal("WritePackets delivered no packet")
	}
	if got := packetDataBasePtr(dispatcher.packet); got != wantBase {
		t.Errorf("delivered backing pointer = %p, want shared %p", got, wantBase)
	}
	pkt.DecRef()
	if released != 1 {
		t.Errorf("ordinary packet release count = %d, want 1", released)
	}
	if got := dispatcher.packet.Data().AsRange().ToSlice(); !bytes.Equal(got, []byte("ordinary")) {
		t.Errorf("delivered payload = %q, want ordinary", got)
	}
	dispatcher.packet.DecRef()
}

func TestWritePacketsChargedRetainsAggregate(t *testing.T) {
	released := 0
	pkt := newWritePacket([]byte("charged"), true, &released)
	dispatcher := &captureDispatcher{}
	e1, e2 := New("a", "b", 1500)
	e2.Attach(dispatcher)
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if n, err := e1.WritePackets(pkts); n != 1 || err != nil {
		t.Fatalf("WritePackets = (%d, %v), want (1, nil)", n, err)
	}
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with delivered packet = %d, want 0", released)
	}
	dispatcher.packet.DecRef()
	if released != 1 {
		t.Errorf("aggregate release count after delivery release = %d, want 1", released)
	}
}

func BenchmarkWritePacketsOrdinary(b *testing.B) {
	e1, e2 := New("a", "b", 1500)
	e2.Attach(&discardDispatcher{})
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 1200))})
	defer pkt.DecRef()
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		e1.WritePackets(pkts)
	}
}
