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

package udp

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newUDPGSOReceiveMemoryPacket(payload []byte, segmentSize uint16) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize + header.IPv4MinimumSize + header.UDPMinimumSize,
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
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, MSS: segmentSize}
	return pkt
}

func receiveQueueState(e *endpoint) (int, int64, int) {
	e.rcvMu.Lock()
	defer e.rcvMu.Unlock()
	capacity := 0
	for packet := e.rcvList.Front(); packet != nil; packet = packet.Next() {
		views, _ := packet.pkt.AsViewList()
		for view := views.Front(); view != nil; view = view.Next() {
			capacity += view.Capacity()
		}
	}
	return e.rcvList.Len(), int64(e.rcvBufSize), capacity
}

func TestUDPGSOReceiveQueueReplacementUsesBoundedStorage(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	e.rcvMu.Lock()
	e.rcvReady = true
	e.rcvMu.Unlock()

	probe := newUDPGSOReceiveMemoryPacket(make([]byte, 65024), 512)
	segments := stack.SegmentUDPGSO(probe)
	segmentMemSize := segments[0].MemSize()
	for _, segment := range segments {
		segment.DecRef()
	}
	probe.DecRef()
	limit := int64(2 * segmentMemSize)
	e.ops.SetReceiveBufferSize(limit, false /* notify */)
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		LocalPort:     2000,
		RemoteAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		RemotePort:    1000,
	}
	for i := 0; i < 4; i++ {
		pkt := newUDPGSOReceiveMemoryPacket(make([]byte, 65024), 512)
		e.HandlePacket(id, pkt)
		pkt.DecRef()
		queued, used, backing := receiveQueueState(e)
		if got := queued; got != 2 {
			t.Fatalf("iteration %d queued packets = %d, want 2", i, got)
		}
		if got := used; got != limit {
			t.Errorf("iteration %d ReceiveBufferUsed = %d, want %d", i, got, limit)
		}
		if got := backing; got != 2048 {
			t.Errorf("iteration %d queued backing capacity = %d, want 2048", i, got)
		}
		if i == 3 {
			break
		}
		var received bytes.Buffer
		if _, err := e.Read(&received, tcpip.ReadOptions{}); err != nil {
			t.Fatalf("iteration %d Read: %v", i, err)
		}
	}
}

func TestPipeSegmentedReceiveUsesBoundedStorage(t *testing.T) {
	testPipeSegmentedReceiveUsesBoundedStorage(t, 1500, false)
}

func TestPipeFragmentedSegmentedReceiveUsesBoundedStorage(t *testing.T) {
	testPipeSegmentedReceiveUsesBoundedStorage(t, 508, true)
}

func testPipeSegmentedReceiveUsesBoundedStorage(t *testing.T, egressMTU uint32, useDNAT bool) {
	const (
		senderNICID   = 1
		bridgeNICID   = 2
		bridgePort1ID = 3
		bridgePort2ID = 4
		receiverNICID = 1
		receiverPort  = 2000
	)
	newStack := func() *stack.Stack {
		return stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		})
	}
	sender := newStack()
	defer sender.Destroy()
	receiver := newStack()
	defer receiver.Destroy()
	senderAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	receiverAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	preDNATAddr := tcpip.AddrFrom4([4]byte{203, 0, 113, 10})
	senderLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	bridgeLinkAddr1 := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	bridgeLinkAddr2 := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x03")
	receiverLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x04")
	var senderPipe, receiverPipe *pipe.Endpoint
	if useDNAT {
		senderPipe, receiverPipe = pipe.New(senderLinkAddr, receiverLinkAddr, egressMTU)
	} else {
		bridgeStack := newStack()
		defer bridgeStack.Destroy()
		var bridgePipe1, bridgePipe2 *pipe.Endpoint
		senderPipe, bridgePipe1 = pipe.New(senderLinkAddr, bridgeLinkAddr1, 1500)
		bridgePipe2, receiverPipe = pipe.New(bridgeLinkAddr2, receiverLinkAddr, egressMTU)
		bridgeEndpoint := stack.NewBridgeEndpoint(1500)
		if err := bridgeStack.CreateNIC(bridgeNICID, bridgeEndpoint); err != nil {
			t.Fatalf("bridgeStack.CreateNIC: %v", err)
		}
		for _, port := range []struct {
			id   tcpip.NICID
			link *pipe.Endpoint
		}{
			{id: bridgePort1ID, link: bridgePipe1},
			{id: bridgePort2ID, link: bridgePipe2},
		} {
			if err := bridgeStack.CreateNIC(port.id, ethernet.New(port.link)); err != nil {
				t.Fatalf("bridgeStack.CreateNIC(%d): %v", port.id, err)
			}
			if err := bridgeStack.SetNICCoordinator(port.id, bridgeNICID); err != nil {
				t.Fatalf("bridgeStack.SetNICCoordinator(%d): %v", port.id, err)
			}
		}
	}
	if err := sender.CreateNIC(senderNICID, ethernet.New(senderPipe)); err != nil {
		t.Fatalf("sender.CreateNIC: %v", err)
	}
	if err := sender.AddProtocolAddress(senderNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: senderAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("sender.AddProtocolAddress: %v", err)
	}
	routes := []tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: senderNICID}}
	if useDNAT {
		routes = append(routes,
			tcpip.Route{Destination: (tcpip.AddressWithPrefix{Address: preDNATAddr, PrefixLen: 32}).Subnet(), NIC: senderNICID, MTU: 1500},
			tcpip.Route{Destination: (tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 32}).Subnet(), NIC: senderNICID, MTU: egressMTU})
	}
	sender.SetRouteTable(routes)
	if err := sender.AddStaticNeighbor(senderNICID, ipv4.ProtocolNumber, receiverAddr, receiverLinkAddr); err != nil {
		t.Fatalf("sender.AddStaticNeighbor: %v", err)
	}
	if err := receiver.CreateNIC(receiverNICID, ethernet.New(receiverPipe)); err != nil {
		t.Fatalf("receiver.CreateNIC: %v", err)
	}
	if err := receiver.AddProtocolAddress(receiverNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("receiver.AddProtocolAddress: %v", err)
	}
	if err := receiver.AddStaticNeighbor(receiverNICID, ipv4.ProtocolNumber, senderAddr, senderLinkAddr); err != nil {
		t.Fatalf("receiver.AddStaticNeighbor: %v", err)
	}

	probe := newUDPGSOReceiveMemoryPacket(make([]byte, 65024), 512)
	segments := stack.SegmentUDPGSO(probe)
	segmentMemSize := segments[0].MemSize()
	for _, segment := range segments {
		segment.DecRef()
	}
	probe.DecRef()
	limit := int64(2 * segmentMemSize)
	receiverEP := newEndpoint(receiver, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer receiverEP.Close()
	receiverEP.ops.SetReceiveBufferSize(limit, false /* notify */)
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: receiverAddr, Port: receiverPort}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}
	senderEP, err := sender.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("sender.NewEndpoint: %v", err)
	}
	defer senderEP.Close()
	destination := receiverAddr
	if useDNAT {
		ipt := sender.IPTables()
		table := ipt.GetTable(stack.NATID, false /* ipv6 */)
		outputRule := table.BuiltinChains[stack.Output]
		table.Rules[outputRule].Filter = stack.IPHeaderFilter{Protocol: ProtocolNumber, CheckProtocol: true}
		table.Rules[outputRule].Target = &stack.DNATTarget{NetworkProtocol: ipv4.ProtocolNumber, Addr: receiverAddr, Port: receiverPort, ChangeAddress: true, ChangePort: true}
		table.Rules[outputRule+1].Target = &stack.AcceptTarget{}
		ipt.ForceReplaceTable(stack.NATID, table, false /* ipv6 */)
		destination = preDNATAddr
	}
	if err := senderEP.Connect(tcpip.FullAddress{Addr: destination, Port: receiverPort}); err != nil {
		t.Fatalf("sender.Connect: %v", err)
	}
	payload := make([]byte, 65024)
	for i := range payload {
		payload[i] = byte(i)
	}
	writeAggregate := func(data []byte) {
		t.Helper()
		n, err := senderEP.Write(bytes.NewReader(data), tcpip.WriteOptions{
			ControlMessages: tcpip.SendableControlMessages{GSOSize: 512},
		})
		if n != int64(len(data)) || err != nil {
			t.Fatalf("sender.Write = (%d, %v), want (%d, nil)", n, err, len(data))
		}
	}
	readSegment := func(wantOffset int) {
		t.Helper()
		var received bytes.Buffer
		result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
		if err != nil {
			t.Fatalf("receiver.Read: %v", err)
		}
		if result.Count != 512 || !bytes.Equal(received.Bytes(), payload[wantOffset:wantOffset+512]) {
			t.Errorf("receiver payload at %d has count %d or wrong data", wantOffset, result.Count)
		}
	}

	writeAggregate(payload)
	receiverEP.rcvMu.Lock()
	retainedResults := 0
	for p := receiverEP.rcvList.Front(); p != nil; p = p.Next() {
		stack.ForEachUDPWriteResult(p.pkt, func(*stack.UDPWriteResult) {
			retainedResults++
		})
	}
	receiverEP.rcvMu.Unlock()
	if retainedResults != 0 {
		t.Fatalf("receive queue retains %d UDP write results after reassembly, want 0", retainedResults)
	}
	queued, used, backing := receiveQueueState(receiverEP)
	t.Logf("after first send queued = %d, used = %d, limit = %d, backing = %d", queued, used, limit, backing)
	readSegment(0)
	queued, used, _ = receiveQueueState(receiverEP)
	t.Logf("after first read queued = %d, used = %d, limit = %d", queued, used, limit)
	writeAggregate(append([]byte(nil), payload...))
	queued, used, backing = receiveQueueState(receiverEP)
	t.Logf("PIPE MEMORY fragmented = %t, after second send queued = %d, used = %d, limit = %d, backing = %d", useDNAT, queued, used, limit, backing)
	if got := queued; got != 2 {
		t.Fatalf("queued packets = %d, want 2", got)
	}
	if got := used; got != limit {
		t.Errorf("ReceiveBufferUsed = %d, want %d", got, limit)
	}
	if got := backing; got != 2048 {
		t.Errorf("queued backing capacity = %d, want 2048", got)
	}
	readSegment(512)
	readSegment(0)
}

func TestForwarderRequestRetainsUDPWriteAggregate(t *testing.T) {
	released := 0
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("udp")),
		OnRelease: func() {
			released++
		},
	})
	pkt.TransportProtocolNumber = ProtocolNumber
	pkt.GSOOptions.WriteResult = stack.NewUDPWriteResult()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	request := NewForwarderRequest(s, stack.TransportEndpointID{}, pkt)
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with a forwarder request = %d, want 0", released)
	}
	request.pkt.DecRef()
	if released != 1 {
		t.Errorf("aggregate released after forwarder request release = %d, want 1", released)
	}
}

func TestMulticastForwardingRestoreSharesAggregateCharge(t *testing.T) {
	const (
		incomingNICID = 1
		outgoingNIC1  = 2
		outgoingNIC2  = 3
		payloadSize   = 300
	)
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		Clock:              clock,
	})
	defer s.Destroy()
	groupAddr := tcpip.AddrFrom4([4]byte{224, 0, 0, 1})
	addresses := map[tcpip.NICID]tcpip.Address{
		incomingNICID: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		outgoingNIC1:  tcpip.AddrFrom4([4]byte{11, 0, 0, 1}),
		outgoingNIC2:  tcpip.AddrFrom4([4]byte{12, 0, 0, 1}),
	}
	localLinkAddresses := map[tcpip.NICID]tcpip.LinkAddress{
		incomingNICID: tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"),
		outgoingNIC1:  tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02"),
		outgoingNIC2:  tcpip.LinkAddress("\x02\x00\x00\x00\x00\x03"),
	}
	remoteLinkAddresses := map[tcpip.NICID]tcpip.LinkAddress{
		outgoingNIC1: tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12"),
		outgoingNIC2: tcpip.LinkAddress("\x02\x00\x00\x00\x00\x13"),
	}
	links := make(map[tcpip.NICID]*channel.Endpoint)
	for _, spec := range []struct {
		id   tcpip.NICID
		name string
	}{
		{id: incomingNICID, name: "incoming"},
		{id: outgoingNIC1, name: "outgoing1"},
		{id: outgoingNIC2, name: "outgoing2"},
	} {
		link := channel.New(16, 1500, localLinkAddresses[spec.id])
		link.LinkEPCapabilities |= stack.CapabilityResolutionRequired | stack.CapabilitySaveRestore
		if err := s.CreateNICWithOptions(spec.id, link, stack.NICOptions{Name: spec.name, Kind: "tun"}); err != nil {
			t.Fatalf("CreateNICWithOptions(%d): %v", spec.id, err)
		}
		if err := s.AddProtocolAddress(spec.id, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: addresses[spec.id], PrefixLen: 8},
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d): %v", spec.id, err)
		}
		links[spec.id] = link
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: incomingNICID}})
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: addresses[incomingNICID], Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	e.ops.SetMulticastLoop(false)
	aggregateCharge := int64(header.UDPMinimumSize + header.IPv4MaximumHeaderSize + payloadSize)
	e.ops.SetSendBufferSize(aggregateCharge, false /* notify */)
	writeCtx, err := e.net.AcquireContextForWrite(tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: groupAddr, Port: 2000}})
	if err != nil {
		t.Fatalf("AcquireContextForWrite: %v", err)
	}
	defer writeCtx.Release()
	payload := make([]byte, payloadSize)
	pkt, err := writeCtx.TryNewPacketBufferFromPayloader(header.UDPMinimumSize+header.IPv4MaximumHeaderSize, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("TryNewPacketBufferFromPayloader: %v", err)
	}
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.TransportProtocolNumber = ProtocolNumber
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = aggregateCharge
	if got := int64(pkt.ReservedHeaderBytes()) + int64(pkt.Data().Size()); got != aggregateCharge {
		t.Fatalf("aggregate charge = %d, want %d", got, aggregateCharge)
	}
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, MSS: 100, WriteResult: result}
	for _, nicID := range []tcpip.NICID{outgoingNIC1, outgoingNIC2} {
		route := s.NewRouteForMulticast(nicID, groupAddr, ipv4.ProtocolNumber)
		if route == nil {
			t.Fatalf("NewRouteForMulticast(%d) = nil", nicID)
		}
		route.ResolveWith(tcpip.LinkAddress([]byte(nil)))
		copyPkt := pkt.DeepCopyForForwarding(int(route.MaxHeaderLength()))
		err := route.WritePacket(stack.NetworkHeaderParams{Protocol: ProtocolNumber, TTL: 64}, copyPkt)
		copyPkt.DecRef()
		route.Release()
		if err != nil {
			t.Fatalf("WritePacket(%d): %v", nicID, err)
		}
	}
	beforeWritable := e.Readiness(waiter.WritableEvents)&waiter.WritableEvents != 0
	if beforeWritable {
		t.Fatal("sender is writable with one full aggregate charge")
	}
	clock.RunImmediatelyScheduledJobs()
	for _, nicID := range []tcpip.NICID{outgoingNIC1, outgoingNIC2} {
		if request := links[nicID].Read(); request == nil {
			t.Fatalf("NIC %d has no ARP request", nicID)
		} else {
			request.DecRef()
		}
	}

	stats := s.Stats()
	result.Submitted(&stats.UDP)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, s); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	if got := s.Stats().UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("original PacketsSent = %d, want 1", got)
	}
	if got := e.stats.PacketsSent.Value(); got != 1 {
		t.Errorf("original endpoint PacketsSent = %d, want 1", got)
	}
	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	registered := restored.RegisteredEndpoints()
	if len(registered) != 1 {
		t.Fatalf("restored endpoint count = %d, want 1", len(registered))
	}
	restoredSender, ok := registered[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
	}
	if got := restored.Stats().UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("restored PacketsSent = %d, want saved value 1", got)
	}
	if got := restoredSender.Stats().(*tcpip.TransportEndpointStats).PacketsSent.Value(); got != 1 {
		t.Errorf("restored endpoint PacketsSent = %d, want saved value 1", got)
	}
	if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
		t.Errorf("restored writable readiness with two pending NICs = %d, want 0", got)
	}
	restoredClock := restored.Clock().(*faketime.ManualClock)
	for _, nicID := range []tcpip.NICID{outgoingNIC1, outgoingNIC2} {
		restoredLink := restored.GetLinkEndpointByName(map[tcpip.NICID]string{outgoingNIC1: "outgoing1", outgoingNIC2: "outgoing2"}[nicID]).(*channel.Endpoint)
		reply := make([]byte, header.ARPSize)
		arpReply := header.ARP(reply)
		arpReply.SetIPv4OverEthernet()
		arpReply.SetOp(header.ARPReply)
		copy(arpReply.HardwareAddressSender(), remoteLinkAddresses[nicID])
		copy(arpReply.ProtocolAddressSender(), groupAddr.AsSlice())
		copy(arpReply.HardwareAddressTarget(), restoredLink.LinkAddress())
		localAddr := addresses[nicID]
		copy(arpReply.ProtocolAddressTarget(), localAddr.AsSlice())
		arpPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(reply)})
		restoredLink.InjectInbound(arp.ProtocolNumber, arpPkt)
		arpPkt.DecRef()
		restoredClock.RunImmediatelyScheduledJobs()
		for i := 0; i < 3; i++ {
			segment := restoredLink.Read()
			if segment == nil {
				t.Fatalf("NIC %d segment %d missing", nicID, i)
			}
			segment.DecRef()
		}
		if nicID == outgoingNIC1 {
			if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
				t.Errorf("restored writable readiness after resolving one NIC = %d, want 0", got)
			}
		} else if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got == 0 {
			t.Error("restored sender is not writable after resolving both NICs")
		}
	}
	if got := restored.Stats().UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("restored PacketsSent after both resolutions = %d, want 1", got)
	}
	if got := restoredSender.Stats().(*tcpip.TransportEndpointStats).PacketsSent.Value(); got != 1 {
		t.Errorf("restored endpoint PacketsSent after both resolutions = %d, want 1", got)
	}
	t.Logf("RESTORE MULTICAST CHARGE charge = %d, send buffer = %d, writable before = %t, writable after = %t", aggregateCharge, aggregateCharge, beforeWritable, restoredSender.Readiness(waiter.WritableEvents)&waiter.WritableEvents != 0)
	t.Logf("RESTORE MULTICAST COMPLETION original accounting = %d, restored accounting = %d after both resolutions", s.Stats().UDP.PacketsSent.Value(), restored.Stats().UDP.PacketsSent.Value())
}

type pendingMulticastEventDispatcher struct{}

func (*pendingMulticastEventDispatcher) OnMissingRoute(stack.MulticastPacketContext) {}
func (*pendingMulticastEventDispatcher) OnUnexpectedInputInterface(stack.MulticastPacketContext, tcpip.NICID) {
}

func TestMulticastPendingRouteRestoreRetainsCharge(t *testing.T) {
	const (
		inputNICID  = 1
		payloadSize = 100
		charge      = int64(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize)
	)
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		Clock:              clock,
	})
	defer s.Destroy()
	localAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	inputLink := channel.New(4, 1500, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"))
	inputLink.LinkEPCapabilities |= stack.CapabilitySaveRestore
	if err := s.CreateNICWithOptions(inputNICID, inputLink, stack.NICOptions{Name: "input", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if err := s.AddProtocolAddress(inputNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localAddr, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: inputNICID}})
	if _, err := s.EnableMulticastForwardingForProtocol(ipv4.ProtocolNumber, &pendingMulticastEventDispatcher{}); err != nil {
		t.Fatalf("EnableMulticastForwardingForProtocol: %v", err)
	}
	if _, err := s.SetNICMulticastForwarding(inputNICID, ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetNICMulticastForwarding: %v", err)
	}
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: localAddr, Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	e.ops.SetSendBufferSize(charge, false /* notify */)
	releaseOriginalCharge := e.net.RestoreSendBufferCharge(charge)
	defer releaseOriginalCharge()
	if got := e.Readiness(waiter.WritableEvents); got != 0 {
		t.Fatalf("original writable readiness = %d, want 0", got)
	}

	sourceAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	groupAddr := tcpip.AddrFrom4([4]byte{224, 0, 0, 1})
	wire := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+payloadSize)
	header.UDP(wire[header.IPv4MinimumSize:]).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	ip := header.IPv4(wire)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(wire)),
		TTL:         64,
		Protocol:    uint8(ProtocolNumber),
		SrcAddr:     sourceAddr,
		DstAddr:     groupAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = charge
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(wire)})
	pkt.TransportProtocolNumber = ProtocolNumber
	pkt.GSOOptions.WriteResult = result
	inputLink.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	s.DisableMulticastForwardingForProtocol(ipv4.ProtocolNumber)

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, s); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	registered := restored.RegisteredEndpoints()
	if len(registered) != 1 {
		t.Fatalf("restored endpoint count = %d, want 1", len(registered))
	}
	restoredSender, ok := registered[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
	}
	if got := restoredSender.Readiness(waiter.WritableEvents); got != 0 {
		t.Fatalf("restored writable readiness with multicast pending packet = %d, want 0", got)
	}
	restored.Clock().(*faketime.ManualClock).Advance(11 * time.Second)
	if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Errorf("restored writable readiness after pending multicast expiration = %d, want %d", got, waiter.WritableEvents)
	}
	restored.Close()
	if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Errorf("restored writable readiness after multicast packet release = %d, want %d", got, waiter.WritableEvents)
	}
}

func TestFragmentReassemblyRestoreRetainsCharge(t *testing.T) {
	const (
		inputNICID          = 1
		payloadSize         = 100
		fragmentPayloadSize = 96
		charge              = int64(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize)
	)
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		Clock:              clock,
	})
	defer s.Destroy()
	localAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	inputLink := channel.New(4, 1500, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"))
	inputLink.LinkEPCapabilities |= stack.CapabilitySaveRestore
	if err := s.CreateNICWithOptions(inputNICID, inputLink, stack.NICOptions{Name: "input", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if err := s.AddProtocolAddress(inputNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localAddr, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: inputNICID}})
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: localAddr, Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	e.ops.SetSendBufferSize(charge, false /* notify */)
	releaseOriginalCharge := e.net.RestoreSendBufferCharge(charge)
	defer releaseOriginalCharge()
	if got := e.Readiness(waiter.WritableEvents); got != 0 {
		t.Fatalf("original writable readiness = %d, want 0", got)
	}

	sourceAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	wire := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+fragmentPayloadSize)
	header.UDP(wire[header.IPv4MinimumSize:]).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	ip := header.IPv4(wire)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(wire)),
		ID:          41,
		Flags:       header.IPv4FlagMoreFragments,
		TTL:         64,
		Protocol:    uint8(ProtocolNumber),
		SrcAddr:     sourceAddr,
		DstAddr:     localAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = charge
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(wire)})
	pkt.TransportProtocolNumber = ProtocolNumber
	pkt.GSOOptions.WriteResult = result
	inputLink.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, s); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	registered := restored.RegisteredEndpoints()
	if len(registered) != 1 {
		t.Fatalf("restored endpoint count = %d, want 1", len(registered))
	}
	restoredSender, ok := registered[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
	}
	if got := restoredSender.Readiness(waiter.WritableEvents); got != 0 {
		t.Errorf("restored writable readiness with a pending fragment = %d, want 0", got)
	}
	restored.Close()
	if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Errorf("restored writable readiness after fragment release = %d, want %d", got, waiter.WritableEvents)
	}
}

func TestLocalGSOReceiveDropsAdditionalUDPWriteResults(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	e.rcvMu.Lock()
	e.rcvReady = true
	e.rcvMu.Unlock()
	pkt := newUDPGSOReceiveMemoryPacket([]byte("x"), 1)
	pkt.GSOOptions.WriteResult = stack.NewUDPWriteResult()
	pkt.GSOOptions.AdditionalWriteResults = []*stack.UDPWriteResult{stack.NewUDPWriteResult()}
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		LocalPort:     2000,
		RemoteAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		RemotePort:    1000,
	}
	e.HandlePacket(id, pkt)
	pkt.DecRef()
	e.rcvMu.Lock()
	retainedResults := 0
	for p := e.rcvList.Front(); p != nil; p = p.Next() {
		stack.ForEachUDPWriteResult(p.pkt, func(*stack.UDPWriteResult) {
			retainedResults++
		})
	}
	e.rcvMu.Unlock()
	if retainedResults != 0 {
		t.Errorf("receive queue retains %d UDP write results, want 0", retainedResults)
	}
}

// TestLocalGSOReceiveDropsSenderWriteResult checks that queued receive-owned
// packets do not retain a closed sender through transmit completion state.
func TestLocalGSOReceiveDropsSenderWriteResult(t *testing.T) {
	const (
		nicID        = 1
		receiverPort = 2000
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: header.IPv4Loopback, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	receiverEP := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer receiverEP.Close()
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: header.IPv4Loopback, Port: receiverPort}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}
	senderEP := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	if err := senderEP.Connect(tcpip.FullAddress{Addr: header.IPv4Loopback, Port: receiverPort}); err != nil {
		t.Fatalf("sender.Connect: %v", err)
	}
	senderBefore := senderEP.stats.PacketsSent.Value()
	stackBefore := s.Stats().UDP.PacketsSent.Value()
	n, err := senderEP.Write(bytes.NewReader([]byte("AB")), tcpip.WriteOptions{
		ControlMessages: tcpip.SendableControlMessages{GSOSize: 1},
	})
	if n != 2 || err != nil {
		t.Fatalf("sender.Write = (%d, %v), want (2, nil)", n, err)
	}
	senderStats := &senderEP.stats
	if got := senderStats.PacketsSent.Value() - senderBefore; got != 1 {
		t.Errorf("sender PacketsSent grew by %d after Write, want 1", got)
	}
	if got := s.Stats().UDP.PacketsSent.Value() - stackBefore; got != 1 {
		t.Errorf("stack PacketsSent grew by %d after Write, want 1", got)
	}
	senderEP.Close()

	receiverEP.rcvMu.Lock()
	queued := receiverEP.rcvList.Len()
	var writeResults []*stack.UDPWriteResult
	for packet := receiverEP.rcvList.Front(); packet != nil; packet = packet.Next() {
		writeResults = append(writeResults, packet.pkt.GSOOptions.WriteResult)
	}
	receiverEP.rcvMu.Unlock()
	if got := queued; got != 2 {
		t.Fatalf("queued packets = %d, want 2", got)
	}
	for i, result := range writeResults {
		if result != nil {
			t.Errorf("queued packet %d retains WriteResult, sender EndpointStats = %t", i, result.EndpointStats == senderStats)
		}
	}
	for _, want := range []byte("AB") {
		var received bytes.Buffer
		result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
		if err != nil {
			t.Fatalf("receiver.Read: %v", err)
		}
		if result.Count != 1 || !bytes.Equal(received.Bytes(), []byte{want}) {
			t.Errorf("receiver got %q, want %q", received.Bytes(), []byte{want})
		}
	}
	if got := senderStats.PacketsSent.Value() - senderBefore; got != 1 {
		t.Errorf("sender PacketsSent grew by %d after close and receive, want 1", got)
	}
	if got := s.Stats().UDP.PacketsSent.Value() - stackBefore; got != 1 {
		t.Errorf("stack PacketsSent grew by %d after close and receive, want 1", got)
	}
}
