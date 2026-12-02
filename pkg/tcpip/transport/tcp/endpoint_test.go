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

package tcp

import (
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestSendSynTCPRejectsZeroMSS(t *testing.T) {
	const nicID tcpip.NICID = 1
	link := channel.New(1, 1500, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})
	local := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	newEP, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	ep := newEP.(*Endpoint)
	defer ep.Close()
	route, err := s.FindRoute(nicID, local, local, ipv4.ProtocolNumber, false /* multicastLoop */)
	if err != nil {
		t.Fatalf("FindRoute: %v", err)
	}
	defer route.Release()
	if err := ep.sendSynTCP(route, tcpFields{flags: header.TCPFlagSyn}, header.TCPSynOptions{MSS: 0}); err != nil {
		t.Fatalf("sendSynTCP: %v", err)
	}
	if got := ep.stats.SegmentsSent.Value(); got != 0 {
		t.Errorf("SegmentsSent = %d, want 0 with a zero MSS", got)
	}
}

// TestCloseReleasesErrorsAfterRestoreClosedTheEndpoint checks that a connected
// endpoint that restore closed for want of a route keeps its queued error
// readable, and that Close then releases the error. The leak check in TestMain
// also fails the package when its payload is not released.
func TestCloseReleasesErrorsAfterRestoreClosedTheEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		// The manual clock never advances, which keeps retransmissions out
		// of the handshake.
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})
	const (
		nicID      tcpip.NICID = 1
		remotePort uint16      = 8080
	)
	local := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	var wq waiter.Queue
	newEP, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	ep := newEP.(*Endpoint)
	entry, writable := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	// Answer the endpoint's SYN with a SYN-ACK from the peer.
	if err := ep.Connect(tcpip.FullAddress{Addr: remote, Port: remotePort}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect = %v, want %v", err, &tcpip.ErrConnectStarted{})
		}
	}
	syn := link.ReadContext(ctx)
	if syn == nil {
		t.Fatalf("no SYN: %v", ctx.Err())
	}
	synTCP := header.TCP(syn.TransportHeader().Slice())
	localPort, iss := synTCP.SourcePort(), synTCP.SequenceNumber()
	syn.DecRef()
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(ProtocolNumber),
		SrcAddr:     remote,
		DstAddr:     local,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	synAck := header.TCP(b[header.IPv4MinimumSize:])
	synAck.Encode(&header.TCPFields{
		SrcPort:    remotePort,
		DstPort:    localPort,
		SeqNum:     100,
		AckNum:     iss + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 65535,
	})
	pseudo := header.PseudoHeaderChecksum(ProtocolNumber, remote, local, header.TCPMinimumSize)
	synAck.SetChecksum(^synAck.CalculateChecksum(pseudo))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	for ep.EndpointState() != StateEstablished {
		select {
		case <-writable:
		case <-ctx.Done():
			t.Fatalf("endpoint state = %s, want %s", ep.EndpointState(), StateEstablished)
		}
	}

	ep.SocketOptions().SetIPv4RecvError(true)
	payload := buffer.NewViewWithData([]byte("quoted segment"))
	if !ep.SocketOptions().QueueLocalErr(&tcpip.ErrHostUnreachable{}, ipv4.ProtocolNumber, 0, tcpip.FullAddress{Addr: remote, Port: remotePort}, payload) {
		t.Fatal("QueueLocalErr = false, want true")
	}

	// Close the endpoint as restore does when the connection has no route.
	ep.origEndpointState = uint32(ep.EndpointState())
	connectedLoading.Add(1)
	ep.closeEndpointAtRestore()
	if ep.SocketOptions().PeekErr() == nil {
		t.Fatal("PeekErr after the restore close = nil, want the queued error")
	}

	ep.Close()
	if sockErr := ep.SocketOptions().PeekErr(); sockErr != nil {
		t.Errorf("PeekErr after Close = %+v, want nil", sockErr)
	}
}

func TestSendBufferStateSnapshot(t *testing.T) {
	var ep Endpoint
	var snapshot TCPSndBufState
	// Neither the initial nor updated endpoint state contains this value.
	snapshot.AutoTuneSndBufDisabled.Store(2)

	// The socket option callback does not take sndQueueMu. Join only after
	// both accesses so that the wait group cannot serialize them.
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = ep.OnSetSendBufferSize(4096)
	})
	wg.Go(func() {
		ep.sndQueueInfo.sndQueueMu.Lock()
		ep.sndQueueInfo.CloneState(&snapshot)
		ep.sndQueueInfo.sndQueueMu.Unlock()
	})
	wg.Wait()

	ep.sndQueueInfo.sndQueueMu.Lock()
	sourceDisabled := ep.sndQueueInfo.AutoTuneSndBufDisabled.Load()
	ep.sndQueueInfo.sndQueueMu.Unlock()
	if sourceDisabled != 1 {
		t.Errorf("source AutoTuneSndBufDisabled = %d, want 1", sourceDisabled)
	}
	if got := snapshot.AutoTuneSndBufDisabled.Load(); got > 1 {
		t.Errorf("snapshot AutoTuneSndBufDisabled = %d, want 0 or 1", got)
	}
}

func queueListenerRSTs(t *testing.T, st *stack.Stack, p *processor, packets int, consumed func()) *Endpoint {
	t.Helper()
	ep := &Endpoint{stack: st}
	ep.segmentQueue.ep = ep
	ep.state.Store(uint32(StateListen))
	for range packets {
		s := newSegment()
		s.flags = header.TCPFlagRst
		s.pkt = stack.NewPacketBuffer(stack.PacketBufferOptions{OnRelease: consumed})
		queued := ep.enqueueSegment(s)
		s.DecRef()
		if !queued {
			t.Fatal("listener rejected an empty RST segment")
		}
	}
	p.epQ.enqueue(ep)
	return ep
}

func TestProcessorYieldsAfterReadyEndpoints(t *testing.T) {
	st := stack.New(stack.Options{})
	defer st.Destroy()
	var p processor
	var blockedPackets, readyPackets int
	blocked := queueListenerRSTs(t, st, &p, 1, func() { blockedPackets++ })
	queueListenerRSTs(t, st, &p, maxSegmentsPerWake+1, func() { readyPackets++ })

	func() {
		blocked.StopWork()
		defer blocked.ResumeWork()
		if !p.drainQueue() {
			t.Error("processor drained the queue while the first listener was locked")
		}
		if blockedPackets != 0 || readyPackets != maxSegmentsPerWake {
			t.Errorf("before yielding: processed %d blocked and %d ready packets, want 0 and %d", blockedPackets, readyPackets, maxSegmentsPerWake)
		}
	}()

	if p.drainQueue() || blockedPackets != 1 || readyPackets != maxSegmentsPerWake+1 {
		t.Errorf("after unlocking: processed %d blocked and %d ready packets, want 1 and %d with the queue drained", blockedPackets, readyPackets, maxSegmentsPerWake+1)
	}
}

func TestProcessorRetriesUnlockedEndpoint(t *testing.T) {
	st := stack.New(stack.Options{})
	defer st.Destroy()
	var p processor
	var processed int
	blocked := queueListenerRSTs(t, st, &p, 1, func() { processed++ })
	peerReady := make(chan struct{})
	resume := make(chan struct{})
	queueListenerRSTs(t, st, &p, 1, func() {
		close(peerReady)
		<-resume
	})

	done := make(chan bool, 1)
	func() {
		blocked.StopWork()
		defer blocked.ResumeWork()
		go func() { done <- p.drainQueue() }()
		select {
		case <-peerReady:
		case <-done:
			t.Fatal("processor returned before serving the ready peer")
		}
	}()
	close(resume)
	if yielded := <-done; yielded || processed != 1 {
		t.Errorf("after listener unlocked: yielded=%t, processed=%d, want false, 1", yielded, processed)
	}
}

func TestPassiveZeroMSSRetransmitDoesNotCount(t *testing.T) {
	const nicID tcpip.NICID = 1
	link := channel.New(1, 1500, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})
	local := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	newEP, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	ep := newEP.(*Endpoint)
	defer ep.Close()
	route, err := s.FindRoute(nicID, local, local, ipv4.ProtocolNumber, false /* multicastLoop */)
	if err != nil {
		t.Fatalf("FindRoute: %v", err)
	}
	ep.mu.Lock()
	ep.route = route
	h := ep.newPassiveHandshake(0, 0, header.TCPSynOptions{MSS: 0}, 0)
	h.sendSYNOpts.MSS = 0
	beforeStack := s.Stats().TCP.Retransmits.Value()
	beforeEndpoint := ep.stats.SendErrors.Retransmits.Value()
	err = h.retransmitHandlerLocked()
	ep.mu.Unlock()
	if err != nil {
		t.Fatalf("retransmitHandlerLocked: %v", err)
	}
	if got := s.Stats().TCP.Retransmits.Value() - beforeStack; got != 0 {
		t.Errorf("stack retransmits delta = %d, want 0 with zero MSS", got)
	}
	if got := ep.stats.SendErrors.Retransmits.Value() - beforeEndpoint; got != 0 {
		t.Errorf("endpoint retransmits delta = %d, want 0 with zero MSS", got)
	}
	if got := ep.stats.SegmentsSent.Value(); got != 0 {
		t.Errorf("SegmentsSent = %d, want 0 with zero MSS", got)
	}
	if pkt := link.Read(); pkt != nil {
		pkt.DecRef()
		t.Error("zero-MSS retransmit emitted a packet")
	}
}
