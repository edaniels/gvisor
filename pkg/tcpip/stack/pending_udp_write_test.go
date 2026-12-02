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
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func newPendingUDPWriteTestRoute(t testing.TB, mtu uint32) (*Stack, *Route, *packetsPendingLinkResolution) {
	t.Helper()
	proto := fwdTestNetworkProtocol{addrResolveDelay: time.Hour}
	_, _, _ = fwdTestNetFactory(t, &proto)
	s := proto.stack
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(mtu)
	s.mu.Unlock()
	route, err := s.FindRoute(0, tcpip.Address{}, tcpip.AddrFrom4([4]byte{3, 0, 0, 0}), fwdTestNetNumber, false /* multicastLoop */)
	if err != nil {
		s.Destroy()
		t.Fatalf("FindRoute: %v", err)
	}
	s.mu.Lock()
	queue := &s.nics[1].linkResQueue
	s.mu.Unlock()
	return s, route, queue
}

func pendingUDPWriteTestRetainedBytes(queue *packetsPendingLinkResolution) (int, int) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	entries := len(queue.mu.retainedBytes)
	total := 0
	for _, bytes := range queue.mu.retainedBytes {
		total = bytes
	}
	return entries, total
}

func newPendingUDPWriteTestAggregate(owner *restoreChargeEndpoint, payloadSize int, segmentSize uint16, charge int64, released *int) *PacketBuffer {
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, payloadSize), segmentSize, released)
	pkt.NetworkProtocolNumber = fwdTestNetNumber
	result := NewUDPWriteResultForEndpointStats(&owner.stats)
	result.WriteOwner = owner
	result.SendBufferCharge = charge
	pkt.GSOOptions.WriteResult = result
	pkt.GSOOptions.WriteResultPayloadShared = true
	return pkt
}

func TestPendingUDPWriteAggregatesExceedCloneMemoryBound(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 256)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	if err := queue.enqueue(route, aggregateA); err != nil {
		t.Fatalf("enqueue A: %v", err)
	}
	if err := queue.enqueue(route, aggregateB); err != nil {
		t.Fatalf("enqueue B: %v", err)
	}
	aggregateA.DecRef()
	aggregateB.DecRef()
	if releasedA != 1 || releasedB != 0 {
		t.Fatalf("releases after exceeding the bound = A %d, B %d, want 1, 0", releasedA, releasedB)
	}
	if entries, _ := pendingUDPWriteTestRetainedBytes(queue); entries != 1 {
		t.Errorf("pending queue entries = %d, want 1 after oldest aggregate eviction", entries)
	}
	queue.cancel()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingUDPWriteStandaloneCloneChargesRetainedParent(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregate)
	segment := segments[0]
	segment.NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(route, segment); err != nil {
		t.Fatalf("enqueue standalone segment: %v", err)
	}
	entries, got := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	want := int(aggregate.GSOOptions.WriteResult.SendBufferCharge) + 2*segment.MemSize() - int(segment.Data().Size())
	if got != want {
		t.Errorf("standalone pending charge = %d, want %d with retained parent overhead", got, want)
	}
	queue.cancel()
	aggregate.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
	if released != 1 {
		t.Errorf("aggregate release after queue cancellation = %d, want 1", released)
	}
}

func pendingUDPWritePayloadBasePtr(pkt *PacketBuffer) *byte {
	buf := pkt.buf.Clone()
	defer buf.Release()
	views := buf.AsViewList()
	offset := pkt.dataOffset()
	for view := views.Front(); view != nil; view = view.Next() {
		if offset >= view.Size() {
			offset -= view.Size()
			continue
		}
		return view.BasePtr()
	}
	return nil
}

func TestPendingUDPWriteForwardedStandaloneCloneChargesIndependentStorage(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregate)
	segment := segments[0]
	segment.NetworkProtocolNumber = fwdTestNetNumber
	forwarded := segment.DeepCopyForForwarding(64)
	if pendingUDPWritePayloadBasePtr(segment) != pendingUDPWritePayloadBasePtr(aggregate) {
		t.Fatal("standalone segment does not share aggregate payload backing")
	}
	if pendingUDPWritePayloadBasePtr(forwarded) == pendingUDPWritePayloadBasePtr(segment) {
		t.Fatal("forwarded packet shares standalone segment payload backing")
	}
	if err := queue.enqueue(route, forwarded); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	queue.mu.Lock()
	var ch <-chan struct{}
	for ch = range queue.mu.packets {
	}
	pending := queue.mu.packets[ch][0].pkt
	got := queue.mu.retainedBytes[ch]
	charge := forwarded.GSOOptions.WriteResult.SendBufferCharge
	segmentNonPayloadMemSize := segment.MemSize() - int(segment.Data().Size())
	forwardedMemSize := forwarded.MemSize()
	pendingMemSize := pending.MemSize()
	forwardedPendingShared := pendingUDPWritePayloadBasePtr(forwarded) == pendingUDPWritePayloadBasePtr(pending)
	segmentPendingShared := pendingUDPWritePayloadBasePtr(segment) == pendingUDPWritePayloadBasePtr(pending)
	queue.mu.Unlock()
	if forwardedPendingShared || segmentPendingShared {
		t.Fatal("pending deep clone shares payload backing with an independently charged parent")
	}
	aggregate.DecRef()
	forwarded.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
	if released != 0 {
		t.Fatalf("aggregate released while queue retains its forwarding chain = %d, want 0", released)
	}
	want := int(charge) + segmentNonPayloadMemSize + forwardedMemSize + pendingMemSize
	if got != want {
		t.Errorf("retained bytes = %d, want %d with independent forwarding storage, deficit = %d", got, want, want-got)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("aggregate release after queue cancellation = %d, want 1", released)
	}
}

func TestPendingUDPWriteMultiHopForwardingChargesAllCopies(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	const writes = 3
	released := make([]int, writes)
	chargePerWrite := 0
	for i := 0; i < writes; i++ {
		aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released[i])
		first := aggregate.DeepCopyForForwarding(64)
		second := first.DeepCopyForForwarding(64)
		if !IsUDPGSO(second) {
			t.Fatal("second forwarding copy lost UDP GSO metadata")
		}
		chargePerWrite = int(second.GSOOptions.WriteResult.SendBufferCharge) + first.MemSize() + 2*second.MemSize() - int(second.Data().Size())
		if err := queue.enqueue(route, second); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
		aggregate.DecRef()
		first.DecRef()
		second.DecRef()
	}
	if released[0] != 1 || released[1] != 0 || released[2] != 0 {
		t.Errorf("releases after byte-bound eviction = %v, want [1 0 0]", released)
	}
	entries, got := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	if want := 2 * chargePerWrite; got != want {
		t.Errorf("retained bytes after eviction = %d, want %d for two complete multi-hop chains", got, want)
	}
	queue.cancel()
	for i, got := range released {
		if got != 1 {
			t.Errorf("aggregate %d release after cancellation = %d, want 1", i, got)
		}
	}
}

func TestPendingUDPWriteNestedCloneChargesAllParents(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	first := CloneForUDPWrite(aggregate)
	if err := queue.enqueue(route, first); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	queue.mu.Lock()
	var ch <-chan struct{}
	for ch = range queue.mu.packets {
	}
	pending := queue.mu.packets[ch][0].pkt
	got := queue.mu.retainedBytes[ch]
	queue.mu.Unlock()
	want := int(aggregate.GSOOptions.WriteResult.SendBufferCharge) + first.MemSize() - int(first.Data().Size()) + pending.MemSize() - int(pending.Data().Size())
	if got != want {
		t.Errorf("nested pending clone charge = %d, want %d with both parent overheads", got, want)
	}
	aggregate.DecRef()
	first.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released while nested pending clones retain it = %d, want 0", released)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("aggregate release after queue cancellation = %d, want 1", released)
	}
}

func TestPendingUDPWriteSharedPayloadChargedOnce(t *testing.T) {
	for _, test := range []struct {
		name    string
		reverse bool
	}{
		{name: "forward"},
		{name: "reverse", reverse: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
			defer s.Destroy()
			defer route.Release()
			const aggregateCount = 4
			aggregates := make([]*PacketBuffer, aggregateCount)
			released := make([]int, aggregateCount)
			for i := range aggregates {
				aggregates[i] = newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 500, 60000, &released[i])
			}
			nonPayloadMemSize := aggregates[0].MemSize() - int(aggregates[0].Data().Size())
			for i := 0; i < aggregateCount; i++ {
				index := i
				if test.reverse {
					index = aggregateCount - 1 - i
				}
				if err := queue.enqueue(route, aggregates[index]); err != nil {
					t.Fatalf("enqueue aggregate %d: %v", index, err)
				}
				aggregates[index].DecRef()
			}
			for i, got := range released {
				if got != 0 {
					t.Errorf("aggregate %d releases after insertion = %d, want 0", i, got)
				}
			}
			entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
			if entries != 1 {
				t.Fatalf("retained-byte entries = %d, want 1", entries)
			}
			if want := aggregateCount * (60000 + nonPayloadMemSize); bytes != want {
				t.Errorf("retained bytes = %d, want %d with shared payload charged once", bytes, want)
			}
			queue.cancel()
			for i, got := range released {
				if got != 1 {
					t.Errorf("aggregate %d releases after cancellation = %d, want 1", i, got)
				}
			}
		})
	}
}

func TestPendingUDPWriteDeepForwardingCopyChargesIndependentPayload(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	forwarded := aggregate.DeepCopyForForwarding(64)
	if !IsUDPGSO(forwarded) {
		t.Fatal("deep forwarding copy lost UDP GSO metadata")
	}
	if packetDataBasePtr(forwarded) == packetDataBasePtr(aggregate) {
		t.Fatal("deep forwarding copy shares aggregate payload backing")
	}
	if err := queue.enqueue(route, forwarded); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	aggregate.DecRef()
	forwarded.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with queued forwarding copy = %d, want 0", released)
	}
	queue.mu.Lock()
	var ch <-chan struct{}
	for ch = range queue.mu.packets {
	}
	pending := queue.mu.packets[ch][0].pkt
	got := queue.mu.retainedBytes[ch]
	queue.mu.Unlock()
	charge := forwarded.GSOOptions.WriteResult.SendBufferCharge
	want := int(charge) + forwarded.MemSize() + pending.MemSize() - int(pending.Data().Size())
	if got != want {
		t.Errorf("deep forwarding retained bytes = %d, want %d with independent payload charged; omitted = %d", got, want, want-got)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("aggregate releases after cancellation = %d, want 1", released)
	}
}

func TestQueueRetainedBytesLockedRebuildsRestoredCloneCharges(t *testing.T) {
	released := 0
	original := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	clone := original.Clone()
	result := NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.SendBufferCharge = 60000
	original.GSOOptions.WriteResult = result
	clone.GSOOptions.WriteResult = result
	if packetDataBasePtr(original) != packetDataBasePtr(clone) {
		t.Fatal("live clone does not share aggregate payload backing")
	}
	packets := []*PacketBuffer{original, clone}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &packets); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored []*PacketBuffer
	if _, err := state.Load(context.Background(), &saved, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if len(restored) != 2 {
		t.Fatalf("restored packet count = %d, want 2", len(restored))
	}
	if packetDataBasePtr(restored[0]) == packetDataBasePtr(restored[1]) {
		t.Fatal("restored clones unexpectedly share payload backing")
	}
	if restored[0].GSOOptions.WriteResult != restored[1].GSOOptions.WriteResult {
		t.Fatal("restored clones do not share write result")
	}
	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	pending := []pendingPacket{{pkt: restored[0]}, {pkt: restored[1]}}
	queue.mu.Lock()
	queue.mu.packets[ch] = pending
	got := queue.queueRetainedBytesLocked(ch, pending)
	queue.mu.Unlock()
	restoredResult := restored[0].GSOOptions.WriteResult
	want := int(restoredResult.SendBufferCharge) + restored[0].MemSize() - int(restored[0].Data().Size()) + restored[1].MemSize()
	if got != want {
		t.Errorf("restored retained bytes = %d, want %d with independent restored payload charged; omitted = %d", got, want, want-got)
	}
	s := New(Options{})
	defer s.Destroy()
	charge := &restoredUDPWriteCharge{release: func() { released++ }}
	charge.remaining.Store(int64(len(pending)))
	restoreState := &udpWriteRestoreState{charges: map[*UDPWriteResult]*restoredUDPWriteCharge{restoredResult: charge}}
	s.restoreUDPWriteResults(pending, restoreState)
	queue.cancel()
	if released != 1 {
		t.Errorf("restored aggregate releases after cancellation = %d, want 1", released)
	}
	original.DecRef()
	clone.DecRef()
}

func TestPendingUDPWriteChargeEvictionOrder(t *testing.T) {
	for _, test := range []struct {
		name          string
		reverse       bool
		wantAReleased int
		wantBReleased int
	}{
		{name: "A then B", wantAReleased: 1, wantBReleased: 0},
		{name: "B then A", reverse: true, wantAReleased: 0, wantBReleased: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, route, queue := newPendingUDPWriteTestRoute(t, 256)
			defer s.Destroy()
			defer route.Release()
			releasedA := 0
			releasedB := 0
			aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
			aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
			first, second := aggregateA, aggregateB
			if test.reverse {
				first, second = aggregateB, aggregateA
			}
			if err := queue.enqueue(route, first); err != nil {
				t.Fatalf("enqueue first: %v", err)
			}
			if err := queue.enqueue(route, second); err != nil {
				t.Fatalf("enqueue second: %v", err)
			}
			aggregateA.DecRef()
			aggregateB.DecRef()
			if releasedA != test.wantAReleased || releasedB != test.wantBReleased {
				t.Errorf("releases after eviction = A %d, B %d, want A %d, B %d", releasedA, releasedB, test.wantAReleased, test.wantBReleased)
			}
			entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
			if entries != 1 {
				t.Fatalf("retained-byte entries = %d, want 1", entries)
			}
			if want := 60000 + second.MemSize() - int(second.Data().Size()); bytes != want {
				t.Errorf("retained bytes = %d, want %d", bytes, want)
			}
			queue.cancel()
			if releasedA != 1 || releasedB != 1 {
				t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
			}
		})
	}
}

func TestPendingUDPWriteChargesOncePerAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 256)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregateA)
	for _, segment := range segments {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue fragment: %v", err)
		}
		segment.DecRef()
	}
	if err := queue.enqueue(route, aggregateB); err != nil {
		t.Fatalf("enqueue B: %v", err)
	}
	aggregateA.DecRef()
	aggregateB.DecRef()
	if releasedA != 1 || releasedB != 0 {
		t.Errorf("releases with one charge per aggregate = A %d, B %d, want A 1 and B 0", releasedA, releasedB)
	}
	wantRetained := aggregateB.MemSize() - int(aggregateB.Data().Size()) + 60000
	entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	if bytes != wantRetained {
		t.Errorf("retained bytes = %d, want %d", bytes, wantRetained)
	}
	queue.cancel()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingUDPWriteNewestOverBoundAggregateRetained(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 128)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 100, 60000, &released)
	if err := queue.enqueue(route, aggregate); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	aggregate.DecRef()
	if released != 0 {
		t.Fatalf("newest over-bound aggregate released = %d, want 0", released)
	}
	entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	if bytes < 60000 {
		t.Errorf("retained bytes = %d, want at least 60000", bytes)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("release after cancellation = %d, want 1", released)
	}
}

func TestQueueRetainedBytesLockedRebuildsDistinctWriteCharges(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 512)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregateA)
	segments[0].NetworkProtocolNumber = fwdTestNetNumber
	segments[1].NetworkProtocolNumber = fwdTestNetNumber
	packets := []pendingPacket{{pkt: CloneForUDPWrite(segments[0])}, {pkt: CloneForUDPWrite(segments[1])}, {pkt: CloneForUDPWrite(aggregateB)}}
	ch := make(chan struct{})
	wantRetained := aggregateB.MemSize() - int(aggregateB.Data().Size()) + 120000 + segments[0].MemSize() + segments[1].MemSize()
	queue.mu.Lock()
	queue.mu.packets[ch] = packets
	got := queue.queueRetainedBytesLocked(ch, packets)
	queue.mu.Unlock()
	if got != wantRetained {
		t.Errorf("rebuilt retained bytes = %d, want %d", got, wantRetained)
	}
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
}

func TestQueueRetainedBytesLockedRebuildsForwardedCloneWithoutParent(t *testing.T) {
	released := 0
	original := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	defer original.DecRef()
	result := NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.SendBufferCharge = int64(original.ReservedHeaderBytes()) + int64(original.Data().Size())
	original.GSOOptions.WriteResult = result
	original.GSOOptions.WriteResultPayloadShared = true
	forwarded := original.DeepCopyForForwarding(64)
	defer forwarded.DecRef()

	packets := []*PacketBuffer{forwarded}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &packets); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored []*PacketBuffer
	if _, err := state.Load(context.Background(), &saved, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if len(restored) != 1 {
		for _, pkt := range restored {
			pkt.DecRef()
		}
		t.Fatalf("restored packet count = %d, want 1", len(restored))
	}
	restoredResult := restored[0].GSOOptions.WriteResult
	if restoredResult == nil {
		restored[0].DecRef()
		t.Fatal("restored forwarding copy lost its write result")
	}
	if !restored[0].NetworkPacketInfo.IsForwardedPacket {
		restored[0].DecRef()
		t.Fatal("restored forwarding copy lost its forwarding marker")
	}

	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	pending := []pendingPacket{{pkt: restored[0]}}
	queue.mu.Lock()
	queue.mu.packets[ch] = pending
	got := queue.queueRetainedBytesLocked(ch, pending)
	queue.mu.Unlock()
	want := int(restoredResult.SendBufferCharge) + restored[0].MemSize()
	if got != want {
		t.Errorf("restored forwarded retained bytes = %d, want %d with no former parent copy, overcharged = %d", got, want, got-want)
	}
	queue.cancel()
}

func TestPendingUDPWriteFailuresReportOncePerWrite(t *testing.T) {
	for _, test := range []struct {
		name     string
		ordinary bool
		merged   bool
		want     uint64
	}{
		{name: "ordinary", ordinary: true, want: 2},
		{name: "single owner", want: 1},
		{name: "merged owners", merged: true, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
			defer s.Destroy()
			defer route.Release()
			released := 0
			aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 2000, 1000, 2000, &released)
			if test.ordinary {
				aggregate.GSOOptions.WriteResult = nil
			}
			if test.merged {
				aggregate.GSOOptions.AdditionalWriteResults = []*UDPWriteResult{NewUDPWriteResult()}
			}
			pending := []pendingPacket{
				{pkt: CloneForUDPWrite(aggregate)},
				{pkt: CloneForUDPWrite(aggregate)},
			}
			before := s.Stats().IP.OutgoingPacketErrors.Value()
			queue.dequeuePackets(pending, "", &tcpip.ErrAborted{})
			if got := s.Stats().IP.OutgoingPacketErrors.Value() - before; got != test.want {
				t.Errorf("outgoing errors = %d, want %d", got, test.want)
			}
			aggregate.DecRef()
			if released != 1 {
				t.Errorf("aggregate releases = %d, want 1", released)
			}
		})
	}
}

func BenchmarkPendingUDPWriteEnqueueDistinct256(b *testing.B) {
	for _, test := range []struct {
		name    string
		charged bool
	}{
		{name: "ordinary", charged: false},
		{name: "gso", charged: true},
	} {
		b.Run(test.name, func(b *testing.B) {
			s, route, queue := newPendingUDPWriteTestRoute(b, 1500)
			defer s.Destroy()
			defer route.Release()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := 0; j < maxPendingPacketsPerResolution; j++ {
					released := 0
					pkt := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1200, 300, 1, &released)
					if !test.charged {
						pkt.GSOOptions.WriteResult = nil
					}
					if err := queue.enqueue(route, pkt); err != nil {
						b.Fatalf("enqueue %d: %v", j, err)
					}
					pkt.DecRef()
				}
				queue.cancel()
			}
		})
	}
}

func TestMergedUDPWriteResultsChargeAllOwners(t *testing.T) {
	first := NewPacketBuffer(PacketBufferOptions{})
	second := NewPacketBuffer(PacketBufferOptions{})
	first.GSOOptions.WriteResult = &UDPWriteResult{SendBufferCharge: 1000}
	second.GSOOptions.WriteResult = &UDPWriteResult{SendBufferCharge: 2000}
	first.GSOOptions.WriteResultPendingClone = true
	second.GSOOptions.WriteResultPendingClone = true
	MergeFragment(first, second)
	second.DecRef()

	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	packets := []pendingPacket{{pkt: first}}
	queue.mu.Lock()
	got := queue.queueRetainedBytesLocked(ch, packets)
	queue.mu.Unlock()
	want := first.MemSize() + 3000
	if got != want {
		t.Errorf("merged queue charge = %d, want both owners %d", got, want)
	}
	queue.cancel()
}

func TestMergedUDPWriteRetainedParentCharges(t *testing.T) {
	first := NewPacketBuffer(PacketBufferOptions{})
	second := NewPacketBuffer(PacketBufferOptions{})
	result := &UDPWriteResult{SendBufferCharge: 1000}
	first.GSOOptions.WriteResult = result
	second.GSOOptions.WriteResult = result
	first.GSOOptions.WriteResultPendingClone = true
	second.GSOOptions.WriteResultPendingClone = true
	first.GSOOptions.WriteResultRetainedParentMemSize = 100
	second.GSOOptions.WriteResultRetainedParentMemSize = 200
	MergeFragment(first, second)
	second.DecRef()

	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	packets := []pendingPacket{{pkt: first}}
	queue.mu.Lock()
	got := queue.queueRetainedBytesLocked(ch, packets)
	queue.mu.Unlock()
	want := first.MemSize() + 1000 + 300
	if got != want {
		t.Errorf("merged queue charge = %d, want all retained parents %d", got, want)
	}
	queue.cancel()
}

func TestMergedUDPWriteCloneRetainsLaterOwnerWithNilFirstResult(t *testing.T) {
	released := 0
	first := NewPacketBuffer(PacketBufferOptions{})
	second := NewPacketBuffer(PacketBufferOptions{
		OnRelease: func() {
			released++
		},
	})
	second.GSOOptions.WriteResult = &UDPWriteResult{SendBufferCharge: 1000}
	MergeFragment(first, second)
	second.DecRef()
	clone := CloneForUDPWrite(first)

	first.DecRef()
	if released != 0 {
		t.Errorf("later owner released with clone still live = %d, want 0", released)
	}
	clone.DecRef()
	if released != 1 {
		t.Errorf("later owner release after clone release = %d, want 1", released)
	}
}

func TestRestoreMergedUDPWriteResultsReleasesAllOwners(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	firstOwner := &restoreChargeEndpoint{}
	secondOwner := &restoreChargeEndpoint{}
	firstResult := NewUDPWriteResultForEndpointStats(&firstOwner.stats)
	firstResult.WriteOwner = firstOwner
	firstResult.SendBufferCharge = 1000
	secondResult := NewUDPWriteResultForEndpointStats(&secondOwner.stats)
	secondResult.WriteOwner = secondOwner
	secondResult.SendBufferCharge = 2000
	first := NewPacketBuffer(PacketBufferOptions{})
	first.GSOOptions.WriteResult = firstResult
	second := NewPacketBuffer(PacketBufferOptions{})
	second.GSOOptions.WriteResult = secondResult
	MergeFragment(first, second)
	second.DecRef()

	pending := [][]pendingPacket{{{pkt: first}}}
	restoreState := newUDPWriteRestoreState(pending)
	s.restoreUDPWriteResults(pending[0], restoreState)
	if len(firstOwner.charges) != 1 || firstOwner.charges[0] != 1000 {
		t.Errorf("first restored charges = %v, want [1000]", firstOwner.charges)
	}
	if len(secondOwner.charges) != 1 || secondOwner.charges[0] != 2000 {
		t.Errorf("second restored charges = %v, want [2000]", secondOwner.charges)
	}
	first.DecRef()
	if firstOwner.releases != 1 || secondOwner.releases != 1 {
		t.Errorf("releases after merged packet release = first %d, second %d, want 1 each", firstOwner.releases, secondOwner.releases)
	}
}

func TestUDPWriteResultMetadataDoesNotGrow(t *testing.T) {
	const (
		fanout = 8
		hops   = 5
	)
	pkt := NewPacketBuffer(PacketBufferOptions{})
	pkt.GSOOptions.WriteResult = NewUDPWriteResult()
	for hop := 1; hop <= hops; hop++ {
		out := CloneForUDPWrite(pkt)
		for i := 1; i < fanout; i++ {
			frag := CloneForUDPWrite(pkt)
			MergeFragment(out, frag)
			frag.DecRef()
		}
		pkt.DecRef()
		pkt = out
		if got := 1 + len(pkt.GSOOptions.AdditionalWriteResults); got != 1 {
			t.Fatalf("hop %d: write-result pointers = %d, want 1", hop, got)
		}
	}
	pkt.DecRef()
}
