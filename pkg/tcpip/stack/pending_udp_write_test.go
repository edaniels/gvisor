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
	"testing"
	"time"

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
	return pkt
}

func TestPendingUDPWriteAggregatesExceedCloneMemoryBound(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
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
	if releasedA != 0 || releasedB != 0 {
		t.Fatalf("producer releases = A %d, B %d, want both 0", releasedA, releasedB)
	}
	queue.cancel()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
	}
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
			if want := 60000 + second.MemSize(); bytes != want {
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
	s, route, queue := newPendingUDPWriteTestRoute(t, 512)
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
	wantRetained := aggregateB.MemSize() + 60000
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
	wantRetained := aggregateB.MemSize() + 120000 + segments[0].MemSize() + segments[1].MemSize()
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
