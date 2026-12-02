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
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func makeUDPGSOTestPacket(netProto tcpip.NetworkProtocolNumber, payload []byte, segmentSize uint16, released *int) *PacketBuffer {
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MaximumHeaderSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(payload),
		Mark:               1234,
		OnRelease: func() {
			(*released)++
		},
	})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.NetworkProtocolNumber = netProto
	udp := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	udp.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	switch netProto {
	case header.IPv4ProtocolNumber:
		ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
			DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	case header.IPv6ProtocolNumber:
		ip := header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize))
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(header.UDPMinimumSize + len(payload)),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			DstAddr:           tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}),
		})
	default:
		panic("unsupported test network protocol")
	}
	pkt.GSOOptions = GSO{Type: GSOGvisor, MSS: segmentSize, WriteResultPayloadShared: true}
	return pkt
}

func TestSegmentUDPGSO(t *testing.T) {
	payload := make([]byte, 250)
	for i := range payload {
		payload[i] = byte(i)
	}
	for _, netProto := range []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber} {
		t.Run(fmt.Sprintf("protocol-%d", netProto), func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(netProto, payload, 100, &released)
			segments := SegmentUDPGSO(pkt)
			if got, want := len(segments), 3; got != want {
				t.Fatalf("len(segments) = %d, want %d", got, want)
			}
			pkt.DecRef()
			if released != 0 {
				t.Fatal("aggregate released before its segments")
			}
			offset := 0
			for i, segment := range segments {
				wantSize := 100
				if i == 2 {
					wantSize = 50
				}
				if got := segment.Data().Size(); got != wantSize {
					t.Errorf("segment %d payload size = %d, want %d", i, got, wantSize)
				}
				if got := segment.Data().AsRange().ToSlice(); !bytes.Equal(got, payload[offset:offset+wantSize]) {
					t.Errorf("segment %d payload differs from the aggregate", i)
				}
				offset += wantSize
				udp := header.UDP(segment.TransportHeader().Slice())
				if got, want := udp.Length(), uint16(header.UDPMinimumSize+wantSize); got != want {
					t.Errorf("segment %d UDP length = %d, want %d", i, got, want)
				}
				if !udp.IsChecksumValid(pkt.Network().SourceAddress(), pkt.Network().DestinationAddress(), segment.Data().Checksum()) {
					t.Errorf("segment %d has an invalid checksum", i)
				}
				if segment.GSOOptions.Type != GSONone {
					t.Errorf("segment %d GSO type = %v, want GSONone", i, segment.GSOOptions.Type)
				}
				if segment.Mark != pkt.Mark {
					t.Errorf("segment %d mark = %d, want %d", i, segment.Mark, pkt.Mark)
				}
				switch netProto {
				case header.IPv4ProtocolNumber:
					ip := header.IPv4(segment.NetworkHeader().Slice())
					if got, want := ip.TotalLength(), uint16(header.IPv4MinimumSize+header.UDPMinimumSize+wantSize); got != want {
						t.Errorf("segment %d IP length = %d, want %d", i, got, want)
					}
				case header.IPv6ProtocolNumber:
					ip := header.IPv6(segment.NetworkHeader().Slice())
					if got, want := ip.PayloadLength(), uint16(header.UDPMinimumSize+wantSize); got != want {
						t.Errorf("segment %d IP payload length = %d, want %d", i, got, want)
					}
				}
				segment.DecRef()
				if i != len(segments)-1 && released != 0 {
					t.Fatalf("aggregate released after segment %d", i)
				}
			}
			if released != 1 {
				t.Errorf("aggregate release count = %d, want 1", released)
			}
		})
	}
}

func TestUDPWriteResultReportsOutgoingErrorOnce(t *testing.T) {
	result := NewUDPWriteResult()
	calls := 0
	increment := func() { calls++ }
	result.ReportOutgoingPacketError(increment)
	result.ReportOutgoingPacketError(increment)
	if calls != 1 {
		t.Errorf("outgoing error reports = %d, want 1", calls)
	}
}

func TestWriteUDPSegmentsReturnsFirstDistinctError(t *testing.T) {
	released := 0
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 250), 100, &released)
	calls := 0
	err := WriteUDPSegments(pkt, func(*PacketBuffer) tcpip.Error {
		calls++
		switch calls {
		case 1:
			return &tcpip.ErrNoBufferSpace{}
		case 2:
			return &tcpip.ErrClosedForSend{}
		default:
			return nil
		}
	})
	if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
		t.Errorf("WriteUDPSegments error = %T, want first error ErrNoBufferSpace", err)
	}
	if calls != 3 {
		t.Errorf("WriteUDPSegments attempts = %d, want 3", calls)
	}
	pkt.DecRef()
	if released != 1 {
		t.Errorf("aggregate release count = %d, want 1", released)
	}
}

func TestWriteUDPSegmentsAttemptsAfterError(t *testing.T) {
	for _, netProto := range []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber} {
		t.Run(fmt.Sprintf("protocol-%d", netProto), func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(netProto, make([]byte, 250), 100, &released)
			calls := 0
			err := WriteUDPSegments(pkt, func(*PacketBuffer) tcpip.Error {
				calls++
				if calls == 1 {
					return &tcpip.ErrNoBufferSpace{}
				}
				return nil
			})
			if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
				t.Errorf("WriteUDPSegments error = %T, want ErrNoBufferSpace", err)
			}
			if calls != 3 {
				t.Errorf("WriteUDPSegments attempts = %d, want 3 after transient first-segment failure", calls)
			}
			pkt.DecRef()
			if released != 1 {
				t.Errorf("aggregate release count = %d, want 1", released)
			}
		})
	}
}

func packetBufferBackingCapacity(pkt *PacketBuffer) int {
	capacity := 0
	views := pkt.buf.AsViewList()
	for v := views.Front(); v != nil; v = v.Next() {
		capacity += v.Capacity()
	}
	return capacity
}

func deepClonePacketBufferForTest(pkt *PacketBuffer) *PacketBuffer {
	newPkt := pkt.Clone()
	newPkt.buf.Release()
	newPkt.buf = pkt.buf.DeepClone()
	return newPkt
}

func TestUDPDataExceedsMTU(t *testing.T) {
	for _, test := range []struct {
		name        string
		segmentSize uint16
		networkMTU  uint32
		ordinary    bool
		want        bool
	}{
		{name: "aggregate exact fit", segmentSize: 100, networkMTU: 108},
		{name: "aggregate one byte over", segmentSize: 100, networkMTU: 107, want: true},
		{name: "short aggregate uses write size", segmentSize: 300, networkMTU: 208},
		{name: "ordinary exact fit", ordinary: true, networkMTU: 208},
		{name: "ordinary one byte over", ordinary: true, networkMTU: 207, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), test.segmentSize, &released)
			defer pkt.DecRef()
			if test.ordinary {
				pkt.GSOOptions.Type = GSONone
			}
			if got := UDPDataExceedsMTU(pkt, test.networkMTU); got != test.want {
				t.Errorf("UDPDataExceedsMTU(%d) = %t, want %t", test.networkMTU, got, test.want)
			}
		})
	}
}

func TestUDPAnySegmentFitsMTU(t *testing.T) {
	for _, test := range []struct {
		name       string
		payload    int
		segment    uint16
		networkMTU uint32
		want       bool
	}{
		{name: "all segments fit", payload: 1400, segment: 1400, networkMTU: 1408, want: true},
		{name: "fitting tail", payload: 1401, segment: 1400, networkMTU: 1200, want: true},
		{name: "exact fitting tail", payload: 1401, segment: 1400, networkMTU: 9, want: true},
		{name: "no fitting full segment", payload: 2800, segment: 1400, networkMTU: 1200},
		{name: "tail below transport header", payload: 1401, segment: 1400, networkMTU: 8},
		{name: "ordinary packet", payload: 1401, networkMTU: 1409, want: true},
		{name: "ordinary packet oversized", payload: 1401, networkMTU: 1408},
	} {
		t.Run(test.name, func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(header.IPv6ProtocolNumber, make([]byte, test.payload), test.segment, &released)
			defer pkt.DecRef()
			if test.segment == 0 {
				pkt.GSOOptions.Type = GSONone
			}
			if got := UDPAnySegmentFitsMTU(pkt, test.networkMTU); got != test.want {
				t.Errorf("UDPAnySegmentFitsMTU() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestSegmentUDPGSOReceiveCloneStorage(t *testing.T) {
	released := 0
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 65024), 512, &released)
	segments := SegmentUDPGSO(pkt)
	if got, want := len(segments), 127; got != want {
		t.Fatalf("len(segments) = %d, want %d", got, want)
	}
	shared := segments[0].Clone()
	independent := deepClonePacketBufferForTest(segments[0])
	pkt.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
	if released != 1 {
		t.Errorf("aggregate release count = %d, want 1", released)
	}
	wantMemSize := 580 + PacketBufferStructSize
	if got := shared.MemSize(); got != wantMemSize {
		t.Errorf("shared MemSize = %d, want %d", got, wantMemSize)
	}
	if got := independent.MemSize(); got != wantMemSize {
		t.Errorf("independent MemSize = %d, want %d", got, wantMemSize)
	}
	if got := packetBufferBackingCapacity(shared); got != 65664 {
		t.Errorf("shared backing capacity = %d, want 65664", got)
	}
	if got := packetBufferBackingCapacity(independent); got != 1024 {
		t.Errorf("independent backing capacity = %d, want 1024", got)
	}
	if !bytes.Equal(shared.Data().AsRange().ToSlice(), independent.Data().AsRange().ToSlice()) {
		t.Error("independent payload differs from shared payload")
	}
	t.Logf("shared backing = %d, independent backing = %d, MemSize = %d", packetBufferBackingCapacity(shared), packetBufferBackingCapacity(independent), shared.MemSize())
	shared.DecRef()
	independent.DecRef()
}

func TestCloneForUDPWriteRetainsAggregate(t *testing.T) {
	released := 0
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 65024), 512, &released)
	pkt.GSOOptions.WriteResult = NewUDPWriteResult()
	clone := CloneForUDPWrite(pkt)
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("aggregate release count with clone = %d, want 0", released)
	}
	if got := packetBufferBackingCapacity(clone); got != 65664 {
		t.Errorf("clone backing capacity = %d, want shared 65664", got)
	}
	clone.DecRef()
	if released != 1 {
		t.Errorf("aggregate release count after clone release = %d, want 1", released)
	}
}

func TestSegmentUDPGSOPreservesAdditionalWriteResults(t *testing.T) {
	released := 0
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 2000), 512, &released)
	additional := []*UDPWriteResult{
		NewUDPWriteResult(),
		NewUDPWriteResult(),
		NewUDPWriteResult(),
		NewUDPWriteResult(),
	}
	pkt.GSOOptions.AdditionalWriteResults = additional
	segments := SegmentUDPGSO(pkt)
	if len(segments) != len(additional) {
		t.Fatalf("segments = %d, want %d", len(segments), len(additional))
	}
	for i, segment := range segments {
		results := segment.GSOOptions.AdditionalWriteResults
		if len(results) != len(additional) {
			t.Errorf("segment %d additional results = %v, want every owner", i, results)
			continue
		}
		for j, result := range results {
			if result != additional[j] {
				t.Errorf("segment %d result %d does not match its owner", i, j)
			}
		}
		if &results[0] != &additional[0] {
			t.Errorf("segment %d allocated a new additional-result list", i)
		}
	}
	pkt.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
	if released != 1 {
		t.Errorf("aggregate release count = %d, want 1", released)
	}
}

func TestCloneForUDPWriteTerminalDetachesAggregate(t *testing.T) {
	released := 0
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 65024), 512, &released)
	result := NewUDPWriteResult()
	pkt.GSOOptions.WriteResult = result
	pkt.GSOOptions.AdditionalWriteResults = []*UDPWriteResult{NewUDPWriteResult(), NewUDPWriteResult()}
	clone := CloneForUDPWriteTerminal(pkt)
	if clone.GSOOptions.WriteResult != nil || len(clone.GSOOptions.AdditionalWriteResults) != 0 {
		t.Fatal("terminal clone retained UDP write accounting")
	}
	pkt.DecRef()
	if released != 1 {
		t.Fatalf("aggregate release count after terminal handoff = %d, want 1", released)
	}
	if got := packetBufferBackingCapacity(clone); got != 65536 {
		t.Errorf("terminal clone backing capacity = %d, want independent 65536", got)
	}
	if got := clone.Data().Size(); got != 65024 {
		t.Errorf("terminal clone data size = %d, want 65024", got)
	}
	clone.DecRef()
	if released != 1 {
		t.Errorf("aggregate release count after terminal clone release = %d, want 1", released)
	}
}

func TestCloneToInboundOrdinaryPacket(t *testing.T) {
	released := 0
	payload := bytes.Repeat([]byte{0xab}, 1200)
	pkt := NewPacketBuffer(PacketBufferOptions{
		Payload: buffer.MakeWithData(payload),
		OnRelease: func() {
			released++
		},
	})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	clone := pkt.CloneToInbound()
	defer clone.DecRef()
	if clone.GSOOptions.WriteResult != nil {
		t.Fatal("ordinary inbound clone has a UDP write result")
	}
	if got := clone.Data().AsRange().ToSlice(); !bytes.Equal(got, payload) {
		t.Error("ordinary inbound clone payload differs")
	}
	pkt.DecRef()
	if released != 1 {
		t.Errorf("ordinary packet release count = %d, want 1", released)
	}
}

func TestDependentUDPWriteCopiesRetainAggregate(t *testing.T) {
	for _, test := range []struct {
		name  string
		clone func(*PacketBuffer) *PacketBuffer
	}{
		{name: "clone for UDP write", clone: CloneForUDPWrite},
		{name: "deep copy for forwarding", clone: func(pkt *PacketBuffer) *PacketBuffer {
			return pkt.DeepCopyForForwarding(0)
		}},
		{name: "clone to inbound", clone: (*PacketBuffer).CloneToInbound},
	} {
		t.Run(test.name, func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 65024), 512, &released)
			pkt.GSOOptions.WriteResult = NewUDPWriteResult()
			segments := SegmentUDPGSO(pkt)
			clone := test.clone(segments[0])
			pkt.DecRef()
			for _, segment := range segments {
				segment.DecRef()
			}
			if released != 0 {
				t.Fatalf("aggregate release count with dependent copy = %d, want 0", released)
			}
			if got := packetBufferBackingCapacity(clone); got != 1024 {
				t.Errorf("dependent copy backing capacity = %d, want independent 1024", got)
			}
			clone.DecRef()
			if released != 1 {
				t.Errorf("aggregate release count after dependent copy release = %d, want 1", released)
			}
		})
	}
}

func TestValidateUDPWriteResultsForSave(t *testing.T) {
	owner := &restoreChargeEndpoint{}
	validResult := NewUDPWriteResultForEndpointStats(&owner.stats)
	validResult.WriteOwner = owner
	for _, test := range []struct {
		name                   string
		writeResult            *UDPWriteResult
		additionalWriteResults []*UDPWriteResult
		wantErr                bool
	}{
		{name: "no write result"},
		{name: "originating endpoint and owner", writeResult: validResult},
		{name: "originating endpoint stats without owner", writeResult: NewUDPWriteResultForEndpointStats(&owner.stats), wantErr: true},
		{name: "incomplete without endpoint stats", writeResult: NewUDPWriteResult(), wantErr: true},
		{name: "owner without endpoint stats", writeResult: func() *UDPWriteResult {
			result := NewUDPWriteResult()
			result.WriteOwner = owner
			return result
		}(), wantErr: true},
		{name: "invalid additional result", writeResult: validResult, additionalWriteResults: []*UDPWriteResult{NewUDPWriteResult()}, wantErr: true},
		{name: "valid additional result", writeResult: validResult, additionalWriteResults: []*UDPWriteResult{func() *UDPWriteResult {
			result := NewUDPWriteResultForEndpointStats(&owner.stats)
			result.WriteOwner = owner
			return result
		}()}},
	} {
		t.Run(test.name, func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
			defer pkt.DecRef()
			pkt.GSOOptions.WriteResult = test.writeResult
			pkt.GSOOptions.AdditionalWriteResults = test.additionalWriteResults
			err := validateUDPWriteResultsForSave([]pendingPacket{{pkt: pkt}})
			if (err != nil) != test.wantErr {
				t.Errorf("validateUDPWriteResultsForSave() error = %v, want error %t", err, test.wantErr)
			}
		})
	}
}

func TestUDPWriteResultSubmitted(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	stackStats := s.Stats()
	endpointStats := &tcpip.TransportEndpointStats{}
	result := NewUDPWriteResultForEndpointStats(endpointStats)
	result.Submitted(&stackStats.UDP)
	if got := stackStats.UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("stack PacketsSent = %d, want 1", got)
	}
	if got := endpointStats.PacketsSent.Value(); got != 1 {
		t.Errorf("endpoint PacketsSent = %d, want 1", got)
	}
}

type restoreChargeEndpoint struct {
	stats      tcpip.TransportEndpointStats
	statsCalls int
	charges    []int64
	releases   int
}

func (*restoreChargeEndpoint) Restore(*Stack) {}
func (e *restoreChargeEndpoint) Stats() tcpip.EndpointStats {
	e.statsCalls++
	return &e.stats
}
func (e *restoreChargeEndpoint) RestorePendingUDPWrite(charge int64) func() {
	e.charges = append(e.charges, charge)
	return func() { e.releases++ }
}

func TestRestoreUDPWriteResultsShareAggregateCharge(t *testing.T) {
	s := New(Options{})
	first := &restoreChargeEndpoint{}
	last := &restoreChargeEndpoint{}
	result := NewUDPWriteResultForEndpointStats(&last.stats)
	result.WriteOwner = last
	result.SendBufferCharge = 268
	released := 0
	pkt1 := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	pkt2 := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	for _, pkt := range []*PacketBuffer{pkt1, pkt2} {
		pkt.onRelease = nil
		pkt.GSOOptions.WriteResult = result
	}
	pendingQueues := [][]pendingPacket{{{pkt: pkt1}}, {{pkt: pkt2}}}
	state := newUDPWriteRestoreState(pendingQueues)
	for _, pending := range pendingQueues {
		s.restoreUDPWriteResults(pending, state)
	}
	statsCalls := first.statsCalls + last.statsCalls
	if len(last.charges) != 1 {
		t.Fatalf("restored charges = %d, want 1", len(last.charges))
	}
	if last.charges[0] != 268 {
		t.Errorf("restored charge = %d, want 268", last.charges[0])
	}
	if statsCalls > 2 {
		t.Errorf("restored endpoint Stats calls = %d, want at most 2", statsCalls)
	}
	pkt1.DecRef()
	releasesAfterFirst := last.releases
	if releasesAfterFirst != 0 {
		t.Errorf("releases after first copy = %d, want 0", releasesAfterFirst)
	}
	pkt2.DecRef()
	releasesAfterSecond := last.releases
	if releasesAfterSecond != 1 {
		t.Errorf("releases after second copy = %d, want 1", releasesAfterSecond)
	}
	t.Logf("RESTORE CHARGE endpoints=2 copies=2 charges=%d stats=%d charge_values=%v releases_after_first=%d releases_after_second=%d", len(last.charges), statsCalls, last.charges, releasesAfterFirst, releasesAfterSecond)
}

func TestSegmentUDPGSOIgnoresOrdinaryPacket(t *testing.T) {
	released := 0
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 100), 100, &released)
	defer pkt.DecRef()
	pkt.GSOOptions.Type = GSONone
	if segments := SegmentUDPGSO(pkt); segments != nil {
		t.Errorf("SegmentUDPGSO returned %d segments for an ordinary packet, want nil", len(segments))
	}
}

func BenchmarkSegmentUDPGSOReceiveClone(b *testing.B) {
	for _, test := range []struct {
		name  string
		clone func(*PacketBuffer) *PacketBuffer
	}{
		{name: "shared", clone: (*PacketBuffer).Clone},
		{name: "independent", clone: (*PacketBuffer).DeepClone},
	} {
		b.Run(test.name, func(b *testing.B) {
			released := 0
			pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 65024), 512, &released)
			segments := SegmentUDPGSO(pkt)
			b.Cleanup(func() {
				pkt.DecRef()
				for _, segment := range segments {
					segment.DecRef()
				}
			})
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				test.clone(segments[0]).DecRef()
			}
		})
	}
}
