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
	"fmt"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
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
	pkt.GSOOptions = GSO{Type: GSOGvisor, MSS: segmentSize}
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

func TestValidateUDPWriteResultsForSave(t *testing.T) {
	var endpointStats tcpip.TransportEndpointStats
	completedResult := NewUDPWriteResult(nil)
	completedResult.Completed.Store(true)
	for _, test := range []struct {
		name        string
		writeResult *UDPWriteResult
		wantErr     bool
	}{
		{name: "no write result"},
		{name: "originating endpoint stats", writeResult: NewUDPWriteResultForEndpointStats(&endpointStats, nil)},
		{name: "completed without endpoint stats", writeResult: completedResult, wantErr: true},
		{name: "incomplete without endpoint stats", writeResult: NewUDPWriteResult(nil), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			released := 0
			pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
			defer pkt.DecRef()
			pkt.GSOOptions.WriteResult = test.writeResult
			err := validateUDPWriteResultsForSave([]pendingPacket{{pkt: pkt}})
			if (err != nil) != test.wantErr {
				t.Errorf("validateUDPWriteResultsForSave() error = %v, want error %t", err, test.wantErr)
			}
		})
	}
}

type saveValidationEndpoint struct {
	stats      tcpip.TransportEndpointStats
	statsCalls int
}

func (*saveValidationEndpoint) HandlePacket(TransportEndpointID, *PacketBuffer) {}
func (*saveValidationEndpoint) HandleError(TransportError, *PacketBuffer)       {}
func (*saveValidationEndpoint) Abort()                                          {}
func (*saveValidationEndpoint) Wait()                                           {}
func (e *saveValidationEndpoint) Stats() tcpip.EndpointStats {
	e.statsCalls++
	return &e.stats
}

func TestValidateUDPWriteResultOwnersForSaveEnumeration(t *testing.T) {
	for _, test := range []struct {
		name             string
		queue            string
		wantEnumerations int
		wantStatsCalls   int
		wantErr          bool
	}{
		{name: "nil queue", queue: "nil"},
		{name: "empty queue", queue: "empty"},
		{name: "ordinary packet", queue: "ordinary"},
		{name: "unresolved GSO with live owner", queue: "live", wantEnumerations: 1, wantStatsCalls: 1},
		{name: "unresolved GSO with dead owner", queue: "dead", wantEnumerations: 1, wantStatsCalls: 1, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := New(Options{})
			endpoint := &saveValidationEndpoint{}
			var pending []pendingPacket
			if test.queue != "nil" && test.queue != "empty" {
				released := 0
				pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
				defer pkt.DecRef()
				if test.queue == "live" || test.queue == "dead" {
					endpointStats := &endpoint.stats
					if test.queue == "dead" {
						endpointStats = &tcpip.TransportEndpointStats{}
					}
					pkt.GSOOptions.WriteResult = NewUDPWriteResultForEndpointStats(endpointStats, nil)
				}
				pending = []pendingPacket{{pkt: pkt}}
			} else if test.queue == "empty" {
				pending = []pendingPacket{}
			}
			enumerations := 0
			var owners udpWriteOwnerLookup
			err := validateUDPWriteResultOwnersForSaveUsing(s, pending, func(*Stack) []TransportEndpoint {
				enumerations++
				return []TransportEndpoint{endpoint}
			}, &owners)
			if (err != nil) != test.wantErr {
				t.Errorf("validateUDPWriteResultOwnersForSaveUsing() error = %v, want error %t", err, test.wantErr)
			}
			if enumerations != test.wantEnumerations {
				t.Errorf("endpoint enumerations = %d, want %d", enumerations, test.wantEnumerations)
			}
			if endpoint.statsCalls != test.wantStatsCalls {
				t.Errorf("endpoint Stats calls = %d, want %d", endpoint.statsCalls, test.wantStatsCalls)
			}
			fmt.Printf("SAVE ENUMERATION name=%q endpoints=%d stats=%d error=%t\n", test.name, enumerations, endpoint.statsCalls, err != nil)
		})
	}
}

func TestValidateUDPWriteResultOwnersForSaveLookupReuse(t *testing.T) {
	s := New(Options{})
	first := &saveValidationEndpoint{}
	last := &saveValidationEndpoint{}
	released := 0
	pkt1 := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	defer pkt1.DecRef()
	pkt2 := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	defer pkt2.DecRef()
	for _, pkt := range []*PacketBuffer{pkt1, pkt2} {
		pkt.GSOOptions.WriteResult = NewUDPWriteResultForEndpointStats(&last.stats, nil)
	}
	pending := []pendingPacket{{pkt: pkt1}, {pkt: pkt2}}
	enumerations := 0
	var owners udpWriteOwnerLookup
	for range 2 {
		if err := validateUDPWriteResultOwnersForSaveUsing(s, pending, func(*Stack) []TransportEndpoint {
			enumerations++
			return []TransportEndpoint{first, last}
		}, &owners); err != nil {
			t.Fatalf("validateUDPWriteResultOwnersForSaveUsing: %v", err)
		}
	}
	statsCalls := first.statsCalls + last.statsCalls
	fmt.Printf("SAVE OWNER LOOKUP endpoints=2 packets=2 queues=2 enumerations=%d stats=%d\n", enumerations, statsCalls)
	if enumerations != 1 {
		t.Errorf("endpoint enumerations = %d, want 1", enumerations)
	}
	if statsCalls > 2 {
		t.Errorf("endpoint Stats calls = %d, want at most 2", statsCalls)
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
	result := NewUDPWriteResultForEndpointStats(&last.stats, nil)
	result.SendBufferCharge = 268
	released := 0
	pkt1 := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	pkt2 := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	for _, pkt := range []*PacketBuffer{pkt1, pkt2} {
		pkt.onRelease = nil
		pkt.GSOOptions.WriteResult = result
	}
	pendingQueues := [][]pendingPacket{{{pkt: pkt1}}, {{pkt: pkt2}}}
	state := newUDPWriteRestoreState(pendingQueues, []RestoredEndpoint{first, last})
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
	fmt.Printf("RESTORE CHARGE endpoints=2 copies=2 charges=%d stats=%d charge_values=%v releases_after_first=%d releases_after_second=%d\n", len(last.charges), statsCalls, last.charges, releasesAfterFirst, releasesAfterSecond)
}

func TestUDPWriteResultSaveAcrossCompletionBoundary(t *testing.T) {
	t.Run("before callback", func(t *testing.T) {
		originalStack := New(Options{})
		defer originalStack.Destroy()
		originalResult := NewUDPWriteResult(nil)
		originalResult.EndpointStats = &tcpip.TransportEndpointStats{}
		originalResult.onFirstSegmentWritten = func() {
			originalStack.stats.UDP.PacketsSent.Increment()
			originalResult.EndpointStats.PacketsSent.Increment()
		}
		var saved bytes.Buffer
		if _, err := state.Save(context.Background(), &saved, originalResult); err != nil {
			t.Fatalf("state.Save: %v", err)
		}
		restoredResult := &UDPWriteResult{}
		if _, err := state.Load(context.Background(), &saved, restoredResult); err != nil {
			t.Fatalf("state.Load: %v", err)
		}
		if restoredResult.Completed.Load() {
			t.Fatal("restored Completed = true before callback, want false")
		}
		restoredStack := New(Options{})
		defer restoredStack.Destroy()
		released := 0
		pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
		defer pkt.DecRef()
		pkt.GSOOptions.WriteResult = restoredResult
		state := newUDPWriteRestoreState([][]pendingPacket{{{pkt: pkt}}}, nil)
		restoredStack.restoreUDPWriteResults([]pendingPacket{{pkt: pkt}}, state)
		restoredResult.SegmentWritten()
		if got := restoredStack.stats.UDP.PacketsSent.Value(); got != 1 {
			t.Errorf("restored PacketsSent = %d, want 1", got)
		}
		if got := restoredResult.EndpointStats.PacketsSent.Value(); got != 1 {
			t.Errorf("restored endpoint PacketsSent = %d, want 1", got)
		}
		originalResult.SegmentWritten()
		if got := originalStack.stats.UDP.PacketsSent.Value(); got != 1 {
			t.Errorf("original PacketsSent = %d, want 1", got)
		}
		if got := originalResult.EndpointStats.PacketsSent.Value(); got != 1 {
			t.Errorf("original endpoint PacketsSent = %d, want 1", got)
		}
		fmt.Printf("COMPLETION BOUNDARY before_callback original_accounting=1 restored_accounting=1\n")
	})

	t.Run("blocked callback", func(t *testing.T) {
		originalStack := New(Options{})
		defer originalStack.Destroy()
		callbackStarted := make(chan struct{})
		releaseCallback := make(chan struct{})
		segmentWritten := make(chan struct{})
		originalResult := NewUDPWriteResult(nil)
		originalResult.EndpointStats = &tcpip.TransportEndpointStats{}
		originalResult.onFirstSegmentWritten = func() {
			close(callbackStarted)
			<-releaseCallback
			originalStack.stats.UDP.PacketsSent.Increment()
			originalResult.EndpointStats.PacketsSent.Increment()
		}
		go func() {
			originalResult.SegmentWritten()
			close(segmentWritten)
		}()
		select {
		case <-callbackStarted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for completion callback")
		}
		if originalResult.Completed.Load() {
			t.Error("Completed = true while callback is blocked, want false")
		}
		saveDone := make(chan error, 1)
		var saved bytes.Buffer
		go func() {
			_, err := state.Save(context.Background(), &saved, originalResult)
			saveDone <- err
		}()
		var saveErr error
		saveCompleted := false
		select {
		case saveErr = <-saveDone:
			saveCompleted = true
			t.Errorf("state.Save completed while callback was blocked with %v", saveErr)
		case <-time.After(50 * time.Millisecond):
		}
		close(releaseCallback)
		select {
		case <-segmentWritten:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for SegmentWritten")
		}
		if !saveCompleted {
			select {
			case saveErr = <-saveDone:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for state.Save")
			}
		}
		if saveErr != nil {
			t.Fatalf("state.Save: %v", saveErr)
		}
		if got := originalStack.stats.UDP.PacketsSent.Value(); got != 1 {
			t.Errorf("original PacketsSent = %d, want 1", got)
		}
		if got := originalResult.EndpointStats.PacketsSent.Value(); got != 1 {
			t.Errorf("original endpoint PacketsSent = %d, want 1", got)
		}
		restoredResult := &UDPWriteResult{}
		if _, err := state.Load(context.Background(), &saved, restoredResult); err != nil {
			t.Fatalf("state.Load: %v", err)
		}
		if !restoredResult.Completed.Load() {
			t.Fatal("restored Completed = false after callback, want true")
		}
		restoredStack := New(Options{})
		defer restoredStack.Destroy()
		released := 0
		pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
		defer pkt.DecRef()
		pkt.GSOOptions.WriteResult = restoredResult
		state := newUDPWriteRestoreState([][]pendingPacket{{{pkt: pkt}}}, nil)
		restoredStack.restoreUDPWriteResults([]pendingPacket{{pkt: pkt}}, state)
		restoredResult.SegmentWritten()
		if got := restoredStack.stats.UDP.PacketsSent.Value(); got != 0 {
			t.Errorf("restored PacketsSent = %d, want 0 without a second callback", got)
		}
		if got := restoredResult.EndpointStats.PacketsSent.Value(); got != 1 {
			t.Errorf("restored endpoint PacketsSent = %d, want the saved value 1 without a second callback", got)
		}
		fmt.Printf("COMPLETION BOUNDARY blocked_callback saved_completed=true original_accounting=1 restored_endpoint_accounting=1 restored_stack_callbacks=0\n")
	})
}

func TestUDPWriteResultConcurrentCompletion(t *testing.T) {
	const completionCalls = 2
	var callbacks atomicbitops.Int32
	callbackStarted := make(chan struct{}, completionCalls)
	releaseCallback := make(chan struct{})
	result := NewUDPWriteResult(func() {
		callbacks.Add(1)
		callbackStarted <- struct{}{}
		<-releaseCallback
	})
	start := make(chan struct{})
	returned := make(chan struct{}, completionCalls)
	for i := 0; i < completionCalls; i++ {
		go func() {
			<-start
			result.SegmentWritten()
			returned <- struct{}{}
		}()
	}
	close(start)
	select {
	case <-callbackStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the first completion callback")
	}
	close(releaseCallback)
	for i := 0; i < completionCalls; i++ {
		select {
		case <-returned:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for completion call %d", i)
		}
	}
	if got := callbacks.Load(); got != 1 {
		t.Errorf("completion callbacks = %d, want 1", got)
	}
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
