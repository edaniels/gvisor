// Copyright 2022 The gVisor Authors.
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

package fragmentation

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/internal/testutil"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// reassembleTimeout is dummy timeout used for testing, where the clock never
// advances.
const reassembleTimeout = 1

// buf is a helper to build a Buffer from different strings.
func buf(size int, pieces ...string) buffer.Buffer {
	buf := buffer.Buffer{}
	c := buf.Clone()
	defer c.Release()
	for _, p := range pieces {
		v := buffer.NewViewWithData([]byte(p))
		buf.Append(v)
	}

	return buf
}

func pkt(size int, pieces ...string) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buf(size, pieces...),
	})
}

func TestProcessAfterRelease(t *testing.T) {
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, nil)
	f.Release()

	done := make(chan error, 1)
	go func() {
		p := pkt(1, "x")
		out, _, _, err := f.Process(FragmentID{}, 0, 0, false, 0, p)
		p.DecRef()
		if out != nil {
			out.DecRef()
		}
		if err == nil {
			done <- errors.New("Process succeeded after Release")
			return
		}
		f.Release()
		done <- nil
	}()

	// Keep a real-time watchdog: the regression blocks on f.mu, and mutex
	// waits are not durably blocked in synctest, so its clock would not advance.
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Process after Release or subsequent Release blocked")
	}
}

type processInput struct {
	id    FragmentID
	first uint16
	last  uint16
	more  bool
	proto uint8
	pkt   *stack.PacketBuffer
}

type processOutput struct {
	buf   buffer.Buffer
	proto uint8
	done  bool
}

func TestFragmentationProcess(t *testing.T) {
	var processTestCases = []struct {
		comment string
		in      []processInput
		out     []processOutput
	}{
		{
			comment: "One ID",
			in: []processInput{
				{id: FragmentID{ID: 0}, first: 0, last: 1, more: true, pkt: pkt(2, "01")},
				{id: FragmentID{ID: 0}, first: 2, last: 3, more: false, pkt: pkt(2, "23")},
			},
			out: []processOutput{
				{buf: buffer.Buffer{}, done: false},
				{buf: buf(4, "01", "23"), done: true},
			},
		},
		{
			comment: "Next Header protocol mismatch",
			in: []processInput{
				{id: FragmentID{ID: 0}, first: 0, last: 1, more: true, proto: 6, pkt: pkt(2, "01")},
				{id: FragmentID{ID: 0}, first: 2, last: 3, more: false, proto: 17, pkt: pkt(2, "23")},
			},
			out: []processOutput{
				{buf: buffer.Buffer{}, done: false},
				{buf: buf(4, "01", "23"), proto: 6, done: true},
			},
		},
		{
			comment: "Two IDs",
			in: []processInput{
				{id: FragmentID{ID: 0}, first: 0, last: 1, more: true, pkt: pkt(2, "01")},
				{id: FragmentID{ID: 1}, first: 0, last: 1, more: true, pkt: pkt(2, "ab")},
				{id: FragmentID{ID: 1}, first: 2, last: 3, more: false, pkt: pkt(2, "cd")},
				{id: FragmentID{ID: 0}, first: 2, last: 3, more: false, pkt: pkt(2, "23")},
			},
			out: []processOutput{
				{buf: buffer.Buffer{}, done: false},
				{buf: buffer.Buffer{}, done: false},
				{buf: buf(4, "ab", "cd"), done: true},
				{buf: buf(4, "01", "23"), done: true},
			},
		},
	}
	for _, c := range processTestCases {
		t.Run(c.comment, func(t *testing.T) {
			f := NewFragmentation(minBlockSize, 2048, 512, reassembleTimeout, &faketime.NullClock{}, nil)
			firstFragmentProto := c.in[0].proto
			for i, in := range c.in {
				in := in
				defer in.pkt.DecRef()
				defer c.out[i].buf.Release()
				resPkt, proto, done, err := f.Process(in.id, in.first, in.last, in.more, in.proto, in.pkt)
				if resPkt != nil {
					defer resPkt.DecRef()
				}
				if err != nil {
					t.Fatalf("f.Process(%+v, %d, %d, %t, %d, %#v) failed: %s",
						in.id, in.first, in.last, in.more, in.proto, in.pkt, err)
				}
				if done != c.out[i].done {
					t.Errorf("got Process(%+v, %d, %d, %t, %d, _) = (_, _, %t, _), want = (_, _, %t, _)",
						in.id, in.first, in.last, in.more, in.proto, done, c.out[i].done)
				}
				if c.out[i].done {
					if diff := cmp.Diff(c.out[i].buf.Flatten(), resPkt.Data().AsRange().ToSlice()); diff != "" {
						t.Errorf("got Process(%+v, %d, %d, %t, %d, %#v) result mismatch (-want, +got):\n%s",
							in.id, in.first, in.last, in.more, in.proto, in.pkt, diff)
					}
					if firstFragmentProto != proto {
						t.Errorf("got Process(%+v, %d, %d, %t, %d, _) = (_, %d, _, _), want = (_, %d, _, _)",
							in.id, in.first, in.last, in.more, in.proto, proto, firstFragmentProto)
					}
					f.mu.Lock()
					if _, ok := f.reassemblers[in.id]; ok {
						t.Errorf("Process(%d) did not remove buffer from reassemblers", i)
					}
					for n := f.rList.Front(); n != nil; n = n.Next() {
						if n.id == in.id {
							t.Errorf("Process(%d) did not remove buffer from rList", i)
						}
					}
					f.mu.Unlock()
				}
			}
		})
	}
}

func TestReassemblingTimeout(t *testing.T) {
	const (
		reassemblyTimeout = time.Millisecond
		protocol          = 0xff
	)

	type fragment struct {
		first uint16
		last  uint16
		more  bool
		data  string
	}

	type event struct {
		// name is a nickname of this event.
		name string

		// clockAdvance is a duration to advance the clock. The clock advances
		// before a fragment specified in the fragment field is processed.
		clockAdvance time.Duration

		// fragment is a fragment to process. This can be nil if there is no
		// fragment to process.
		fragment *fragment

		// expectDone is true if the fragmentation instance should report the
		// reassembly is done after the fragment is processd.
		expectDone bool

		// memSizeAfterEvent is the expected memory size of the fragmentation
		// instance after the event.
		memSizeAfterEvent int
	}

	memSizeOfFrags := func(frags ...*fragment) int {
		var size int
		for _, frag := range frags {
			p := pkt(len(frag.data), frag.data)
			size += p.MemSize()
			p.DecRef()
		}
		return size
	}

	half1 := &fragment{first: 0, last: 0, more: true, data: "0"}
	half2 := &fragment{first: 1, last: 1, more: false, data: "1"}

	tests := []struct {
		name   string
		events []event
	}{
		{
			name: "half1 and half2 are reassembled successfully",
			events: []event{
				{
					name:              "half1",
					fragment:          half1,
					expectDone:        false,
					memSizeAfterEvent: memSizeOfFrags(half1),
				},
				{
					name:              "half2",
					fragment:          half2,
					expectDone:        true,
					memSizeAfterEvent: 0,
				},
			},
		},
		{
			name: "half1 timeout, half2 timeout",
			events: []event{
				{
					name:              "half1",
					fragment:          half1,
					expectDone:        false,
					memSizeAfterEvent: memSizeOfFrags(half1),
				},
				{
					name:              "half1 just before reassembly timeout",
					clockAdvance:      reassemblyTimeout - 1,
					memSizeAfterEvent: memSizeOfFrags(half1),
				},
				{
					name:              "half1 reassembly timeout",
					clockAdvance:      1,
					memSizeAfterEvent: 0,
				},
				{
					name:              "half2",
					fragment:          half2,
					expectDone:        false,
					memSizeAfterEvent: memSizeOfFrags(half2),
				},
				{
					name:              "half2 just before reassembly timeout",
					clockAdvance:      reassemblyTimeout - 1,
					memSizeAfterEvent: memSizeOfFrags(half2),
				},
				{
					name:              "half2 reassembly timeout",
					clockAdvance:      1,
					memSizeAfterEvent: 0,
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassemblyTimeout, clock, nil)
			for _, event := range test.events {
				clock.Advance(event.clockAdvance)
				if frag := event.fragment; frag != nil {
					p := pkt(len(frag.data), frag.data)
					defer p.DecRef()
					pkt, _, done, err := f.Process(FragmentID{}, frag.first, frag.last, frag.more, protocol, p)
					if pkt != nil {
						pkt.DecRef()
					}
					if err != nil {
						t.Fatalf("%s: f.Process failed: %s", event.name, err)
					}
					if done != event.expectDone {
						t.Fatalf("%s: got done = %t, want = %t", event.name, done, event.expectDone)
					}
				}
				f.mu.Lock()
				gotMemSize := f.memSize
				f.mu.Unlock()
				if got, want := gotMemSize, event.memSizeAfterEvent; got != want {
					t.Errorf("%s: got f.memSize = %d, want = %d", event.name, got, want)
				}
			}
		})
	}
}

func TestMemoryLimits(t *testing.T) {
	p := pkt(1, "0")
	defer p.DecRef()
	lowLimit := p.MemSize()
	highLimit := 3 * lowLimit // Allow at most 3 such packets.
	// Using a manual clock here and below because the fragmentation object
	// cleans up its reassemblers with a job that's scheduled with the clock
	// argument. If the clock does not schedule jobs, the reassemblers are not
	// released and the fragmentation object leaks packets.
	c := faketime.NewManualClock()
	defer c.Advance(reassembleTimeout)
	f := NewFragmentation(minBlockSize, highLimit, lowLimit, reassembleTimeout, c, nil)
	// Send first fragment with id = 0.
	p0 := pkt(1, "0")
	defer p0.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 0}, 0, 0, true, 0xFF, p0); err != nil {
		t.Fatal(err)
	}
	// Send first fragment with id = 1.
	p1 := pkt(1, "1")
	defer p1.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 0xFF, p1); err != nil {
		t.Fatal(err)
	}
	// Send first fragment with id = 2.
	p2 := pkt(1, "2")
	defer p2.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 2}, 0, 0, true, 0xFF, p2); err != nil {
		t.Fatal(err)
	}

	// Send first fragment with id = 3. This should caused id = 0 and id = 1 to be
	// evicted.
	p3 := pkt(1, "3")
	defer p3.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 3}, 0, 0, true, 0xFF, p3); err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	if _, ok := f.reassemblers[FragmentID{ID: 0}]; ok {
		t.Errorf("Memory limits are not respected: id=0 has not been evicted.")
	}
	if _, ok := f.reassemblers[FragmentID{ID: 1}]; ok {
		t.Errorf("Memory limits are not respected: id=1 has not been evicted.")
	}
	if _, ok := f.reassemblers[FragmentID{ID: 3}]; !ok {
		t.Errorf("Implementation of memory limits is wrong: id=3 is not present.")
	}
	f.mu.Unlock()
}

func TestMemoryLimitsIgnoresDuplicates(t *testing.T) {
	p0 := pkt(1, "0")
	defer p0.DecRef()
	memSize := p0.MemSize()
	c := faketime.NewManualClock()
	defer c.Advance(reassembleTimeout)
	f := NewFragmentation(minBlockSize, memSize, 0, reassembleTimeout, c, nil)
	// Send first fragment with id = 0.
	p1 := pkt(1, "0")
	defer p1.DecRef()
	if _, _, _, err := f.Process(FragmentID{}, 0, 0, true, 0xFF, p1); err != nil {
		t.Fatal(err)
	}
	// Send the same packet again.
	p1dup := pkt(1, "0")
	defer p1dup.DecRef()
	if _, _, _, err := f.Process(FragmentID{}, 0, 0, true, 0xFF, p1dup); err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	gotMemSize := f.memSize
	f.mu.Unlock()
	if got, want := gotMemSize, memSize; got != want {
		t.Errorf("Wrong size, duplicates are not handled correctly: got=%d, want=%d.", got, want)
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		name      string
		blockSize uint16
		first     uint16
		last      uint16
		more      bool
		data      string
		err       error
	}{
		{
			name:      "exact block size without more",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      false,
			data:      "01",
		},
		{
			name:      "exact block size with more",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      true,
			data:      "01",
		},
		{
			name:      "exact block size with more and extra data",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      true,
			data:      "012",
			err:       ErrInvalidArgs,
		},
		{
			name:      "exact block size with more and too little data",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      true,
			data:      "0",
			err:       ErrInvalidArgs,
		},
		{
			name:      "not exact block size with more",
			blockSize: 2,
			first:     2,
			last:      2,
			more:      true,
			data:      "0",
			err:       ErrInvalidArgs,
		},
		{
			name:      "not exact block size without more",
			blockSize: 2,
			first:     2,
			last:      2,
			more:      false,
			data:      "0",
		},
		{
			name:      "first not a multiple of block size",
			blockSize: 2,
			first:     3,
			last:      4,
			more:      true,
			data:      "01",
			err:       ErrInvalidArgs,
		},
		{
			name:      "first more than last",
			blockSize: 2,
			first:     4,
			last:      3,
			more:      true,
			data:      "01",
			err:       ErrInvalidArgs,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p0 := pkt(len(test.data), test.data)
			defer p0.DecRef()
			c := faketime.NewManualClock()
			defer c.Advance(reassembleTimeout)
			f := NewFragmentation(test.blockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, c, nil)
			resPkt, _, done, err := f.Process(FragmentID{}, test.first, test.last, test.more, 0, p0)

			if resPkt != nil {
				resPkt.DecRef()
			}
			if !errors.Is(err, test.err) {
				t.Errorf("got Process(_, %d, %d, %t, _, %q) = (_, _, _, %v), want = (_, _, _, %v)", test.first, test.last, test.more, test.data, err, test.err)
			}
			if done {
				t.Errorf("got Process(_, %d, %d, %t, _, %q) = (_, _, true, _), want = (_, _, false, _)", test.first, test.last, test.more, test.data)
			}
		})
	}
}

type fragmentInfo struct {
	remaining int
	copied    int
	offset    int
	more      bool
}

func TestPacketFragmenter(t *testing.T) {
	const (
		reserve = 60
		proto   = 0
	)

	tests := []struct {
		name               string
		fragmentPayloadLen uint32
		transportHeaderLen int
		payloadSize        int
		wantFragments      []fragmentInfo
	}{
		{
			name:               "Packet exactly fits in MTU",
			fragmentPayloadLen: 1280,
			transportHeaderLen: 0,
			payloadSize:        1280,
			wantFragments: []fragmentInfo{
				{remaining: 0, copied: 1280, offset: 0, more: false},
			},
		},
		{
			name:               "Packet exactly does not fit in MTU",
			fragmentPayloadLen: 1000,
			transportHeaderLen: 0,
			payloadSize:        1001,
			wantFragments: []fragmentInfo{
				{remaining: 1, copied: 1000, offset: 0, more: true},
				{remaining: 0, copied: 1, offset: 1000, more: false},
			},
		},
		{
			name:               "Packet has a transport header",
			fragmentPayloadLen: 560,
			transportHeaderLen: 40,
			payloadSize:        560,
			wantFragments: []fragmentInfo{
				{remaining: 1, copied: 560, offset: 0, more: true},
				{remaining: 0, copied: 40, offset: 560, more: false},
			},
		},
		{
			name:               "Packet has a huge transport header",
			fragmentPayloadLen: 500,
			transportHeaderLen: 1300,
			payloadSize:        500,
			wantFragments: []fragmentInfo{
				{remaining: 3, copied: 500, offset: 0, more: true},
				{remaining: 2, copied: 500, offset: 500, more: true},
				{remaining: 1, copied: 500, offset: 1000, more: true},
				{remaining: 0, copied: 300, offset: 1500, more: false},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pkt := testutil.MakeRandPkt(test.transportHeaderLen, reserve, []int{test.payloadSize}, proto)
			defer pkt.DecRef()
			pkt.Mark = 0x1234
			payloadView := stack.PayloadSince(pkt.TransportHeader())
			defer payloadView.Release()
			originalPayload := payloadView.AsSlice()
			var reassembledPayload buffer.Buffer
			defer reassembledPayload.Release()
			pf := MakePacketFragmenter(pkt, test.fragmentPayloadLen, reserve)
			for i := 0; ; i++ {
				fragPkt, offset, copied, more := pf.BuildNextFragment()
				defer fragPkt.DecRef()
				if fragPkt.Mark != 0x1234 {
					t.Errorf("(fragment #%d) got Mark = 0x%x, want = 0x1234", i, fragPkt.Mark)
				}
				wantFragment := test.wantFragments[i]
				if got := pf.RemainingFragmentCount(); got != wantFragment.remaining {
					t.Errorf("(fragment #%d) got pf.RemainingFragmentCount() = %d, want = %d", i, got, wantFragment.remaining)
				}
				if copied != wantFragment.copied {
					t.Errorf("(fragment #%d) got copied = %d, want = %d", i, copied, wantFragment.copied)
				}
				if offset != wantFragment.offset {
					t.Errorf("(fragment #%d) got offset = %d, want = %d", i, offset, wantFragment.offset)
				}
				if more != wantFragment.more {
					t.Errorf("(fragment #%d) got more = %t, want = %t", i, more, wantFragment.more)
				}
				if got := uint32(fragPkt.Size()); got > test.fragmentPayloadLen {
					t.Errorf("(fragment #%d) got fragPkt.Size() = %d, want <= %d", i, got, test.fragmentPayloadLen)
				}
				if got := fragPkt.AvailableHeaderBytes(); got != reserve {
					t.Errorf("(fragment #%d) got fragPkt.AvailableHeaderBytes() = %d, want = %d", i, got, reserve)
				}
				if got := len(fragPkt.TransportHeader().Slice()); got != 0 {
					t.Errorf("(fragment #%d) got fragPkt.TransportHeader().View().Size() = %d, want = 0", i, got)
				}
				fragBuf := fragPkt.Data().ToBuffer()
				reassembledPayload.Merge(&fragBuf)
				if !more {
					if i != len(test.wantFragments)-1 {
						t.Errorf("got fragment count = %d, want = %d", i, len(test.wantFragments)-1)
					}
					break
				}
			}
			if diff := cmp.Diff(reassembledPayload.Flatten(), originalPayload); diff != "" {
				t.Errorf("reassembledPayload mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPacketFragmenterPreservesTransportChecksumSuppression(t *testing.T) {
	const (
		reserve = 60
		proto   = 99
	)
	pkt := testutil.MakeRandPkt(0, reserve, []int{2000}, proto)
	defer pkt.DecRef()
	pkt.TransportChecksumSuppressed = true
	pf := MakePacketFragmenter(pkt, 1000, reserve)
	defer pf.Release()
	fragments := 0
	for {
		fragPkt, _, _, more := pf.BuildNextFragment()
		fragments++
		if !fragPkt.TransportChecksumSuppressed {
			t.Errorf("fragment %d lost checksum suppression", fragments)
		}
		fragPkt.DecRef()
		if !more {
			break
		}
	}
	if fragments != 2 {
		t.Errorf("fragment count = %d, want 2", fragments)
	}
}

func TestPacketFragmenterPreservesAggregate(t *testing.T) {
	const reserve = 60
	released := 0
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 2000)),
		OnRelease: func() {
			released++
		},
	})
	pkt.GSOOptions.WriteResult = stack.NewUDPWriteResult()
	pkt.GSOOptions.WriteResultPayloadShared = true
	pf := MakePacketFragmenter(pkt, 1000, reserve)
	first, _, _, more := pf.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	second, _, _, more := pf.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	pf.Release()
	pkt.DecRef()
	if released != 0 {
		t.Fatal("aggregate released before its fragments")
	}
	if first.GSOOptions.WriteResult != pkt.GSOOptions.WriteResult || second.GSOOptions.WriteResult != pkt.GSOOptions.WriteResult {
		t.Error("fragment lost the aggregate write result")
	}
	first.DecRef()
	if released != 0 {
		t.Fatal("aggregate released after only the first fragment")
	}
	second.DecRef()
	if released != 1 {
		t.Errorf("aggregate release count = %d, want 1", released)
	}
}

func TestPacketFragmenterPreservesAdditionalWriteResults(t *testing.T) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 2000)),
	})
	pkt.GSOOptions.WriteResult = stack.NewUDPWriteResult()
	additional := []*stack.UDPWriteResult{
		stack.NewUDPWriteResult(),
		stack.NewUDPWriteResult(),
		stack.NewUDPWriteResult(),
		stack.NewUDPWriteResult(),
	}
	pkt.GSOOptions.AdditionalWriteResults = additional
	fragmenter := MakePacketFragmenter(pkt, 1000, 60)
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	second, _, _, more := fragmenter.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	for i, pkt := range []*stack.PacketBuffer{first, second} {
		results := pkt.GSOOptions.AdditionalWriteResults
		if len(results) != len(additional) {
			t.Errorf("fragment %d additional results = %d, want %d", i, len(results), len(additional))
			continue
		}
		for j, result := range results {
			if result != additional[j] {
				t.Errorf("fragment %d result %d does not match its owner", i, j)
			}
		}
		if &results[0] != &additional[0] {
			t.Errorf("fragment %d allocated a new additional-result list", i)
		}
	}
	first.DecRef()
	second.DecRef()
	fragmenter.Release()
	pkt.DecRef()
}

func newReassemblyOwnershipAggregate(released *int) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 2000)),
		OnRelease: func() {
			(*released)++
		},
	})
	pkt.TransportProtocolNumber = 17
	pkt.GSOOptions.WriteResult = stack.NewUDPWriteResult()
	pkt.GSOOptions.WriteResultPayloadShared = true
	return pkt
}

func TestIncompleteReassemblyRetainsUDPWriteAggregate(t *testing.T) {
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, nil)
	releasedFragmentation := false
	defer func() {
		if !releasedFragmentation {
			f.Release()
		}
	}()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 41}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	fragment.DecRef()
	fragmenter.Release()
	aggregate.DecRef()
	if released != 0 {
		t.Errorf("aggregate released while incomplete reassembly owns a fragment = %d, want 0", released)
	}
	f.Release()
	releasedFragmentation = true
	if released != 1 {
		t.Errorf("aggregate release count after reassembly release = %d, want 1", released)
	}
}

func TestCompletedReassemblyRetainsUDPWriteAggregate(t *testing.T) {
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, nil)
	releasedFragmentation := false
	defer func() {
		if !releasedFragmentation {
			f.Release()
		}
	}()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 42}, 0, 999, true, 17, first)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	first.DecRef()
	second, _, _, more := fragmenter.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	out, _, done, err = f.Process(FragmentID{ID: 42}, 1000, 1999, false, 17, second)
	if err != nil || out == nil || !done {
		t.Fatalf("second Process = (%p, %t, %v), want (packet, true, nil)", out, done, err)
	}
	second.DecRef()
	fragmenter.Release()
	aggregate.DecRef()
	if released != 0 {
		t.Errorf("aggregate released while completed packet is owned by its caller = %d, want 0", released)
	}
	out.DecRef()
	f.Release()
	releasedFragmentation = true
	if released != 1 {
		t.Errorf("aggregate release count after completed packet and holes release = %d, want 1", released)
	}
}

func TestReassemblyChargesAggregateOnceAcrossReassemblers(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.WriteResult.SendBufferCharge = charge
	firstFragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	first, _, _, more := firstFragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	secondFragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	second, _, _, more := secondFragmenter.BuildNextFragment()
	if !more {
		t.Fatal("second fragment is also the last")
	}
	firstMemSize := first.MemSize()
	secondMemSize := second.MemSize()
	for i, fragment := range []*stack.PacketBuffer{first, second} {
		out, _, done, err := f.Process(FragmentID{ID: uint32(i)}, 0, 999, true, 17, fragment)
		if err != nil || out != nil || done {
			t.Fatalf("Process %d = (%p, %t, %v), want (nil, false, nil)", i, out, done, err)
		}
	}
	firstFragmenter.Release()
	secondFragmenter.Release()
	first.DecRef()
	second.DecRef()
	aggregate.DecRef()
	f.mu.Lock()
	got := f.memSize
	charges := len(f.udpWriteCharges)
	f.mu.Unlock()
	if want := int(charge) + 2*firstMemSize - int(first.Data().Size()) + 2*secondMemSize - int(second.Data().Size()); got != want {
		t.Errorf("retained bytes = %d, want one aggregate charge plus two fragments %d", got, want)
	}
	if charges != 1 {
		t.Errorf("aggregate charge count = %d, want 1", charges)
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate releases after reassembly release = %d, want 1", released)
	}
}

func TestReassemblyChargeRebuildAfterRestore(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.WriteResult.SendBufferCharge = charge
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	fragmentMemSize := fragment.MemSize()
	fragmenter.Release()
	fragment.DecRef()
	aggregate.DecRef()
	want := int(charge) + 2*fragmentMemSize - int(fragment.Data().Size())
	f.mu.Lock()
	got := f.memSize
	f.mu.Unlock()
	if got != want {
		t.Fatalf("retained bytes before save = %d, want %d", got, want)
	}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.mu.Lock()
	restoredCharges := restored.udpWriteCharges
	restored.mu.Unlock()
	if restoredCharges == nil {
		t.Fatal("restored charge map was not rebuilt")
	}
	if len(restoredCharges) != 1 {
		t.Errorf("restored charge map entries = %d, want 1", len(restoredCharges))
	}
	for _, count := range restoredCharges {
		if count != 1 {
			t.Errorf("restored charge references = %d, want 1", count)
		}
	}
	restored.Release()
	restored.mu.Lock()
	restoredMemSize := restored.memSize
	restored.mu.Unlock()
	if restoredMemSize != 0 {
		t.Errorf("restored retained bytes after release = %d, want 0", restoredMemSize)
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate releases after reassembly release = %d, want 1", released)
	}
}

func TestReassemblyRestoreDropsObsoleteParentCharge(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.WriteResult.SendBufferCharge = charge
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	fragmenter.Release()
	fragment.DecRef()
	aggregate.DecRef()
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	want := int(charge)
	restored.mu.Lock()
	for _, r := range restored.reassemblers {
		r.mu.Lock()
		for _, h := range r.holes {
			if h.filled && h.pkt != nil {
				want += h.pkt.MemSize()
				if h.pkt.GSOOptions.WriteResultRetainedParentMemSize != 0 {
					t.Errorf("restored parent charge = %d, want 0", h.pkt.GSOOptions.WriteResultRetainedParentMemSize)
				}
			}
		}
		r.mu.Unlock()
	}
	got := restored.memSize
	restored.mu.Unlock()
	if got != want {
		t.Errorf("restored retained bytes = %d, want current packet ownership %d, obsolete parent bytes %d", got, want, got-want)
	}

	newPacket := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 100))})
	newPacket.TransportProtocolNumber = 17
	newPacketMemSize := newPacket.MemSize()
	restored.mu.Lock()
	restored.highLimit = want + newPacketMemSize
	restored.lowLimit = want + newPacketMemSize
	restored.mu.Unlock()
	out, _, done, err = restored.Process(FragmentID{ID: 2}, 0, 99, true, 17, newPacket)
	newPacket.DecRef()
	if err != nil || out != nil || done {
		t.Fatalf("new Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	restored.mu.Lock()
	_, originalRetained := restored.reassemblers[FragmentID{ID: 1}]
	restored.mu.Unlock()
	if !originalRetained {
		t.Error("restored reassembly evicted at its exact current-ownership memory limit")
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate releases after reassembly release = %d, want 1", released)
	}
}

func TestReassemblyRetainedAggregateCharge(t *testing.T) {
	const payloadSize = 60000
	var f *Fragmentation
	highLimit := 0
	liveCharge := int64(0)
	defer func() {
		if f != nil {
			f.Release()
		}
		if liveCharge != 0 {
			t.Errorf("aggregate charge after final release = %d, want 0", liveCharge)
		}
	}()
	for write := 0; write < 4; write++ {
		charge := int64(header.IPv4MaximumHeaderSize + header.UDPMinimumSize + payloadSize)
		liveCharge += charge
		aggregate := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: header.IPv4MaximumHeaderSize + header.UDPMinimumSize,
			Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
			OnRelease: func() {
				liveCharge -= charge
			},
		})
		aggregate.TransportProtocolNumber = header.UDPProtocolNumber
		aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
		udpHeader := header.UDP(aggregate.TransportHeader().Push(header.UDPMinimumSize))
		udpHeader.Encode(&header.UDPFields{
			SrcPort: 1000,
			DstPort: 2000,
			Length:  uint16(header.UDPMinimumSize + payloadSize),
		})
		ip := header.IPv4(aggregate.NetworkHeader().Push(header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
			DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		aggregate.GSOOptions = stack.GSO{
			Type:                     stack.GSOGvisor,
			MSS:                      1200,
			WriteResultPayloadShared: true,
			WriteResult: &stack.UDPWriteResult{
				SendBufferCharge: charge,
			},
		}
		segments := stack.SegmentUDPGSO(aggregate)
		fragmenter := MakePacketFragmenter(segments[0], 128, segments[0].AvailableHeaderBytes()+len(segments[0].NetworkHeader().Slice()))
		fragment, _, copied, more := fragmenter.BuildNextFragment()
		if !more {
			t.Fatal("first fragment is final")
		}
		if f == nil {
			fragmentCharge := 2*fragment.MemSize() - copied + segments[0].MemSize() - int(segments[0].Data().Size())
			highLimit = 2 * fragmentCharge
			f = NewFragmentation(minBlockSize, highLimit, highLimit/2, time.Second, &faketime.NullClock{}, nil)
		}
		out, _, done, err := f.Process(FragmentID{ID: uint32(write)}, 0, uint16(copied-1), true, uint8(header.UDPProtocolNumber), fragment)
		if err != nil || out != nil || done {
			t.Fatalf("Process %d = (%p, %t, %v), want (nil, false, nil)", write, out, done, err)
		}
		fragment.DecRef()
		fragmenter.Release()
		for _, segment := range segments {
			segment.DecRef()
		}
		aggregate.DecRef()
	}
	f.mu.Lock()
	accounted := f.memSize
	reassemblers := len(f.reassemblers)
	f.mu.Unlock()
	t.Logf("highLimit=%d accounted=%d liveCharge=%d reassemblers=%d", highLimit, accounted, liveCharge, reassemblers)
	if accounted > highLimit {
		t.Errorf("fragment accounting = %d, exceeds high limit %d", accounted, highLimit)
	}
	if liveCharge > int64(highLimit) {
		t.Fatalf("retained aggregate charge = %d, exceeds fragment high limit %d with %d reassemblers; fragment accounting = %d", liveCharge, highLimit, reassemblers, accounted)
	}
}

func TestReassemblyRetainsExactAggregateCharge(t *testing.T) {
	const payloadSize = 60000
	charge := int64(header.IPv4MaximumHeaderSize + header.UDPMinimumSize + payloadSize)
	liveCharge := charge
	f := NewFragmentation(minBlockSize, 1<<20, 0, time.Second, &faketime.NullClock{}, nil)
	defer func() {
		f.Release()
		if liveCharge != 0 {
			t.Errorf("aggregate charge after final release = %d, want 0", liveCharge)
		}
	}()
	aggregate := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MaximumHeaderSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
		OnRelease: func() {
			liveCharge -= charge
		},
	})
	aggregate.TransportProtocolNumber = header.UDPProtocolNumber
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	udpHeader := header.UDP(aggregate.TransportHeader().Push(header.UDPMinimumSize))
	udpHeader.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(header.UDPMinimumSize + payloadSize),
	})
	ip := header.IPv4(aggregate.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	aggregate.GSOOptions = stack.GSO{
		Type:                     stack.GSOGvisor,
		MSS:                      1200,
		WriteResultPayloadShared: true,
		WriteResult: &stack.UDPWriteResult{
			SendBufferCharge: charge,
		},
	}
	segments := stack.SegmentUDPGSO(aggregate)
	fragmenter := MakePacketFragmenter(segments[0], 128, segments[0].AvailableHeaderBytes()+len(segments[0].NetworkHeader().Slice()))
	fragment, _, copied, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is final")
	}
	out, _, done, err := f.Process(FragmentID{ID: 1}, 0, uint16(copied-1), true, uint8(header.UDPProtocolNumber), fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	fragment.DecRef()
	fragmenter.Release()
	for _, segment := range segments {
		segment.DecRef()
	}
	aggregate.DecRef()
	f.mu.Lock()
	reassemblers := len(f.reassemblers)
	f.mu.Unlock()
	if reassemblers != 1 {
		t.Errorf("surviving reassemblers = %d, want 1", reassemblers)
	}
	if liveCharge != charge {
		t.Errorf("retained aggregate charge = %d, want exact write charge %d", liveCharge, charge)
	}
}

func TestReassemblyRetainsAllWriteOwners(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newReassemblyOwnershipAggregate(&releasedA)
	aggregateB := newReassemblyOwnershipAggregate(&releasedB)
	aggregateA.GSOOptions.WriteResult.SendBufferCharge = 60000
	aggregateB.GSOOptions.WriteResult.SendBufferCharge = 60000
	fragmenterA := MakePacketFragmenter(aggregateA, 1000, 60)
	fragmenterB := MakePacketFragmenter(aggregateB, 1000, 60)
	firstA, _, _, more := fragmenterA.BuildNextFragment()
	if !more {
		t.Fatal("aggregate A first fragment is also the last")
	}
	id := FragmentID{ID: 4242}
	out, _, done, err := f.Process(id, 0, 999, true, 17, firstA)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	firstA.DecRef()
	firstB, _, _, more := fragmenterB.BuildNextFragment()
	if !more {
		t.Fatal("aggregate B first fragment is also the last")
	}
	firstB.DecRef()
	secondB, _, _, more := fragmenterB.BuildNextFragment()
	if more {
		t.Fatal("aggregate B second fragment is not the last")
	}
	out, _, done, err = f.Process(id, 1000, 1999, false, 17, secondB)
	if err != nil || out == nil || !done {
		t.Fatalf("second Process = (%p, %t, %v), want completed reassembly", out, done, err)
	}
	secondB.DecRef()
	fragmenterA.Release()
	fragmenterB.Release()
	aggregateA.DecRef()
	aggregateB.DecRef()
	if releasedA != 0 || releasedB != 0 {
		t.Errorf("releases with reassembled packet retained = A %d, B %d, want both 0", releasedA, releasedB)
	}
	out.DecRef()
	f.Release()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after output and fragmentation release = A %d, B %d, want both 1", releasedA, releasedB)
	}
}

func TestConcurrentDuplicateReassemblyReturnsOnePacket(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newReassemblyOwnershipAggregate(&releasedA)
	aggregateB := newReassemblyOwnershipAggregate(&releasedB)
	aggregateA.GSOOptions.WriteResult.SendBufferCharge = 1000
	aggregateB.GSOOptions.WriteResult.SendBufferCharge = 2000
	fragmenterA := MakePacketFragmenter(aggregateA, 1000, 60)
	fragmenterB := MakePacketFragmenter(aggregateB, 1000, 60)
	firstA, _, _, more := fragmenterA.BuildNextFragment()
	if !more {
		t.Fatal("aggregate A first fragment is final")
	}
	if out, _, done, err := f.Process(FragmentID{ID: 919}, 0, 999, true, 17, firstA); err != nil || out != nil || done {
		t.Fatalf("Process A = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	firstB, _, _, more := fragmenterB.BuildNextFragment()
	if !more {
		t.Fatal("aggregate B first fragment is final")
	}
	firstB.DecRef()
	secondB, _, _, more := fragmenterB.BuildNextFragment()
	if more {
		t.Fatal("aggregate B second fragment is not final")
	}
	releasedInputs := false
	releaseInputs := func() {
		if releasedInputs {
			return
		}
		releasedInputs = true
		fragmenterA.Release()
		fragmenterB.Release()
		firstA.DecRef()
		secondB.DecRef()
		aggregateA.DecRef()
		aggregateB.DecRef()
	}
	defer releaseInputs()

	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	defer func() {
		afterReassemblerProcessHook = nil
	}()
	firstResultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(FragmentID{ID: 919}, 1000, 1999, false, 17, secondB)
		firstResultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first completion")
	}
	duplicateEntered := make(chan struct{})
	releaseDuplicate := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(duplicateEntered)
		<-releaseDuplicate
	}
	duplicateResultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(FragmentID{ID: 919}, 1000, 1999, false, 17, secondB)
		duplicateResultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-duplicateEntered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for duplicate completion")
	}
	afterReassemblerProcessHook = nil
	close(resume)
	close(releaseDuplicate)
	var firstResult reassemblyProcessResult
	select {
	case firstResult = <-firstResultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first result")
	}
	var duplicateResult reassemblyProcessResult
	select {
	case duplicateResult = <-duplicateResultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for duplicate result")
	}
	if firstResult.err != nil || firstResult.out == nil || !firstResult.done {
		t.Fatalf("first completion = (%p, %t, %v), want completed packet", firstResult.out, firstResult.done, firstResult.err)
	}
	if duplicateResult.err != nil || duplicateResult.out != nil || duplicateResult.done {
		t.Errorf("duplicate completion = (%p, %t, %v), want no packet", duplicateResult.out, duplicateResult.done, duplicateResult.err)
	}
	if duplicateResult.out != nil {
		defer duplicateResult.out.DecRef()
	}
	firstOut := firstResult.out
	defer func() {
		if firstOut != nil {
			firstOut.DecRef()
		}
	}()
	releaseInputs()
	if releasedA != 0 || releasedB != 0 {
		t.Errorf("aggregate releases while completed packet is live = A %d, B %d, want both 0", releasedA, releasedB)
	}
	firstOut.DecRef()
	firstOut = nil
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("aggregate releases after completed packet release = A %d, B %d, want both 1", releasedA, releasedB)
	}
}

func TestReassemblyChargesAllMergedOwners(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	releasedSecond := 0
	first := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 8))})
	second := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 8)),
		OnRelease: func() {
			releasedSecond++
		},
	})
	secondResult := &stack.UDPWriteResult{SendBufferCharge: 2000}
	first.GSOOptions.WriteResult = &stack.UDPWriteResult{SendBufferCharge: 1000}
	second.GSOOptions.WriteResult = secondResult
	stack.MergeFragment(first, second)
	second.DecRef()
	fragmenter := MakePacketFragmenter(first, 8, 0)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	cleaned := false
	defer func() {
		if cleaned {
			return
		}
		f.Release()
		fragmenter.Release()
		fragment.DecRef()
		first.DecRef()
	}()
	if out, _, done, err := f.Process(FragmentID{ID: 937}, 0, 7, true, 17, fragment); err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	f.mu.Lock()
	gotSecondCharges := f.udpWriteCharges[secondResult]
	f.mu.Unlock()
	if gotSecondCharges != 1 {
		t.Errorf("second owner charge count = %d, want 1 while its owner remains retained", gotSecondCharges)
	}
	fragmenter.Release()
	fragment.DecRef()
	first.DecRef()
	if releasedSecond != 0 {
		t.Errorf("second owner released while reassembly retains it = %d, want 0", releasedSecond)
	}
	f.Release()
	if releasedSecond != 1 {
		t.Errorf("second owner releases after reassembly release = %d, want 1", releasedSecond)
	}
	cleaned = true
}

func TestUDPWriteChargeIncludesMergedOwners(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	first := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	first.GSOOptions.WriteResult = &stack.UDPWriteResult{SendBufferCharge: 1000}
	second := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	second.GSOOptions.WriteResult = &stack.UDPWriteResult{SendBufferCharge: 2000}
	stack.MergeFragment(first, second)
	second.DecRef()
	f.mu.Lock()
	f.chargeUDPWriteLocked(first)
	charged := f.memSize
	f.unchargeUDPWriteLocked(first)
	remaining := f.memSize
	f.mu.Unlock()
	first.DecRef()
	if charged != 3000 {
		t.Errorf("merged write charge = %d, want 3000", charged)
	}
	if remaining != 0 {
		t.Errorf("memory charge after merged write release = %d, want 0", remaining)
	}
}

type reassemblyProcessResult struct {
	out  *stack.PacketBuffer
	done bool
	err  error
}

func TestReassemblyReleaseBetweenProcessAndCharge(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	aggregate.GSOOptions.WriteResult.SendBufferCharge = 1000
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenter.Release()
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	defer first.DecRef()
	id := FragmentID{ID: 77}
	out, _, done, err := f.Process(id, 0, 999, true, 17, first)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	second, _, _, more := fragmenter.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	defer second.DecRef()
	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	defer func() {
		afterReassemblerProcessHook = nil
	}()
	resultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1000, 1999, false, 17, second)
		resultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for fragment processing")
	}
	f.mu.Lock()
	f.release(f.reassemblers[id], true /* timedOut */)
	f.mu.Unlock()
	close(resume)
	var result reassemblyProcessResult
	select {
	case result = <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for raced Process")
	}
	if result.err != nil || result.out == nil || !result.done {
		t.Fatalf("raced Process = (%p, %t, %v), want completed reassembly", result.out, result.done, result.err)
	}
	result.out.DecRef()
	f.mu.Lock()
	memSize := f.memSize
	charges := len(f.udpWriteCharges)
	reassemblers := len(f.reassemblers)
	f.mu.Unlock()
	if reassemblers != 0 {
		t.Fatalf("reassemblers after release = %d, want 0", reassemblers)
	}
	if memSize != 0 || charges != 0 {
		t.Errorf("released reassembly leaves memSize = %d and UDP write charges = %d, want both 0", memSize, charges)
	}
}

func TestReassemblyReleaseSkipsUnchargedFragment(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	const charge = int64(60000)
	aggregate.GSOOptions.WriteResult.SendBufferCharge = charge

	fragmenterA := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenterA.Release()
	firstA, _, _, more := fragmenterA.BuildNextFragment()
	if !more {
		t.Fatal("first A fragment is also the last")
	}
	idA := FragmentID{ID: 1}
	if out, _, done, err := f.Process(idA, 0, 999, true, 17, firstA); err != nil || out != nil || done {
		t.Fatalf("Process A = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	firstACharge := 2*firstA.MemSize() - int(firstA.Data().Size())
	firstA.DecRef()

	fragmenterB := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenterB.Release()
	firstB, _, _, more := fragmenterB.BuildNextFragment()
	if !more {
		t.Fatal("first B fragment is also the last")
	}
	defer firstB.DecRef()
	idB := FragmentID{ID: 2}
	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	defer func() {
		afterReassemblerProcessHook = nil
	}()
	resultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(idB, 0, 999, true, 17, firstB)
		resultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for fragment B processing")
	}
	f.mu.Lock()
	f.release(f.reassemblers[idB], false /* timedOut */)
	f.mu.Unlock()
	close(resume)
	var result reassemblyProcessResult
	select {
	case result = <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for raced Process B")
	}
	if result.err != nil {
		t.Fatalf("raced Process B error = %v", result.err)
	}
	f.mu.Lock()
	gotMemSize := f.memSize
	gotCharges := f.udpWriteCharges[aggregate.GSOOptions.WriteResult]
	gotReassemblers := len(f.reassemblers)
	_, aliveA := f.reassemblers[idA]
	f.mu.Unlock()
	if !aliveA || gotReassemblers != 1 {
		t.Fatalf("live reassemblers = %d, A alive = %t, want only A", gotReassemblers, aliveA)
	}
	if gotCharges != 1 || gotMemSize != firstACharge+int(charge) {
		t.Errorf("live reassembly charge = %d bytes and %d references, want %d bytes and 1 reference", gotMemSize, gotCharges, firstACharge+int(charge))
	}
}

func TestReassemblyFirstWriteChargeAfterRestore(t *testing.T) {
	clock := faketime.NewManualClock()
	original := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, original); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	original.Release()
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.mu.Lock()
	restoredCharges := restored.udpWriteCharges
	restored.mu.Unlock()
	if restoredCharges == nil {
		t.Fatal("restored charge map was not rebuilt")
	}
	if len(restoredCharges) != 0 {
		t.Errorf("restored charge map entries = %d, want 0", len(restoredCharges))
	}

	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	const charge = int64(60000)
	aggregate.GSOOptions.WriteResult.SendBufferCharge = charge
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenter.Release()
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	defer fragment.DecRef()
	if out, _, done, err := restored.Process(FragmentID{ID: 10}, 0, 999, true, 17, fragment); err != nil || out != nil || done {
		t.Fatalf("Process after restore = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	fragmentCharge := 2*fragment.MemSize() - int(fragment.Data().Size())
	restored.mu.Lock()
	gotMemSize := restored.memSize
	gotCharges := restored.udpWriteCharges[aggregate.GSOOptions.WriteResult]
	restored.mu.Unlock()
	if gotCharges != 1 || gotMemSize != fragmentCharge+int(charge) {
		t.Errorf("first post-restore charge = %d bytes and %d references, want %d bytes and 1 reference", gotMemSize, gotCharges, fragmentCharge+int(charge))
	}
	restored.Release()
	restored.mu.Lock()
	staleCharges := restored.udpWriteCharges[aggregate.GSOOptions.WriteResult]
	finalMemSize := restored.memSize
	restored.mu.Unlock()
	if staleCharges != 0 || finalMemSize != 0 {
		t.Errorf("release leaves %d bytes and %d charge references, want both 0", finalMemSize, staleCharges)
	}
}

func TestReassemblyChargesForwardedAncestor(t *testing.T) {
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.WriteResult.SendBufferCharge = charge
	forwarded := aggregate.DeepCopyForForwarding(64)
	forwardedMemSize := forwarded.MemSize()
	fragmenter := MakePacketFragmenter(forwarded, 1000, 60)
	defer fragmenter.Release()
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	want := int(charge) + forwardedMemSize + 2*fragment.MemSize() - int(fragment.Data().Size())
	f := NewFragmentation(minBlockSize, want, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	out, _, done, err := f.Process(FragmentID{ID: 41}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	fragment.DecRef()
	forwarded.DecRef()
	aggregate.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released while reassembly retains its forwarding chain = %d, want 0", released)
	}
	f.mu.Lock()
	got := f.memSize
	f.mu.Unlock()
	if got != want {
		t.Errorf("reassembly retained bytes = %d, want %d with the stored clone and forwarding ancestor", got, want)
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate release count after reassembly release = %d, want 1", released)
	}
}

type testTimeoutHandler struct {
	pkt *stack.PacketBuffer
}

func (h *testTimeoutHandler) OnReassemblyTimeout(pkt *stack.PacketBuffer) {
	if pkt != nil {
		h.pkt = pkt.Clone()
	}
}

func TestTimeoutHandler(t *testing.T) {
	const (
		proto = 99
	)

	pk1 := pkt(1, "1")
	defer pk1.DecRef()
	pk2 := pkt(1, "2")
	defer pk2.DecRef()

	type processParam struct {
		first uint16
		last  uint16
		more  bool
		pkt   *stack.PacketBuffer
	}

	tests := []struct {
		name      string
		params    []processParam
		wantError bool
		wantPkt   *stack.PacketBuffer
	}{
		{
			name: "onTimeout runs",
			params: []processParam{
				{
					first: 0,
					last:  0,
					more:  true,
					pkt:   pk1,
				},
			},
			wantError: false,
			wantPkt:   pk1,
		},
		{
			name: "no first fragment",
			params: []processParam{
				{
					first: 1,
					last:  1,
					more:  true,
					pkt:   pk1,
				},
			},
			wantError: false,
			wantPkt:   nil,
		},
		{
			name: "second pkt is ignored",
			params: []processParam{
				{
					first: 0,
					last:  0,
					more:  true,
					pkt:   pk1,
				},
				{
					first: 0,
					last:  0,
					more:  true,
					pkt:   pk2,
				},
			},
			wantError: false,
			wantPkt:   pk1,
		},
		{
			name: "invalid args - first is greater than last",
			params: []processParam{
				{
					first: 1,
					last:  0,
					more:  true,
					pkt:   pk1,
				},
			},
			wantError: true,
			wantPkt:   nil,
		},
	}

	id := FragmentID{ID: 0}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := &testTimeoutHandler{pkt: nil}
			defer func() {
				if handler.pkt != nil {
					handler.pkt.DecRef()
				}
			}()

			f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, handler)

			for _, p := range test.params {
				if _, _, _, err := f.Process(id, p.first, p.last, p.more, proto, p.pkt); err != nil && !test.wantError {
					t.Errorf("f.Process error = %s", err)
				}
			}
			if !test.wantError {
				f.mu.Lock()
				r, ok := f.reassemblers[id]
				if ok {
					f.release(r, true)
				}
				f.mu.Unlock()
				if !ok {
					t.Fatal("Reassembler not found")
				}
			}
			switch {
			case handler.pkt != nil && test.wantPkt == nil:
				t.Errorf("got handler.pkt = not nil (pkt.Data = %x), want = nil", handler.pkt.Data().AsRange().ToSlice())
			case handler.pkt == nil && test.wantPkt != nil:
				t.Errorf("got handler.pkt = nil, want = not nil (pkt.Data = %x)", test.wantPkt.Data().AsRange().ToSlice())
			case handler.pkt != nil && test.wantPkt != nil:
				if diff := cmp.Diff(test.wantPkt.Data().AsRange().ToSlice(), handler.pkt.Data().AsRange().ToSlice()); diff != "" {
					t.Errorf("pkt.Data mismatch (-want, +got):\n%s", diff)
				}
			}
		})
	}
}

type pendingPacketsTimeoutHandler struct {
	fragmentation *Fragmentation
}

func (h *pendingPacketsTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	packets := h.fragmentation.PendingUDPWritePackets()
	for _, pkt := range packets {
		pkt.DecRef()
	}
}

func TestTimeoutHandlerCanGatherPendingPackets(t *testing.T) {
	handler := &pendingPacketsTimeoutHandler{}
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, handler)
	handler.fragmentation = f
	p := pkt(1, "1")
	defer p.DecRef()
	id := FragmentID{ID: 42}
	if _, _, done, err := f.Process(id, 0, 0, true, 17, p); err != nil || done {
		t.Fatalf("Process = (done %t, err %v), want incomplete reassembly", done, err)
	}
	released := make(chan struct{})
	go func() {
		f.mu.Lock()
		f.release(f.reassemblers[id], true)
		f.mu.Unlock()
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout handler deadlocked gathering pending packets")
	}
	f.Release()
}

type releaseJobCountingClock struct {
	*faketime.ManualClock
	mu        sync.Mutex
	scheduled int
	fired     int
}

func (c *releaseJobCountingClock) AfterFunc(d time.Duration, f func()) tcpip.Timer {
	c.mu.Lock()
	c.scheduled++
	c.mu.Unlock()
	return c.ManualClock.AfterFunc(d, func() {
		c.mu.Lock()
		c.fired++
		c.mu.Unlock()
		f()
	})
}

func (c *releaseJobCountingClock) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.scheduled, c.fired
}

type blockingReassemblyTimeoutHandler struct {
	entered chan struct{}
	resume  chan struct{}
	mu      sync.Mutex
	calls   int
}

func (h *blockingReassemblyTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	h.mu.Lock()
	h.calls++
	call := h.calls
	h.mu.Unlock()
	if call == 1 {
		close(h.entered)
		<-h.resume
	}
}

func TestReassemblyTimeoutDoesNotDuplicateReleaseJob(t *testing.T) {
	clock := &releaseJobCountingClock{ManualClock: faketime.NewManualClock()}
	handler := &blockingReassemblyTimeoutHandler{entered: make(chan struct{}), resume: make(chan struct{})}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, handler)
	defer f.Release()
	firstA := pkt(1, "A")
	defer firstA.DecRef()
	if _, _, done, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 17, firstA); err != nil || done {
		t.Fatalf("Process A = (done %t, err %v), want incomplete reassembly", done, err)
	}
	advanced := make(chan struct{})
	go func() {
		clock.Advance(reassembleTimeout)
		close(advanced)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reassembly timeout handler")
	}
	firstB := pkt(1, "B")
	defer firstB.DecRef()
	if _, _, done, err := f.Process(FragmentID{ID: 2}, 0, 0, true, 17, firstB); err != nil || done {
		t.Fatalf("Process B = (done %t, err %v), want incomplete reassembly", done, err)
	}
	scheduledDuringTimeout, _ := clock.counts()
	close(handler.resume)
	select {
	case <-advanced:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for release job")
	}
	scheduledAfterTimeout, _ := clock.counts()
	if scheduledDuringTimeout != 2 || scheduledAfterTimeout != 2 {
		t.Errorf("release job schedules = %d during timeout and %d after timeout, want 2 and 2", scheduledDuringTimeout, scheduledAfterTimeout)
	}
	clock.Advance(reassembleTimeout)
	scheduled, fired := clock.counts()
	if scheduled != 2 || fired != 2 {
		t.Errorf("release job schedules and firings = %d and %d, want 2 and 2", scheduled, fired)
	}
}

func TestFragmentSurvivesReleaseJob(t *testing.T) {
	handler := &testTimeoutHandler{pkt: nil}
	c := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, c, handler)
	pkt := pkt(2, "01")
	// Values to Process don't matter except for pkt.
	resPkt, _, _, _ := f.Process(FragmentID{ID: 0}, 0, 1, false, 0, pkt)
	pkt.DecRef()
	// This clears out the references held by the reassembler.
	c.Advance(reassembleTimeout)
	// If Process doesn't give the returned packet its own reference, this will
	// fail.
	resPkt.DecRef()
}
