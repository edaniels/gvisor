// Copyright 2018 The gVisor Authors.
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

package pipe

import (
	"bytes"
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func runTest(tb testing.TB, sizeBytes int64, tester func(ctx context.Context, r, w *vfs.FileDescription)) {
	runTestWithFlags(tb, sizeBytes, 0 /* statusFlags */, tester)
}

// runTestWithFlags runs tester on a pipe of sizeBytes whose ends get
// statusFlags as pipe2(2) gives them.
func runTestWithFlags(tb testing.TB, sizeBytes int64, statusFlags uint32, tester func(ctx context.Context, r, w *vfs.FileDescription)) {
	ctx := contexttest.Context(tb)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("VFS init: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("pipe")
	defer vd.DecRef(ctx)

	vp := NewVFSPipe(false /* isNamed */, sizeBytes)
	r, w, err := vp.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), statusFlags)
	if err != nil {
		tb.Fatalf("ReaderWriterPair failed: %v", err)
	}
	defer r.DecRef(ctx)
	defer w.DecRef(ctx)

	tester(ctx, r, w)
}

func TestPipeRW(t *testing.T) {
	runTest(t, 65536, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		msg := []byte("here's some bytes")
		wantN := int64(len(msg))
		n, err := w.Write(ctx, usermem.BytesIOSequence(msg), vfs.WriteOptions{})
		if n != wantN || err != nil {
			t.Fatalf("Writev: got (%d, %v), wanted (%d, nil)", n, err, wantN)
		}

		buf := make([]byte, len(msg))
		n, err = r.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n != wantN || err != nil || !bytes.Equal(buf, msg) {
			t.Fatalf("Readv: got (%d, %v) %q, wanted (%d, nil) %q", n, err, buf, wantN, msg)
		}
	})
}

func TestPipeReadBlock(t *testing.T) {
	runTest(t, 65536, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		n, err := r.Read(ctx, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{})
		if n != 0 || err != linuxerr.ErrWouldBlock {
			t.Fatalf("Readv: got (%d, %v), wanted (0, %v)", n, err, linuxerr.ErrWouldBlock)
		}
	})
}

func TestPipeWriteBlock(t *testing.T) {
	const atomicIOBytes = 2
	capacity := MinimumPipeSize

	runTest(t, capacity, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		msg := make([]byte, capacity+1)
		n, err := w.Write(ctx, usermem.BytesIOSequence(msg), vfs.WriteOptions{})
		if wantN, wantErr := int64(capacity), linuxerr.ErrWouldBlock; n != wantN || err != wantErr {
			t.Fatalf("Writev: got (%d, %v), wanted (%d, %v)", n, err, wantN, wantErr)
		}
	})
}

func TestPipeWriteUntilEnd(t *testing.T) {
	const atomicIOBytes = 2
	runTest(t, atomicIOBytes, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		msg := []byte("here's some bytes")

		wDone := make(chan struct{})
		rDone := make(chan struct{})
		defer func() {
			// Signal the reader to stop and wait until it does so.
			close(wDone)
			<-rDone
		}()

		go func() {
			defer close(rDone)
			// Read from r until done is closed.
			ctx := contexttest.Context(t)
			buf := make([]byte, len(msg)+1)
			dst := usermem.BytesIOSequence(buf)
			e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
			r.EventRegister(&e)
			defer r.EventUnregister(&e)
			for {
				n, err := r.Read(ctx, dst, vfs.ReadOptions{})
				dst = dst.DropFirst64(n)
				if err == linuxerr.ErrWouldBlock {
					select {
					case <-ch:
						continue
					case <-wDone:
						// We expect to have 1 byte left in dst since len(buf) ==
						// len(msg)+1.
						if dst.NumBytes() != 1 || !bytes.Equal(buf[:len(msg)], msg) {
							t.Errorf("Reader: got %q (%d bytes remaining), wanted %q", buf, dst.NumBytes(), msg)
						}
						return
					}
				}
				if err != nil {
					t.Errorf("Readv: got unexpected error %v", err)
					return
				}
			}
		}()

		src := usermem.BytesIOSequence(msg)
		e, ch := waiter.NewChannelEntry(waiter.WritableEvents)
		w.EventRegister(&e)
		defer w.EventUnregister(&e)
		for src.NumBytes() != 0 {
			n, err := w.Write(ctx, src, vfs.WriteOptions{})
			src = src.DropFirst64(n)
			if err == linuxerr.ErrWouldBlock {
				<-ch
				continue
			}
			if err != nil {
				t.Fatalf("Writev: got (%d, %v)", n, err)
			}
		}
	})
}

func TestLayoutLimitStopsBeforePacketsThatDoNotFit(t *testing.T) {
	stream := func(size int64) pipeSegment { return pipeSegment{size: size} }
	packet := func(size int64) pipeSegment { return pipeSegment{size: size, packet: true} }
	for _, tc := range []struct {
		name        string
		count       int64
		layout      []pipeSegment
		freeBuffers int64
		freeBytes   int64
		want        int64
	}{
		{name: "everything fits", count: 10, layout: []pipeSegment{stream(3), packet(4), packet(3)}, freeBuffers: 3, freeBytes: 100, want: 10},
		{name: "count cuts a packet", count: 5, layout: []pipeSegment{stream(3), packet(4)}, freeBuffers: 2, freeBytes: 100, want: 5},
		{name: "free bytes cut stream data", count: 10, layout: []pipeSegment{stream(10)}, freeBuffers: 1, freeBytes: 4, want: 4},
		{name: "free bytes stop before a packet", count: 10, layout: []pipeSegment{packet(4), packet(4)}, freeBuffers: 2, freeBytes: 6, want: 4},
		{name: "free bytes fit a packet cut by count", count: 6, layout: []pipeSegment{packet(4), packet(4)}, freeBuffers: 2, freeBytes: 6, want: 6},
		{name: "free buffers stop before a packet", count: 10, layout: []pipeSegment{stream(2), packet(4), packet(4)}, freeBuffers: 2, freeBytes: 100, want: 6},
		{name: "no free buffer for the first packet", count: 10, layout: []pipeSegment{packet(4)}, freeBuffers: 0, freeBytes: 100, want: 0},
		{name: "no room for the first packet", count: 10, layout: []pipeSegment{packet(4)}, freeBuffers: 1, freeBytes: 3, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := layoutLimit(tc.count, tc.layout, tc.freeBuffers, tc.freeBytes); got != tc.want {
				t.Errorf("layoutLimit(%d, %v, %d, %d) = %d, want %d", tc.count, tc.layout, tc.freeBuffers, tc.freeBytes, got, tc.want)
			}
		})
	}
}

func TestOrdinaryStreamDoesNotTrackBuffers(t *testing.T) {
	p := newPipe(false /* isNamed */, DefaultPipeSize)
	p.rOpen()
	p.wOpen()
	p.mu.Lock()
	defer p.mu.Unlock()
	write := func() {
		t.Helper()
		if n, err := p.writeLocked(3072, func(dsts safemem.BlockSeq) (uint64, error) {
			return dsts.NumBytes(), nil
		}); n != 3072 || err != nil {
			t.Fatalf("write = (%d, %v), want (3072, nil)", n, err)
		}
		if len(p.segs) != 0 || p.exactBuffers {
			t.Fatalf("ordinary write created buffer metadata: segments %d, exact %v", len(p.segs), p.exactBuffers)
		}
	}
	write()
	write()
	p.consumeLocked(32)
	write()
}

func TestAfterLoadPreservesExactAdmission(t *testing.T) {
	p := newPipe(false /* isNamed */, int64(hostarch.PageSize))
	p.rOpen()
	p.wOpen()
	p.mu.Lock()
	p.exactBuffers = true
	p.mu.Unlock()
	p.afterLoad(contexttest.Context(t))
	p.mu.Lock()
	if !p.exactBuffers {
		t.Fatal("afterLoad cleared exact buffer accounting")
	}
	writeSize := 3 * int64(hostarch.PageSize) / 4
	n, err := p.writeLocked(writeSize, func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	})
	p.mu.Unlock()
	if n != writeSize || err != nil {
		t.Fatalf("first write = (%d, %v), want (%d, nil)", n, err, writeSize)
	}
	if got := p.wReadiness(false /* packet */) & waiter.WritableEvents; got != 0 {
		t.Errorf("ordinary write readiness = %v, want 0", got)
	}
	p.mu.Lock()
	p.consumeLocked(int64(hostarch.PageSize) / 2)
	n, err = p.writeLocked(writeSize, func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	})
	p.mu.Unlock()
	if n != 0 || err != linuxerr.ErrWouldBlock {
		t.Errorf("second write = (%d, %v), want (0, %v)", n, err, linuxerr.ErrWouldBlock)
	}
}

func TestStreamBufferMaterialization(t *testing.T) {
	pageSize := int64(hostarch.PageSize)
	for _, tc := range []struct {
		name          string
		capacityPages int64
		writes        []int64
		readBytes     int64
		wantSizes     []int64
		wantOffsets   []int64
	}{
		{name: "unaligned page writes", capacityPages: 4, writes: []int64{1, pageSize, 1, pageSize}, wantSizes: []int64{1, pageSize, 1, pageSize}, wantOffsets: []int64{0, 0, 0, 0}},
		{name: "merge to page boundary", capacityPages: 3, writes: []int64{1, pageSize - 1, 1, pageSize}, wantSizes: []int64{pageSize, 1, pageSize}, wantOffsets: []int64{0, 0, 0}},
		{name: "repeated partial buffers", capacityPages: 4, writes: []int64{1, 1, pageSize, 1, 1, pageSize}, wantSizes: []int64{2, pageSize, 2, pageSize}, wantOffsets: []int64{0, 0, 0, 0}},
		{name: "multi-page write", capacityPages: 2, writes: []int64{2 * pageSize}, wantSizes: []int64{pageSize, pageSize}, wantOffsets: []int64{0, 0}},
		{name: "partial final buffer", capacityPages: 4, writes: []int64{1, pageSize, 1, pageSize - 1, 1}, wantSizes: []int64{1, pageSize, pageSize, 1}, wantOffsets: []int64{0, 0, 0, 0}},
		{name: "partially consumed first buffer", capacityPages: 2, writes: []int64{pageSize + 100}, readBytes: 100, wantSizes: []int64{pageSize - 100, 100}, wantOffsets: []int64{100, 0}},
		{name: "journal compaction", capacityPages: 2, writes: []int64{1, pageSize, 1}, wantSizes: []int64{1, pageSize, 1}, wantOffsets: []int64{0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPipe(false /* isNamed */, tc.capacityPages*pageSize)
			p.rOpen()
			p.wOpen()
			p.mu.Lock()
			for _, size := range tc.writes {
				if n, err := p.writeLocked(size, func(dsts safemem.BlockSeq) (uint64, error) {
					return dsts.NumBytes(), nil
				}); n != size || err != nil {
					t.Fatalf("write of %d = (%d, %v), want (%d, nil)", size, n, err, size)
				}
			}
			if tc.readBytes > 0 {
				p.consumeLocked(tc.readBytes)
			}
			p.mu.Unlock()
			p.afterLoad(contexttest.Context(t))
			p.mu.Lock()
			defer p.mu.Unlock()
			if err := p.ensureExactBuffersLocked(); err != nil {
				t.Fatalf("ensureExactBuffersLocked: %v", err)
			}
			if len(p.segs) != len(tc.wantSizes) {
				t.Fatalf("materialized %d buffers, want %d: %+v", len(p.segs), len(tc.wantSizes), p.segs)
			}
			var total int64
			for i, seg := range p.segs {
				if seg.size != tc.wantSizes[i] || seg.offset != tc.wantOffsets[i] {
					t.Errorf("buffer %d has size %d and offset %d, want %d and %d", i, seg.size, seg.offset, tc.wantSizes[i], tc.wantOffsets[i])
				}
				total += seg.size
			}
			if total != p.size {
				t.Errorf("buffer sizes sum to %d, pipe size %d", total, p.size)
			}
			if len(p.streamWrites) != 0 {
				t.Errorf("materialization left %d journal entries", len(p.streamWrites))
			}
		})
	}
}

func TestStreamBufferMaterializationPreservesOperationOrder(t *testing.T) {
	pageSize := int64(hostarch.PageSize)
	for _, tc := range []struct {
		name          string
		capacityPages int64
		operations    []int64
	}{
		{name: "read after merged writes", capacityPages: 4, operations: []int64{1, 1, -1}},
		{name: "read drains before later write", capacityPages: 4, operations: []int64{1, -1, 1}},
		{name: "drain during replay then merge", capacityPages: 2, operations: []int64{1, -1, 1, 1}},
		{name: "tail merge after partial read", capacityPages: 4, operations: []int64{pageSize + 100, -100, 1}},
		{name: "consecutive reads before tail merge", capacityPages: 4, operations: []int64{2, 2, -1, -1, 1}},
		{name: "read and write trigger compaction", capacityPages: 2, operations: []int64{1, 1, -1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPipe(false /* isNamed */, tc.capacityPages*pageSize)
			p.rOpen()
			p.wOpen()
			reference := newPipe(false /* isNamed */, tc.capacityPages*pageSize)
			reference.rOpen()
			reference.wOpen()
			for _, operation := range tc.operations {
				reference.mu.Lock()
				reference.exactBuffers = true
				reference.mu.Unlock()
				for _, current := range []*Pipe{&p, &reference} {
					current.mu.Lock()
					if operation > 0 {
						if n, err := current.writeLocked(operation, func(dsts safemem.BlockSeq) (uint64, error) {
							return dsts.NumBytes(), nil
						}); n != operation || err != nil {
							t.Fatalf("write of %d = (%d, %v), want (%d, nil)", operation, n, err, operation)
						}
					} else {
						current.consumeLocked(-operation)
					}
					current.mu.Unlock()
				}
			}
			p.afterLoad(contexttest.Context(t))
			reference.mu.Lock()
			want := append([]pipeSegment(nil), reference.layoutLocked()...)
			wantTailMergeable := reference.tailMergeable
			wantTailEnd := reference.tailEnd
			reference.mu.Unlock()
			p.mu.Lock()
			defer p.mu.Unlock()
			if err := p.ensureExactBuffersLocked(); err != nil {
				t.Fatalf("ensureExactBuffersLocked: %v", err)
			}
			got := p.layoutLocked()
			if len(got) != len(want) {
				t.Fatalf("materialized layout = %+v, exact reference = %+v", got, want)
			}
			var total int64
			for i := range got {
				if got[i] != want[i] {
					t.Errorf("buffer %d = %+v, exact reference = %+v", i, got[i], want[i])
				}
				total += got[i].size
			}
			if total != p.size {
				t.Errorf("buffer sizes sum to %d, pipe size %d", total, p.size)
			}
			if p.tailMergeable != wantTailMergeable || p.tailEnd != wantTailEnd {
				t.Errorf("materialized tail = (%v, %d), exact reference = (%v, %d)", p.tailMergeable, p.tailEnd, wantTailMergeable, wantTailEnd)
			}
			if len(p.streamWrites) != 0 {
				t.Errorf("materialization left %d journal entries", len(p.streamWrites))
			}
		})
	}
}

// writePipeTestLocked writes n bytes and fails the test on a short write or error.
//
// +checklocks:p.mu
func writePipeTestLocked(t *testing.T, p *Pipe, n int64) {
	if got, err := p.writeLocked(n, func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	}); got != n || err != nil {
		t.Fatalf("write = (%d, %v), want (%d, nil)", got, err, n)
	}
}

// runDrainedJournalCycleLocked writes a full journal cycle and drains it.
//
// +checklocks:p.mu
func runDrainedJournalCycleLocked(t *testing.T, p *Pipe, writesPerCycle, writeSize int64) {
	for i := int64(0); i < writesPerCycle; i++ {
		writePipeTestLocked(t, p, writeSize)
	}
	p.consumeLocked(p.size)
}

// TestStreamJournalDrainedCapacityReused holds the pipe lock outside AllocsPerRun
// to exclude lockdep setup from the measurement.
//
// +checklocksignore
func TestStreamJournalDrainedCapacityReused(t *testing.T) {
	p := newPipe(false /* isNamed */, 4*int64(hostarch.PageSize))
	p.rOpen()
	p.wOpen()
	p.mu.Lock()
	defer p.mu.Unlock()
	writesPerCycle := 2*maxBuffers(p.max) - 1
	writeSize := int64(hostarch.PageSize)/2 + 1
	for i := 0; i < 256; i++ {
		runDrainedJournalCycleLocked(t, &p, writesPerCycle, writeSize)
	}
	if got, limit := cap(p.segs), 2*maxBuffers(p.max); int64(got) > limit {
		t.Errorf("segment capacity = %d, want at most %d", got, limit)
	}
	if got, limit := cap(p.streamWrites), maxBuffers(p.max); int64(got) > limit {
		t.Errorf("journal capacity = %d, want at most %d", got, limit)
	}
	if got := testing.AllocsPerRun(20, func() {
		runDrainedJournalCycleLocked(t, &p, writesPerCycle, writeSize)
	}); got != 0 {
		t.Errorf("warm drained journal allocations = %v, want 0", got)
	}
}

// runJournalMetadataCycleLocked writes and consumes each buffer in a journal cycle.
//
// +checklocks:p.mu
func runJournalMetadataCycleLocked(t *testing.T, p *Pipe, bufferCount, pageSize int64) {
	for i := int64(0); i < bufferCount; i++ {
		writePipeTestLocked(t, p, pageSize)
		p.consumeLocked(pageSize)
	}
}

// TestJournalMetadataBoundedAndReused holds the pipe lock outside AllocsPerRun
// to exclude lockdep setup from the measurement.
//
// +checklocksignore
func TestJournalMetadataBoundedAndReused(t *testing.T) {
	p := newPipe(false /* isNamed */, DefaultPipeSize)
	p.rOpen()
	p.wOpen()
	p.mu.Lock()
	defer p.mu.Unlock()
	bufferCount := maxBuffers(p.max)
	pageSize := int64(hostarch.PageSize)
	writePipeTestLocked(t, &p, (bufferCount-1)*pageSize)
	p.materializeStreamBuffersLocked()
	for i := 0; i < 256; i++ {
		runJournalMetadataCycleLocked(t, &p, bufferCount, pageSize)
	}
	if got, limit := cap(p.segs), 2*maxBuffers(p.max); int64(got) > limit {
		t.Errorf("segment capacity = %d, want at most %d", got, limit)
	}
	if got, limit := cap(p.streamWrites), maxBuffers(p.max); int64(got) > limit {
		t.Errorf("journal capacity = %d, want at most %d", got, limit)
	}
	if got := testing.AllocsPerRun(20, func() {
		runJournalMetadataCycleLocked(t, &p, bufferCount, pageSize)
	}); got != 0 {
		t.Errorf("warm journal replay allocations = %v, want 0", got)
	}
}

func TestOrdinaryFullDrainSkipsReadJournalAllocation(t *testing.T) {
	ctx := contexttest.Context(t)
	src := usermem.BytesIOSequence([]byte("ab"))
	newCycle := func(dst usermem.IOSequence, wantJournal []int64) func() {
		readBytes := dst.NumBytes()
		return func() {
			p := newPipe(false /* isNamed */, DefaultPipeSize)
			p.rOpen()
			p.wOpen()
			if n, err := p.Write(ctx, src); n != 2 || err != nil {
				panic(fmt.Sprintf("write = (%d, %v), want (2, nil)", n, err))
			}
			if n, err := p.Read(ctx, dst); n != readBytes || err != nil {
				panic(fmt.Sprintf("read = (%d, %v), want (%d, nil)", n, err, readBytes))
			}
			p.mu.Lock()
			journalMatches := len(p.streamWrites) == len(wantJournal)
			for i, operation := range wantJournal {
				journalMatches = journalMatches && p.streamWrites[i] == operation
			}
			p.mu.Unlock()
			if !journalMatches {
				panic("ordinary read journal mismatch")
			}
			p.Release(ctx)
		}
	}
	partialReadAllocs := testing.AllocsPerRun(20, newCycle(usermem.BytesIOSequence(make([]byte, 1)), []int64{2, -1}))
	fullDrainAllocs := testing.AllocsPerRun(20, newCycle(usermem.BytesIOSequence(make([]byte, 2)), nil))
	if fullDrainAllocs+1 != partialReadAllocs {
		t.Errorf("fresh pipe allocations with full drain = %v, partial read = %v, want full drain one fewer", fullDrainAllocs, partialReadAllocs)
	}
}

func TestPacketWriteAccountsForUnreadStreamBuffer(t *testing.T) {
	p := newPipe(false /* isNamed */, 2*int64(hostarch.PageSize))
	p.rOpen()
	p.wOpen()
	pageSize := int64(hostarch.PageSize)
	p.mu.Lock()
	if n, err := p.writeLocked(pageSize+100, func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	}); n != pageSize+100 || err != nil {
		t.Fatalf("ordinary write = (%d, %v), want (%d, nil)", n, err, pageSize+100)
	}
	p.consumeLocked(100)
	p.mu.Unlock()
	if n, err := p.WritePackets(contexttest.Context(t), usermem.BytesIOSequence(make([]byte, pageSize))); n != 0 || err != linuxerr.ErrWouldBlock {
		t.Fatalf("packet write with two occupied stream buffers = (%d, %v), want (0, %v)", n, err, linuxerr.ErrWouldBlock)
	}
	p.mu.Lock()
	if len(p.segs) != 2 || p.segs[0].offset != 100 || p.segs[0].size != pageSize-100 || p.segs[1].size != 100 {
		t.Fatalf("reconstructed stream buffers are %+v, want offsets 100 and 0 with sizes %d and 100", p.segs, pageSize-100)
	}
	p.consumeLocked(pageSize)
	p.mu.Unlock()
	if n, err := p.WritePackets(contexttest.Context(t), usermem.BytesIOSequence(make([]byte, pageSize))); n != pageSize || err != nil {
		t.Errorf("packet write after draining stream = (%d, %v), want (%d, nil)", n, err, pageSize)
	}
}

func TestLegacyStreamLayoutUnknown(t *testing.T) {
	pageSize := int64(hostarch.PageSize)
	for _, writes := range [][]int64{{1, pageSize, 1, pageSize}, {2, pageSize, pageSize}} {
		p := newPipe(false /* isNamed */, 4*pageSize)
		p.rOpen()
		p.wOpen()
		p.mu.Lock()
		for _, size := range writes {
			if n, err := p.writeLocked(size, func(dsts safemem.BlockSeq) (uint64, error) {
				return dsts.NumBytes(), nil
			}); n != size || err != nil {
				t.Fatalf("write of %d = (%d, %v), want (%d, nil)", size, n, err, size)
			}
		}

		// Simulate a checkpoint without a write journal.
		p.layoutKnown = false
		p.segs = nil
		p.segsHead = 0
		p.streamWrites = nil
		p.packets = 0
		p.exactBuffers = false
		p.mu.Unlock()
		ctx := contexttest.Context(t)
		p.afterLoad(ctx)
		p.mu.Lock()
		if p.layoutKnown || len(p.segs) != 0 {
			t.Fatalf("legacy restore has known %v and %d segments, want false and 0", p.layoutKnown, len(p.segs))
		}
		p.mu.Unlock()
		if err := (&VFSPipeFD{pipe: &p}).CheckDirectIO(); err != linuxerr.EINVAL {
			t.Errorf("CheckDirectIO = %v, want %v", err, linuxerr.EINVAL)
		}
		if n, err := p.WritePackets(ctx, usermem.BytesIOSequence([]byte("p"))); n != 0 || err != linuxerr.EINVAL {
			t.Errorf("packet write = (%d, %v), want (0, %v)", n, err, linuxerr.EINVAL)
		}
		if got := p.wReadiness(true /* packet */) & waiter.WritableEvents; got != 0 {
			t.Errorf("packet write readiness = %v, want 0", got)
		}
		if _, err := p.SetFifoSize(3 * pageSize); err != linuxerr.EBUSY {
			t.Errorf("SetFifoSize = %v, want %v", err, linuxerr.EBUSY)
		}
		p.mu.Lock()
		if n, err := p.writeLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
			return dsts.NumBytes(), nil
		}); n != 1 || err != nil {
			t.Fatalf("ordinary write = (%d, %v), want (1, nil)", n, err)
		}
		if len(p.streamWrites) != 0 {
			t.Errorf("unknown layout recorded %d journal entries", len(p.streamWrites))
		}
		buf := make([]byte, p.size)
		p.mu.Unlock()
		if n, err := p.Read(ctx, usermem.BytesIOSequence(buf)); n != int64(len(buf)) || err != nil {
			t.Fatalf("Read = (%d, %v), want (%d, nil)", n, err, len(buf))
		}
		p.mu.Lock()
		if !p.layoutKnown || p.size != 0 {
			t.Fatalf("drained pipe has known %v and size %d, want true and 0", p.layoutKnown, p.size)
		}
		p.mu.Unlock()
		if err := (&VFSPipeFD{pipe: &p}).CheckDirectIO(); err != nil {
			t.Errorf("CheckDirectIO after drain = %v, want nil", err)
		}
		if n, err := p.WritePackets(ctx, usermem.BytesIOSequence([]byte("p"))); n != 1 || err != nil {
			t.Errorf("packet write after drain = (%d, %v), want (1, nil)", n, err)
		}
	}
}

func TestLegacyLayoutRejectsPipeTransfers(t *testing.T) {
	for _, tc := range []struct {
		name          string
		sourceUnknown bool
		destUnknown   bool
		removeFromSrc bool
	}{
		{name: "splice from unknown source", sourceUnknown: true, removeFromSrc: true},
		{name: "tee from unknown source", sourceUnknown: true, removeFromSrc: false},
		{name: "splice to unknown destination", destUnknown: true, removeFromSrc: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := newPipe(false /* isNamed */, DefaultPipeSize)
			src.mu.Lock()
			src.buf = []byte{'s'}
			src.size = 1
			src.tailMergeable = true
			src.tailEnd = 1
			src.layoutKnown = !tc.sourceUnknown
			src.streamWrites = []int64{1}
			src.rebuildBufferViews()
			src.mu.Unlock()
			dst := newPipe(false /* isNamed */, DefaultPipeSize)
			dst.mu.Lock()
			dst.layoutKnown = !tc.destUnknown
			if tc.destUnknown {
				dst.buf = []byte{'d'}
				dst.size = 1
				dst.rebuildBufferViews()
			}
			dst.mu.Unlock()
			n, err := spliceOrTee(contexttest.Context(t), &VFSPipeFD{pipe: &dst}, &VFSPipeFD{pipe: &src}, 1, tc.removeFromSrc)
			if n != 0 || err != linuxerr.EINVAL {
				t.Fatalf("transfer = (%d, %v), want (0, %v)", n, err, linuxerr.EINVAL)
			}
			wantDstSize := int64(0)
			if tc.destUnknown {
				wantDstSize = 1
			}
			src.mu.Lock()
			srcSize := src.size
			src.mu.Unlock()
			dst.mu.Lock()
			dstSize := dst.size
			dst.mu.Unlock()
			if srcSize != 1 || dstSize != wantDstSize {
				t.Fatalf("transfer mutated source size %d or destination size %d, want 1 and %d", srcSize, dstSize, wantDstSize)
			}
		})
	}
}

func TestUnmergeableWritesBoundAndReleaseBuffers(t *testing.T) {
	p := newPipe(false /* isNamed */, 2*int64(hostarch.PageSize))
	p.rOpen()
	p.wOpen()
	p.mu.Lock()
	defer p.mu.Unlock()
	write := func() (int64, error) {
		return p.writeUnmergeableLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
			return dsts.NumBytes(), nil
		})
	}
	for i := 0; i < 2; i++ {
		if n, err := write(); n != 1 || err != nil {
			t.Fatalf("write %d = (%d, %v), want (1, nil)", i, n, err)
		}
	}
	if n, err := write(); n != 0 || err != linuxerr.ErrWouldBlock {
		t.Errorf("write with no free buffer = (%d, %v), want (0, %v)", n, err, linuxerr.ErrWouldBlock)
	}
	if got := len(p.segs) - p.segsHead; got != 2 {
		t.Errorf("pipe has %d buffer records, want 2", got)
	}
	for i := 0; i < 100; i++ {
		p.consumeLocked(1)
		if n, err := write(); n != 1 || err != nil {
			t.Fatalf("replacement write %d = (%d, %v), want (1, nil)", i, n, err)
		}
		if got := len(p.segs); got > 4 {
			t.Fatalf("iteration %d retained %d buffer records, want at most 4", i, got)
		}
	}
	p.consumeLocked(2)
	if len(p.segs) != 0 {
		t.Errorf("drained pipe retained %d buffer records", len(p.segs))
	}
	if cap(p.segs) > 4 {
		t.Errorf("drained pipe retained segment capacity %d, want at most 4", cap(p.segs))
	}
	if p.exactBuffers {
		t.Errorf("drained pipe still uses exact buffer accounting")
	}
}

func TestNonPageCapacityReadiness(t *testing.T) {
	p := newPipe(false /* isNamed */, int64(hostarch.PageSize)+1)
	p.rOpen()
	p.wOpen()
	p.mu.Lock()
	n, err := p.writeLocked(int64(hostarch.PageSize), func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	})
	p.mu.Unlock()
	if n != int64(hostarch.PageSize) || err != nil {
		t.Fatalf("page write = (%d, %v), want (%d, nil)", n, err, hostarch.PageSize)
	}
	if got := p.wReadiness(false /* packet */) & waiter.WritableEvents; got == 0 {
		t.Errorf("ordinary write readiness = 0, want writable")
	}
	if got := p.wReadiness(true /* packet */) & waiter.WritableEvents; got != 0 {
		t.Errorf("packet write readiness = %v, want 0", got)
	}
	p.mu.Lock()
	n, err = p.writeLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	})
	p.mu.Unlock()
	if n != 1 || err != nil {
		t.Errorf("one-byte ordinary write = (%d, %v), want (1, nil)", n, err)
	}
}

func TestOrdinaryWritesUseExactBufferAdmission(t *testing.T) {
	for _, mergeable := range []bool{false, true} {
		t.Run(fmt.Sprintf("mergeable=%v", mergeable), func(t *testing.T) {
			p := newPipe(false /* isNamed */, 2*int64(hostarch.PageSize))
			p.rOpen()
			p.wOpen()
			p.mu.Lock()
			for i := 0; i < 2; i++ {
				if mergeable && i == 1 {
					if n, err := p.writeLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
						return dsts.NumBytes(), nil
					}); n != 1 || err != nil {
						t.Fatalf("mergeable write = (%d, %v), want (1, nil)", n, err)
					}
				} else if n, err := p.writeUnmergeableLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
					return dsts.NumBytes(), nil
				}); n != 1 || err != nil {
					t.Fatalf("unmergeable write = (%d, %v), want (1, nil)", n, err)
				}
			}
			n, err := p.writeLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
				return dsts.NumBytes(), nil
			})
			p.mu.Unlock()
			if mergeable {
				if n != 1 || err != nil {
					t.Errorf("write with mergeable tail = (%d, %v), want (1, nil)", n, err)
				}
			} else if n != 0 || err != linuxerr.ErrWouldBlock {
				t.Errorf("write with unmergeable tail = (%d, %v), want (0, %v)", n, err, linuxerr.ErrWouldBlock)
			}
			if got := p.wReadiness(false /* packet */) & waiter.WritableEvents; got != 0 {
				t.Errorf("ordinary write readiness = %v, want 0", got)
			}
			p.mu.Lock()
			if got := len(p.segs) - p.segsHead; got != 2 {
				t.Errorf("pipe has %d buffers, want 2", got)
			}
			p.mu.Unlock()
		})
	}
}

func TestOrdinaryReadinessAfterPacket(t *testing.T) {
	p := newPipe(false /* isNamed */, int64(hostarch.PageSize))
	p.rOpen()
	p.wOpen()
	if n, err := p.WritePackets(contexttest.Context(t), usermem.BytesIOSequence([]byte("p"))); n != 1 || err != nil {
		t.Fatalf("WritePackets = (%d, %v), want (1, nil)", n, err)
	}
	if got := p.wReadiness(false /* packet */) & waiter.WritableEvents; got != 0 {
		t.Errorf("ordinary write readiness with a full packet = %v, want 0", got)
	}
	p.mu.Lock()
	if n, err := p.writeLocked(1, func(dsts safemem.BlockSeq) (uint64, error) {
		return dsts.NumBytes(), nil
	}); n != 0 || err != linuxerr.ErrWouldBlock {
		t.Errorf("ordinary write with a full packet = (%d, %v), want (0, %v)", n, err, linuxerr.ErrWouldBlock)
	}
	p.mu.Unlock()
}

// // packetOp is a write of packet id, or a read that wants packet id, to or
// from a packet mode pipe. A read that wants id -1 finds the pipe empty.
type packetOp struct {
	write bool
	id    int

	// readSize is the size of a read's buffer, or zero for a page.
	readSize int
}

// packetSize returns the size of packet id.
func packetSize(id int) int {
	return 1 + id*37%300
}

// interleavedPacketOps returns ops that write two packets and read one
// packet, rounds times, and then read the packets that are left.
func interleavedPacketOps(rounds int) []packetOp {
	var ops []packetOp
	for i := 0; i < rounds; i++ {
		ops = append(ops, packetOp{write: true, id: 2 * i}, packetOp{write: true, id: 2*i + 1}, packetOp{id: i})
	}
	for i := rounds; i < 2*rounds; i++ {
		ops = append(ops, packetOp{id: i})
	}
	return append(ops, packetOp{id: -1})
}

// steadyPacketOps returns ops that write queued packets, then write one
// packet and read one packet rounds times, and then read the packets that
// are left.
func steadyPacketOps(queued, rounds int) []packetOp {
	var ops []packetOp
	for i := 0; i < queued; i++ {
		ops = append(ops, packetOp{write: true, id: i})
	}
	for i := 0; i < rounds; i++ {
		ops = append(ops, packetOp{write: true, id: queued + i}, packetOp{id: i})
	}
	for i := rounds; i < queued+rounds; i++ {
		ops = append(ops, packetOp{id: i})
	}
	return append(ops, packetOp{id: -1})
}

func TestPacketReadsReturnPacketsInOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		ops  []packetOp
	}{
		{name: "writes then reads", ops: []packetOp{
			{write: true, id: 0}, {write: true, id: 1}, {write: true, id: 2},
			{id: 0}, {id: 1}, {id: 2}, {id: -1},
		}},
		{name: "short reads discard the rest of each packet", ops: []packetOp{
			{write: true, id: 3}, {write: true, id: 4}, {write: true, id: 5},
			{id: 3, readSize: 2}, {id: 4, readSize: 5}, {id: 5}, {id: -1},
		}},
		{name: "reads interleaved with writes", ops: interleavedPacketOps(15)},
		{name: "steady state with packets queued", ops: steadyPacketOps(8, 200)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runTestWithFlags(t, DefaultPipeSize, linux.O_DIRECT, func(ctx context.Context, r, w *vfs.FileDescription) {
				for i, op := range tc.ops {
					if op.write {
						data := bytes.Repeat([]byte{byte(op.id)}, packetSize(op.id))
						if n, err := w.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{}); n != int64(len(data)) || err != nil {
							t.Fatalf("op %d: Write of packet %d = (%d, %v), want (%d, nil)", i, op.id, n, err, len(data))
						}
						continue
					}
					readSize := op.readSize
					if readSize == 0 {
						readSize = int(hostarch.PageSize)
					}
					buf := make([]byte, readSize)
					n, err := r.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
					if op.id < 0 {
						if err != linuxerr.ErrWouldBlock {
							t.Fatalf("op %d: Read = (%d, %v), want (0, %v)", i, n, err, linuxerr.ErrWouldBlock)
						}
						continue
					}
					want := bytes.Repeat([]byte{byte(op.id)}, min(packetSize(op.id), readSize))
					if err != nil || !bytes.Equal(buf[:n], want) {
						t.Fatalf("op %d: Read = (%d, %v) %v, want packet %d %v", i, n, err, buf[:n], op.id, want)
					}
				}
			})
		})
	}
}

// BenchmarkPipeSmallReadsOfLargeWrites measures 32-byte reads from a pipe that
// 3072-byte writes fill, each of which starts a new partly filled buffer in
// Linux. Each iteration is one read, and the writes that refill the pipe once
// it is empty.
func BenchmarkPipeSmallReadsOfLargeWrites(b *testing.B) {
	for _, mode := range []struct {
		name        string
		statusFlags uint32
	}{
		{name: "stream", statusFlags: 0},
		{name: "packet", statusFlags: linux.O_DIRECT},
	} {
		for _, capacity := range []int64{64 << 10, 1 << 20} {
			b.Run(fmt.Sprintf("mode=%s/capacity=%d", mode.name, capacity), func(b *testing.B) {
				runTestWithFlags(b, capacity, mode.statusFlags, func(ctx context.Context, r, w *vfs.FileDescription) {
					src := usermem.BytesIOSequence(make([]byte, 3072))
					dst := usermem.BytesIOSequence(make([]byte, 32))
					fill := func() {
						for {
							if _, err := w.Write(ctx, src, vfs.WriteOptions{}); err != nil {
								if err != linuxerr.ErrWouldBlock {
									b.Fatalf("Write: %v", err)
								}
								return
							}
						}
					}
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						_, err := r.Read(ctx, dst, vfs.ReadOptions{})
						if err == linuxerr.ErrWouldBlock {
							fill()
							_, err = r.Read(ctx, dst, vfs.ReadOptions{})
						}
						if err != nil {
							b.Fatalf("Read: %v", err)
						}
					}
				})
			})
		}
	}
}
