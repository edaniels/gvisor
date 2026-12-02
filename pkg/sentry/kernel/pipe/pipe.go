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

// Package pipe provides a pipe implementation.
package pipe

import (
	"fmt"
	"io"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Pipe sizes that depend on the page size, which is only known at runtime on
// some architectures.
var (
	// MinimumPipeSize is a hard limit of the minimum size of a pipe.
	// It corresponds to fs/pipe.c:pipe_min_size.
	MinimumPipeSize = int64(hostarch.PageSize)

	// DefaultPipeSize is the system-wide default size of a pipe in bytes.
	// It corresponds to pipe_fs_i.h:PIPE_DEF_BUFFERS.
	DefaultPipeSize = 16 * int64(hostarch.PageSize)
)

const (
	// MaximumPipeSize is a hard limit on the maximum size of a pipe.
	// It corresponds to fs/pipe.c:pipe_max_size.
	MaximumPipeSize = 1048576

	// atomicIOBytes is the maximum number of bytes that the pipe will
	// guarantee atomic reads or writes atomically.
	// It corresponds to limits.h:PIPE_BUF.
	atomicIOBytes = 4096
)

// waitReaders is a wrapper around Pipe.
//
// This is used for ctx.Block operations that require the synchronization of
// readers and writers, along with the careful grabbing and releasing of locks.
type waitReaders Pipe

// Readiness implements waiter.Waitable.Readiness.
func (wq *waitReaders) Readiness(mask waiter.EventMask) waiter.EventMask {
	return ((*Pipe)(wq)).rwReadiness(false /* packet */) & mask
}

// EventRegister implements waiter.Waitable.EventRegister.
func (wq *waitReaders) EventRegister(e *waiter.Entry) error {
	((*Pipe)(wq)).queue.EventRegister(e)

	// Notify synchronously.
	if ((*Pipe)(wq)).HasReaders() {
		e.NotifyEvent(waiter.EventInternal)
	}

	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (wq *waitReaders) EventUnregister(e *waiter.Entry) {
	((*Pipe)(wq)).queue.EventUnregister(e)
}

// waitWriters is a wrapper around Pipe.
//
// This is used for ctx.Block operations that require the synchronization of
// readers and writers, along with the careful grabbing and releasing of locks.
type waitWriters Pipe

// Readiness implements waiter.Waitable.Readiness.
func (wq *waitWriters) Readiness(mask waiter.EventMask) waiter.EventMask {
	return ((*Pipe)(wq)).rwReadiness(false /* packet */) & mask
}

// EventRegister implements waiter.Waitable.EventRegister.
func (wq *waitWriters) EventRegister(e *waiter.Entry) error {
	((*Pipe)(wq)).queue.EventRegister(e)

	// Notify synchronously.
	if ((*Pipe)(wq)).HasWriters() {
		e.NotifyEvent(waiter.EventInternal)
	}

	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (wq *waitWriters) EventUnregister(e *waiter.Entry) {
	((*Pipe)(wq)).queue.EventUnregister(e)
}

// Pipe is an encapsulation of a platform-independent pipe.
// It manages a buffered byte queue shared between a reader/writer
// pair.
//
// +stateify savable
type Pipe struct {
	// queue is the waiter queue.
	queue waiter.Queue

	// isNamed indicates whether this is a named pipe.
	//
	// This value is immutable.
	isNamed bool

	// The number of active readers for this pipe.
	readers atomicbitops.Int32

	// The total number of readers for this pipe.
	totalReaders atomicbitops.Int32

	// The number of active writers for this pipe.
	writers atomicbitops.Int32

	// writerGeneration advances on each writer open, like Linux's
	// pipe_inode_info.w_counter in fs/pipe.c. wOpen holds mu so that FIFO
	// readers in rOpen and rReadinessLocked see both writer counters together.
	writerGeneration atomicbitops.Int32

	// mu protects all pipe internal state below.
	mu pipeMutex `state:"nosave"`

	// buf holds the pipe's data. buf is a circular buffer; the first valid
	// byte in buf is at offset off, and the pipe contains size valid bytes.
	// bufBlocks contains two identical safemem.Blocks representing buf; this
	// avoids needing to heap-allocate a new safemem.Block slice when buf is
	// resized. bufBlockSeq is a safemem.BlockSeq representing bufBlocks.
	//
	// +checklocks:mu
	buf []byte
	// +checklocks:mu
	bufBlocks [2]safemem.Block `state:"nosave"`
	// +checklocks:mu
	bufBlockSeq safemem.BlockSeq `state:"nosave"`
	// +checklocks:mu
	off int64
	// +checklocks:mu
	size int64

	// max is the maximum size of the pipe in bytes. When this max has been
	// reached, writers will get EWOULDBLOCK.
	//
	// +checklocks:mu
	max int64

	// segs[segsHead:] describes occupied buffers, oldest first. When
	// exactBuffers is false, it is the last materialized ordinary-stream
	// snapshot and streamWrites describes operations since that snapshot. When
	// exactBuffers is true, the sizes of segs[segsHead:]
	// sum to size. segs[:segsHead] holds buffers that reads have consumed, which
	// consumeSegsLocked drops once they outnumber the others.
	//
	// +checklocks:mu
	segs []pipeSegment
	// +checklocks:mu
	segsHead int

	// streamWrites holds ordinary stream operations since the last materialized
	// snapshot in order. Positive entries are write sizes and negative entries
	// are read sizes.
	//
	// +checklocks:mu
	streamWrites []int64

	// packets is the number of packets in segs[segsHead:]. Each packet takes
	// one of the page-sized buffers that Linux would use for the pipe's
	// contents.
	//
	// +checklocks:mu
	packets int64

	// layoutKnown is true when the current buffer layout is known exactly or
	// can be materialized from the ordered stream-operation journal. It is false
	// for journal-free restored stream data.
	//
	// +checklocks:mu
	layoutKnown bool

	// exactBuffers is true while buffer identities in segs determine packet
	// admission, write readiness, and pipe resizing. Packet and unmergeable
	// writes and pipe-to-pipe transfers set it, and draining the pipe clears
	// it. Otherwise, buffersLocked uses the ordinary stream byte-capacity
	// approximation.
	//
	// +checklocks:mu
	exactBuffers bool

	// tailMergeable and tailEnd describe the last of the page-sized buffers
	// that Linux would use for the pipe's contents. tailMergeable is true if
	// the last buffer holds stream data that a later write may append to,
	// and tailEnd is where the data in the last buffer ends within its page.
	// Linux appends the first len % PAGE_SIZE bytes of a write, in packet
	// mode or not, to the last buffer as stream data if it is mergeable and
	// has room for them.
	//
	// +checklocks:mu
	tailMergeable bool
	// +checklocks:mu
	tailEnd int64
}

// pipeSegment describes one logical page-sized buffer in a Pipe.
//
// +stateify savable
type pipeSegment struct {
	// size is the number of bytes left in the buffer.
	size int64

	// offset is where the remaining bytes start in the page.
	offset int64

	// end is where the bytes in the buffer end in the page.
	end int64

	// packet is true if the buffer is one packet. A read returns at most one
	// packet, and discards the part of the packet that it does not return.
	// See pipe(7).
	packet bool

	// mergeable is true if a later write may append to the buffer.
	mergeable bool
}

// NewPipe initializes and returns a pipe.
//
// N.B. The size will be bounded.
func NewPipe(isNamed bool, sizeBytes int64) *Pipe {
	p := newPipe(isNamed, sizeBytes)
	return &p
}

func newPipe(isNamed bool, sizeBytes int64) Pipe {
	return Pipe{
		isNamed:          isNamed,
		writerGeneration: atomicbitops.FromInt32(initialWriterGeneration(isNamed)),
		max:              min(max(sizeBytes, MinimumPipeSize), MaximumPipeSize),
		layoutKnown:      true,
	}
}

// Linux starts a FIFO at generation 1, distinct from the zero stored by
// readers that do not suppress hangups. An anonymous pipe reaches generation
// 1 when ReaderWriterPair opens its initial writer.
func initialWriterGeneration(isNamed bool) int32 {
	if isNamed {
		return 1
	}
	return 0
}

// peekLocked passes the first count bytes in the pipe, starting at offset off,
// to f and returns its result. If fewer than count bytes are available, the
// safemem.BlockSeq passed to f will be less than count bytes in length.
//
// peekLocked does not mutate the pipe; if the read consumes bytes from the
// pipe, then the caller is responsible for calling p.consumeLocked() and
// p.queue.Notify(waiter.WritableEvents). (The latter must be called with p.mu
// unlocked.)
//
// Preconditions:
//   - This pipe must have readers.
//   - off <= p.size.
//
// +checklocks:p.mu
func (p *Pipe) peekLocked(off, count int64, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	srcs, err := p.readableBlocksLocked(off, count)
	if srcs.IsEmpty() {
		return 0, err
	}
	n, err := f(srcs)
	return int64(n), err
}

// readableBlocksLocked returns a view of up to count bytes starting at off.
// The view is valid only while p.mu is held.
//
// Preconditions: as for peekLocked.
//
// +checklocks:p.mu
func (p *Pipe) readableBlocksLocked(off, count int64) (safemem.BlockSeq, error) {
	// Don't block for a zero-length read even if the pipe is empty.
	if count == 0 {
		return safemem.BlockSeq{}, nil
	}

	// Limit the amount of data read to the amount of data in the pipe.
	if rem := p.size - off; count > rem {
		if rem == 0 {
			if !p.HasWriters() {
				return safemem.BlockSeq{}, io.EOF
			}
			return safemem.BlockSeq{}, linuxerr.ErrWouldBlock
		}
		count = rem
	}

	// Prepare the view of the data to be read.
	pipeOff := p.off + off
	if max := int64(len(p.buf)); pipeOff >= max {
		pipeOff -= max
	}
	return p.bufBlockSeq.DropFirst64(uint64(pipeOff)).TakeFirst64(uint64(count)), nil
}

// consumeLocked consumes the first n bytes in the pipe, such that they will no
// longer be visible to future reads.
//
// Preconditions:
//   - The pipe must contain at least n bytes.
//
// +checklocks:p.mu
func (p *Pipe) consumeLocked(n int64) {
	if p.exactBuffers {
		p.consumeSegsLocked(n)
	} else if p.layoutKnown && n != p.size {
		if len(p.streamWrites) > 0 && p.streamWrites[len(p.streamWrites)-1] < 0 {
			p.streamWrites[len(p.streamWrites)-1] -= n
		} else {
			p.addStreamReadLocked(n)
		}
	}
	p.off += n
	if max := int64(len(p.buf)); p.off >= max {
		p.off -= max
	}
	p.size -= n
	if p.size == 0 {
		p.layoutKnown = true
		p.segs = p.segs[:0]
		p.segsHead = 0
		p.streamWrites = p.streamWrites[:0]
		p.tailMergeable = false
		p.tailEnd = 0
	}
}

// writeLocked passes a safemem.BlockSeq representing the first count bytes of
// unused space in the pipe to f and returns the result. If fewer than count
// bytes are free, the safemem.BlockSeq passed to f will be less than count
// bytes in length. If the pipe is full or otherwise cannot accommodate a write
// of any number of bytes up to count, writeLocked returns ErrWouldBlock
// without calling f.
//
// Unlike peekLocked, writeLocked assumes that f returns the number of bytes
// written to the pipe, and increases the number of bytes stored in the pipe
// accordingly. Callers are still responsible for calling
// p.queue.Notify(waiter.ReadableEvents) with p.mu unlocked.
//
// +checklocks:p.mu
func (p *Pipe) writeLocked(count int64, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	return p.writeSegLocked(count, false /* packet */, f)
}

// writeSegLocked writes like writeLocked, as stream data if packet is false.
// If packet is true, the bytes written are one packet, which writeSegLocked
// writes whole or not at all. If packet is true, count must be at most p.max.
//
// +checklocks:p.mu
func (p *Pipe) writeSegLocked(count int64, packet bool, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	if !packet {
		if p.exactBuffers && p.max == maxBuffers(p.max)*int64(hostarch.PageSize) {
			pageSize := int64(hostarch.PageSize)
			if chars := count % pageSize; chars != 0 && p.canMergeLocked(chars) {
				merged, err := p.copyInLocked(chars, false /* whole */, false /* needsBuffer */, f)
				p.addStreamWriteLocked(merged)
				if merged != chars || err != nil {
					return merged, err
				}
				count -= chars
				if count == 0 {
					return merged, nil
				}
				done, err := p.copyInLocked(count, false /* whole */, true /* needsBuffer */, f)
				p.addStreamWriteLocked(done)
				return merged + done, err
			}
			done, err := p.copyInLocked(count, false /* whole */, true /* needsBuffer */, f)
			p.addStreamWriteLocked(done)
			return done, err
		}
		done, err := p.copyInLocked(count, false /* whole */, false /* needsBuffer */, f)
		p.addStreamWriteLocked(done)
		return done, err
	}
	if err := p.ensureExactBuffersLocked(); err != nil {
		return 0, err
	}
	done, err := p.copyInLocked(count, true /* whole */, true /* needsBuffer */, f)
	p.addWriteLocked(done, true /* packet */)
	return done, err
}

// writeMergedLocked writes count bytes of a packet mode write as stream data
// that Linux appends to the last buffer of the pipe. It writes them whole or
// not at all. A partial copy returns its error, or EFAULT if there is none,
// and appends nothing.
//
// +checklocks:p.mu
func (p *Pipe) writeMergedLocked(count int64, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	done, err := p.copyInLocked(count, true /* whole */, false /* needsBuffer */, f)
	p.addStreamWriteLocked(done)
	return done, err
}

// writeSplicedLocked writes like writeLocked the bytes that a splice or tee
// moves from another pipe, whose buffers at the start of that pipe are layout.
// The bytes keep their packet boundaries, and a packet cut short by count
// stays a packet. It uses buffersLocked to limit the transfer to available
// buffers, and stops before a packet that does not fit in the pipe's free
// space. It returns ErrWouldBlock if the first packet does not fit, and EPIPE
// if the pipe has no readers. The caller records the state of the pipe's last
// buffer with finishSpliceLocked or finishTeeLocked.
//
// +checklocks:p.mu
func (p *Pipe) writeSplicedLocked(count int64, layout []pipeSegment, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	if len(layout) > 0 {
		if err := p.ensureExactBuffersLocked(); err != nil {
			return 0, err
		}
	}
	if len(layout) == 0 {
		done, err := p.copyInLocked(count, false /* whole */, false /* needsBuffer */, f)
		p.addSplicedBuffersLocked(done, layout)
		return done, err
	}
	count = layoutLimit(count, layout, maxBuffers(p.max)-p.buffersLocked(), p.max-p.size)
	if count == 0 {
		if !p.HasReaders() {
			return 0, unix.EPIPE
		}
		return 0, linuxerr.ErrWouldBlock
	}
	done, err := p.copyInLocked(count, false /* whole */, false /* needsBuffer */, f)
	p.addSplicedBuffersLocked(done, layout)
	return done, err
}

// writeUnmergeableLocked writes like writeLocked, as stream data in new
// buffers that later writes don't append to, as Linux's splice_read
// implementations add the data that a splice from a file that is not a pipe
// moves.
//
// +checklocks:p.mu
func (p *Pipe) writeUnmergeableLocked(count int64, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	if count > 0 {
		if err := p.ensureExactBuffersLocked(); err != nil {
			return 0, err
		}
	}
	done, err := p.copyInLocked(count, false /* whole */, true /* needsBuffer */, f)
	p.addUnmergeableWriteLocked(done)
	return done, err
}

// setTailLocked sets the state of the last of the page-sized buffers that
// Linux would use for the pipe's contents, which tailMergeable and tailEnd
// describe.
//
// +checklocks:p.mu
func (p *Pipe) setTailLocked(mergeable bool, end int64) {
	p.tailMergeable = mergeable
	p.tailEnd = end
	if p.segsHead < len(p.segs) {
		last := &p.segs[len(p.segs)-1]
		last.mergeable = mergeable
		last.end = end
	}
}

// ensureExactBuffersLocked materializes the current buffer layout before exact
// buffer accounting starts. It returns EINVAL if the layout is unknown.
//
// +checklocks:p.mu
func (p *Pipe) ensureExactBuffersLocked() error {
	if !p.layoutKnown && p.size > 0 {
		return linuxerr.EINVAL
	}
	if p.exactBuffers {
		return nil
	}
	p.materializeStreamBuffersLocked()
	p.exactBuffers = true
	return nil
}

// materializeStreamBuffersLocked applies ordinary writes and reads since the
// last snapshot to that snapshot.
//
// +checklocks:p.mu
func (p *Pipe) materializeStreamBuffersLocked() {
	if p.segsHead < len(p.segs) {
		last := &p.segs[len(p.segs)-1]
		p.tailMergeable = last.mergeable
		p.tailEnd = last.end
	} else {
		p.tailMergeable = false
		p.tailEnd = 0
	}
	for _, operation := range p.streamWrites {
		if operation > 0 {
			p.addWriteLocked(operation, false /* packet */)
			continue
		}
		p.consumeSegsLocked(-operation)
	}
	p.streamWrites = p.streamWrites[:0]
}

// addStreamReadLocked records an ordinary stream read in the ordered journal.
//
// +checklocks:p.mu
func (p *Pipe) addStreamReadLocked(n int64) {
	if n == 0 {
		return
	}
	p.streamWrites = append(p.streamWrites, -n)
	if int64(len(p.streamWrites)) >= maxBuffers(p.max) {
		p.materializeStreamBuffersLocked()
	}
}

// addStreamWriteLocked records an ordinary stream write without allocating
// page metadata while the pipe has no exact layout.
//
// +checklocks:p.mu
func (p *Pipe) addStreamWriteLocked(n int64) {
	if !p.layoutKnown {
		p.addTailLocked(n)
		return
	}
	if !p.exactBuffers {
		if n > 0 {
			p.streamWrites = append(p.streamWrites, n)
			p.addTailLocked(n)
			if int64(len(p.streamWrites)) >= maxBuffers(p.max) {
				p.materializeStreamBuffersLocked()
			}
		}
		return
	}
	p.addWriteLocked(n, false /* packet */)
}

// addTailLocked updates the state of the last buffer for a stream write of n
// bytes.
//
// +checklocks:p.mu
func (p *Pipe) addTailLocked(n int64) {
	if n == 0 {
		return
	}
	pageSize := int64(hostarch.PageSize)
	if chars := n % pageSize; chars != 0 && p.canMergeLocked(chars) {
		p.tailEnd += chars
		n -= chars
		if n == 0 {
			return
		}
	}
	p.tailMergeable = true
	p.tailEnd = n % pageSize
	if p.tailEnd == 0 {
		p.tailEnd = pageSize
	}
}

// copyInLocked passes a safemem.BlockSeq representing the first count bytes
// of unused space in the pipe to f, increases the pipe's size by the number
// of bytes f returns and returns that number. If whole is true or count is at
// most PIPE_BUF, it returns ErrWouldBlock without calling f unless the pipe
// has room for all count bytes. If whole is true and f copies fewer than
// count bytes, it writes none of them and returns f's error, or EFAULT if f
// returned no error. If needsBuffer is true, it limits count to the available
// pipe buffers and returns ErrWouldBlock when no buffer is available. It
// returns ErrWouldBlock without calling f if the pipe is full, and EPIPE if
// the pipe has no readers.
//
// +checklocks:p.mu
func (p *Pipe) copyInLocked(count int64, whole, needsBuffer bool, f func(safemem.BlockSeq) (uint64, error)) (int64, error) {
	// Can't write to a pipe with no readers.
	if !p.HasReaders() {
		return 0, unix.EPIPE
	}

	avail := p.max - p.size
	if avail == 0 || p.packetsFullLocked() {
		return 0, linuxerr.ErrWouldBlock
	}
	short := false
	if count > avail {
		// POSIX requires that a write smaller than atomicIOBytes
		// (PIPE_BUF) be atomic, but requires no atomicity for writes
		// larger than this. A packet is always written whole.
		if count <= atomicIOBytes || whole {
			return 0, linuxerr.ErrWouldBlock
		}
		count = avail
		short = true
	}
	if needsBuffer {
		freeBuffers := maxBuffers(p.max) - p.buffersLocked()
		if freeBuffers <= 0 {
			return 0, linuxerr.ErrWouldBlock
		}
		bufferAvail := freeBuffers * int64(hostarch.PageSize)
		if count > bufferAvail {
			if count <= atomicIOBytes || whole {
				return 0, linuxerr.ErrWouldBlock
			}
			count = bufferAvail
			short = true
		}
	}

	// Ensure that the buffer is big enough.
	if newLen, oldCap := p.size+count, int64(len(p.buf)); newLen > oldCap {
		// Allocate a new buffer.
		newCap := oldCap * 2
		if oldCap == 0 {
			newCap = 8 // arbitrary; sending individual integers across pipes is relatively common
		}
		for newLen > newCap {
			newCap *= 2
		}
		if newCap > p.max {
			newCap = p.max
		}
		newBuf := make([]byte, newCap)
		// Copy the old buffer's contents to the beginning of the new one.
		safemem.CopySeq(
			safemem.BlockSeqOf(safemem.BlockFromSafeSlice(newBuf)),
			p.bufBlockSeq.DropFirst64(uint64(p.off)).TakeFirst64(uint64(p.size)))
		// Switch to the new buffer.
		p.buf = newBuf
		p.rebuildBufferViews()
		p.off = 0
	}

	// Prepare the view of the space to be written.
	woff := p.off + p.size
	if woff >= int64(len(p.buf)) {
		woff -= int64(len(p.buf))
	}
	bs := p.bufBlockSeq.DropFirst64(uint64(woff)).TakeFirst64(uint64(count))

	// Perform the write.
	doneU64, err := f(bs)
	done := int64(doneU64)
	if whole && done < count {
		// A packet is written whole or not at all. A partial copy returns
		// EFAULT and writes nothing when no other error is reported.
		if err == nil {
			err = linuxerr.EFAULT
		}
		return 0, err
	}
	p.size += done
	if done < count || err != nil {
		return done, err
	}

	// If we shortened the write, adjust the returned error appropriately.
	if short {
		return done, linuxerr.ErrWouldBlock
	}

	return done, nil
}

// rebuildBufferViews reconnects the safemem views to the current buffer
// after growth or checkpoint restore.
//
// +checklocks:p.mu
func (p *Pipe) rebuildBufferViews() {
	p.bufBlocks[0] = safemem.BlockFromSafeSlice(p.buf)
	p.bufBlocks[1] = p.bufBlocks[0]
	p.bufBlockSeq = safemem.BlockSeqFromSlice(p.bufBlocks[:])
}

// rOpen registers a reader and reports the writer generation and whether a
// writer was present. A FIFO reader uses that snapshot to distinguish a
// writer that closed before registration from one that closed afterward.
func (p *Pipe) rOpen() (generation int32, hasWriter bool) {
	defer p.queue.Notify(waiter.EventInternal)
	if p.isNamed {
		p.mu.Lock()
		defer p.mu.Unlock()
	}
	p.readers.Add(1)
	p.totalReaders.Add(1)
	return p.writerGeneration.Load(), p.HasWriters()
}

// wOpen signals a new writer of the pipe.
func (p *Pipe) wOpen() {
	p.mu.Lock()
	p.writers.Add(1)
	p.writerGeneration.Add(1)
	p.mu.Unlock()

	// Notify for blocking openers.
	p.queue.Notify(waiter.EventInternal)
}

// rClose signals that a reader has closed their end of the pipe.
func (p *Pipe) rClose() {
	if newReaders := p.readers.Add(-1); newReaders < 0 {
		panic(fmt.Sprintf("Refcounting bug, pipe has negative readers: %v", newReaders))
	}
}

// wClose signals that a writer has closed their end of the pipe.
func (p *Pipe) wClose() {
	if newWriters := p.writers.Add(-1); newWriters < 0 {
		panic(fmt.Sprintf("Refcounting bug, pipe has negative writers: %v.", newWriters))
	}
}

// HasReaders returns whether the pipe has any active readers.
func (p *Pipe) HasReaders() bool {
	return p.readers.Load() > 0
}

// HasWriters returns whether the pipe has any active writers.
func (p *Pipe) HasWriters() bool {
	return p.writers.Load() > 0
}

// rReadinessLocked calculates the read readiness.
//
// +checklocks:p.mu
func (p *Pipe) rReadinessLocked(initialWriters int32) waiter.EventMask {
	ready := waiter.EventMask(0)
	if p.HasReaders() && p.size != 0 {
		ready |= waiter.ReadableEvents
	}
	if !p.HasWriters() && p.writerGeneration.Load() != initialWriters {
		ready |= waiter.EventHUp
	}
	return ready
}

// rReadiness returns a mask that states whether the read end of the pipe is
// ready for reading.
func (p *Pipe) rReadiness(initialWriters int32) waiter.EventMask {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rReadinessLocked(initialWriters)
}

// wReadinessLocked calculates the write readiness.
//
// +checklocks:p.mu
func (p *Pipe) wReadinessLocked(packet bool) waiter.EventMask {
	if packet && !p.exactBuffers && (p.layoutKnown || p.size == 0) {
		p.materializeStreamBuffersLocked()
		p.exactBuffers = true
	}
	ready := waiter.EventMask(0)
	bufferWritable := !p.exactBuffers || !p.buffersFullLocked() ||
		(!packet && p.max != maxBuffers(p.max)*int64(hostarch.PageSize) && p.size < p.max)
	if p.HasWriters() && p.size < p.max && !p.packetsFullLocked() && bufferWritable &&
		(!packet || p.layoutKnown || p.size == 0) {
		ready |= waiter.WritableEvents
	}
	if !p.HasReaders() {
		ready |= waiter.EventErr
	}
	return ready
}

// wReadiness returns a mask that states whether the write end of the pipe
// is ready for writing.
func (p *Pipe) wReadiness(packet bool) waiter.EventMask {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wReadinessLocked(packet)
}

// rwReadiness returns a mask that states whether a read-write handle to the
// pipe is ready for IO.
func (p *Pipe) rwReadiness(packet bool) waiter.EventMask {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rReadinessLocked(initialWriterGeneration(p.isNamed)) | p.wReadinessLocked(packet)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (p *Pipe) EventRegister(e *waiter.Entry) error {
	p.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (p *Pipe) EventUnregister(e *waiter.Entry) {
	p.queue.EventUnregister(e)
}

// queued returns the amount of queued data.
func (p *Pipe) queued() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.queuedLocked()
}

// +checklocks:p.mu
func (p *Pipe) queuedLocked() int64 {
	return p.size
}

// SetFifoSize implements fs.FifoSizer.SetFifoSize.
func (p *Pipe) SetFifoSize(size int64) (int64, error) {
	if size < 0 {
		return 0, linuxerr.EINVAL
	}
	if size < MinimumPipeSize {
		size = MinimumPipeSize // Per spec.
	}
	if size > MaximumPipeSize {
		return 0, linuxerr.EPERM
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Growing capacity cannot reject occupied buffers.
	if size >= p.max {
		p.max = size
		return size, nil
	}
	if !p.layoutKnown && p.size > 0 {
		return 0, linuxerr.EBUSY
	}
	if err := p.ensureExactBuffersLocked(); err != nil {
		return 0, err
	}
	if size < p.size || p.buffersLocked() > maxBuffers(size) {
		return 0, linuxerr.EBUSY
	}
	p.max = size
	return size, nil
}

// maxBuffers returns the number of page-sized buffers that a pipe of size
// bytes holds.
func maxBuffers(size int64) int64 {
	return max(size/int64(hostarch.PageSize), 1)
}

// packetsFullLocked returns true if the pipe holds as many packets as it has
// page-sized buffers, which fills a pipe in Linux.
//
// +checklocks:p.mu
func (p *Pipe) packetsFullLocked() bool {
	return p.packets >= maxBuffers(p.max)
}

// buffersLocked returns the number of occupied pipe buffers. Without
// exactBuffers, ordinary stream bytes are packed into as few buffers as
// possible.
//
// +checklocks:p.mu
func (p *Pipe) buffersLocked() int64 {
	if p.exactBuffers {
		return int64(len(p.segs) - p.segsHead)
	}
	pageSize := int64(hostarch.PageSize)
	return (p.size + pageSize - 1) / pageSize
}

// buffersFullLocked returns true if buffersLocked fills every pipe buffer.
//
// +checklocks:p.mu
func (p *Pipe) buffersFullLocked() bool {
	return p.buffersLocked() >= maxBuffers(p.max)
}

// addWriteLocked records n bytes written to the pipe, as one packet if packet
// is true, and updates the state of the last buffer.
//
// +checklocks:p.mu
func (p *Pipe) addWriteLocked(n int64, packet bool) {
	if n == 0 {
		return
	}
	pageSize := int64(hostarch.PageSize)
	if !packet {
		if chars := n % pageSize; chars != 0 && len(p.segs) > 0 && p.canMergeLocked(chars) {
			last := &p.segs[len(p.segs)-1]
			last.size += chars
			last.end += chars
			p.tailEnd += chars
			n -= chars
			if n == 0 {
				return
			}
		}
	}
	for n > 0 {
		size := min(n, pageSize)
		p.segs = append(p.segs, pipeSegment{
			size:      size,
			end:       size,
			packet:    packet,
			mergeable: !packet,
		})
		if packet {
			p.packets++
		}
		p.tailMergeable = !packet
		p.tailEnd = size
		n -= size
	}
}

// addUnmergeableWriteLocked records n bytes written to new stream buffers
// that later writes cannot append to.
//
// +checklocks:p.mu
func (p *Pipe) addUnmergeableWriteLocked(n int64) {
	pageSize := int64(hostarch.PageSize)
	for n > 0 {
		size := min(n, pageSize)
		p.segs = append(p.segs, pipeSegment{size: size, end: size})
		p.tailMergeable = false
		p.tailEnd = size
		n -= size
	}
}

// addSplicedBuffersLocked records the first n bytes of layout as buffers
// moved into the pipe. A whole remaining buffer keeps its merge state and
// original end offset. A partial buffer is unmergeable.
//
// +checklocks:p.mu
func (p *Pipe) addSplicedBuffersLocked(n int64, layout []pipeSegment) {
	if n == 0 {
		return
	}
	p.exactBuffers = true
	for _, src := range layout {
		if n == 0 {
			return
		}
		size := min(src.size, n)
		mergeable := false
		end := src.offset + size
		if size == src.size {
			mergeable = src.mergeable
			end = src.end
		}
		p.segs = append(p.segs, pipeSegment{
			size:      size,
			offset:    src.offset,
			end:       end,
			packet:    src.packet,
			mergeable: mergeable,
		})
		if src.packet {
			p.packets++
		}
		n -= size
	}
}

// canMergeLocked returns true if Linux would append n bytes of a write to the
// last buffer of the pipe.
//
// +checklocks:p.mu
func (p *Pipe) canMergeLocked(n int64) bool {
	return p.tailMergeable && p.tailEnd+n <= int64(hostarch.PageSize)
}

// finishSpliceLocked records the state of the last buffer that a splice moved
// into the pipe. A whole remaining buffer keeps its merge state and original
// end offset, including when buffers after it remain in the source. A partial
// buffer is unmergeable.
//
// +checklocks:p.mu
func (p *Pipe) finishSpliceLocked(n int64, layout []pipeSegment) {
	for _, src := range layout {
		if n == 0 {
			return
		}
		size := min(src.size, n)
		if size == src.size {
			p.setTailLocked(src.mergeable, src.end)
		} else {
			p.setTailLocked(false /* mergeable */, src.offset+size)
		}
		n -= size
	}
}

// finishTeeLocked records the state of buffers that a tee copied into the
// pipe. Copied buffers are unmergeable.
//
// +checklocks:p.mu
func (p *Pipe) finishTeeLocked(n int64, layout []pipeSegment) {
	p.finishSpliceLocked(n, layout)
	for i := len(p.segs) - 1; i >= p.segsHead && n > 0; i-- {
		p.segs[i].mergeable = false
		n -= p.segs[i].size
	}
	p.tailMergeable = false
}

// consumeSegsLocked drops the first n bytes from the live buffers in p.segs.
// It takes time in proportion to the buffers it drops.
//
// +checklocks:p.mu
func (p *Pipe) consumeSegsLocked(n int64) {
	if len(p.segs) == 0 {
		p.segsHead = 0
		p.exactBuffers = false
		return
	}
	for n > 0 && p.segsHead < len(p.segs) {
		seg := &p.segs[p.segsHead]
		if seg.size > n {
			seg.size -= n
			seg.offset += n
			break
		}
		n -= seg.size
		if seg.packet {
			p.packets--
		}
		p.segsHead++
	}
	live := len(p.segs) - p.segsHead
	if live == 0 {
		p.segs = p.segs[:0]
		p.segsHead = 0
		p.exactBuffers = false
		p.tailMergeable = false
		p.tailEnd = 0
	} else if p.segsHead > live {
		p.segs = p.segs[:copy(p.segs, p.segs[p.segsHead:])]
		p.segsHead = 0
	}
}

// layoutLocked returns the current segment snapshot. The slice is valid only
// while p.mu is held.
//
// +checklocks:p.mu
func (p *Pipe) layoutLocked() []pipeSegment {
	return p.segs[p.segsHead:]
}

// layoutLimit returns how many of the first count bytes of layout can be
// written to a pipe with freeBuffers more buffers and freeBytes free bytes.
// It stops before the first packet that does not fit, so that no packet is
// split by the pipe's free space.
func layoutLimit(count int64, layout []pipeSegment, freeBuffers, freeBytes int64) int64 {
	var limit int64
	for _, seg := range layout {
		if limit >= count || limit >= freeBytes || freeBuffers <= 0 {
			break
		}
		size := min(seg.size, count-limit)
		if seg.packet && limit+size > freeBytes {
			break
		}
		freeBuffers--
		limit += size
	}
	return min(limit, freeBytes)
}

// readLimitLocked returns how many of the first count bytes in the pipe one
// read may return, and how many bytes after them belong to the same packet.
// A read returns the stream bytes before the first packet, and then at most
// that one packet.
//
// +checklocks:p.mu
func (p *Pipe) readLimitLocked(count int64) (limit, discard int64) {
	if !p.exactBuffers {
		return count, 0
	}
	var total int64
	for _, seg := range p.segs[p.segsHead:] {
		if !seg.packet {
			if total+seg.size >= count {
				return count, 0
			}
			total += seg.size
			continue
		}
		take := min(seg.size, count-total)
		return total + take, seg.size - take
	}
	return count, 0
}
