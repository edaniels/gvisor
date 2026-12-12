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

//go:build linux
// +build linux

package fdbased

import (
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/rawfile"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/stopfd"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// BufConfig defines the shape of the buffer used to read packets from the NIC.
// The duplication of 256 is intended so that the sum of the elements can cover
// the maximum packet size we expect to receive. See TestBufConfigMaxLength.
var BufConfig = []int{128, 256, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768}

// +stateify savable
type iovecBuffer struct {
	// buffer is the actual buffer that holds the packet contents. Some contents
	// are reused across calls to pullBuffer if number of requested bytes is
	// smaller than the number of bytes allocated in the buffer.
	views []*buffer.View

	// iovecs are initialized with base pointers/len of the corresponding
	// entries in the views defined above, except when GSO is enabled
	// (skipsVnetHdr) then the first iovec points to a buffer for the vnet header
	// which is stripped before the views are passed up the stack for further
	// processing.
	iovecs []unix.Iovec `state:"nosave"`

	// sizes is an array of buffer sizes for the underlying views. sizes is
	// immutable.
	sizes []int

	// skipsVnetHdr is true if virtioNetHdr is to skipped.
	skipsVnetHdr bool

	// vnetHdr holds the virtioNetHdr of the last packet read if skipsVnetHdr
	// is true.
	vnetHdr [virtioNetHdrSize]byte

	// pulledIndex is the index of the last []byte buffer pulled from the
	// underlying buffer storage during a call to pullBuffers. It is -1
	// if no buffer is pulled.
	pulledIndex int
}

func newIovecBuffer(sizes []int, skipsVnetHdr bool) *iovecBuffer {
	b := &iovecBuffer{
		views:        make([]*buffer.View, len(sizes)),
		sizes:        sizes,
		skipsVnetHdr: skipsVnetHdr,
	}
	niov := len(b.views)
	if b.skipsVnetHdr {
		niov++
	}
	b.iovecs = make([]unix.Iovec, niov)
	return b
}

func (b *iovecBuffer) nextIovecs() []unix.Iovec {
	vnetHdrOff := 0
	if b.skipsVnetHdr {
		// The kernel adds virtioNetHdr before each packet. Read it
		// into vnetHdr rather than a view.
		b.iovecs[0] = unix.Iovec{Base: &b.vnetHdr[0]}
		b.iovecs[0].SetLen(virtioNetHdrSize)
		vnetHdrOff++
	}

	for i := range b.views {
		if b.views[i] != nil {
			break
		}
		v := buffer.NewViewSize(b.sizes[i])
		b.views[i] = v
		b.iovecs[i+vnetHdrOff] = unix.Iovec{Base: v.BasePtr()}
		b.iovecs[i+vnetHdrOff].SetLen(v.Size())
	}
	return b.iovecs
}

// groSegmentSize returns the size of the TCP segments that the host coalesced
// into the last packet read, or zero.
func (b *iovecBuffer) groSegmentSize() uint16 {
	if !b.skipsVnetHdr {
		return 0
	}
	return groSegmentSize(b.vnetHdr[:])
}

// groSegmentSize returns the size of the TCP segments that the host coalesced
// into a packet with the given virtioNetHdr, or zero.
func groSegmentSize(vnetHdr []byte) uint16 {
	switch vnetHdr[1] &^ _VIRTIO_NET_HDR_GSO_ECN {
	case _VIRTIO_NET_HDR_GSO_TCPV4, _VIRTIO_NET_HDR_GSO_TCPV6:
		// virtioNetHdr.gsoSize, in little-endian byte order.
		return uint16(vnetHdr[4]) | uint16(vnetHdr[5])<<8
	default:
		return 0
	}
}

// udpChecksumOffset is the offset of the checksum in a UDP header.
const udpChecksumOffset = 6

// groDatagramSize returns the payload size of the UDP datagrams that the host
// coalesced behind the UDP header of pkt, the last packet read, or zero.
func (b *iovecBuffer) groDatagramSize(pkt *stack.PacketBuffer, linkHdrSize int) uint16 {
	if !b.skipsVnetHdr {
		return 0
	}
	return udpGRODatagramSize(b.vnetHdr[:], linkHdrSize, pkt.Data().Size(), pkt.Data().PullUp)
}

// groDatagramSize returns the payload size of the UDP datagrams that the host
// coalesced behind the UDP header of frame, a packet with the given
// virtioNetHdr and a link header of linkHdrSize bytes, or zero.
func groDatagramSize(vnetHdr, frame []byte, linkHdrSize int) uint16 {
	return udpGRODatagramSize(vnetHdr, linkHdrSize, len(frame), func(n int) ([]byte, bool) {
		if n > len(frame) {
			return nil, false
		}
		return frame, true
	})
}

// udpGRODatagramSize returns the payload size of the UDP datagrams that the
// host coalesced behind the outer UDP header of a frame of frameLen bytes
// starting with linkHdrSize bytes of link header, or zero. pullUp returns at
// least n contiguous bytes from the start of the frame and is called only as
// far as each header inspected, so ordinary and tunnel packets do not merge
// buffer views past the outer UDP header.
//
// The virtioNetHdr of a tunnel packet whose inner datagrams the host coalesced
// has the same GSO type and the inner datagram size. Its checksum to complete
// is the inner one, so a size is returned only when the checksum to complete
// is that of the outer UDP header, which follows the IP header and any allowed
// IPv6 extension headers.
func udpGRODatagramSize(vnetHdr []byte, linkHdrSize, frameLen int, pullUp func(int) ([]byte, bool)) uint16 {
	if vnetHdr[1] != _VIRTIO_NET_HDR_GSO_UDP_L4 || vnetHdr[0]&_VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 {
		return 0
	}
	// virtioNetHdr.gsoSize, csumStart and csumOffset, in little-endian byte order.
	gsoSize := uint16(vnetHdr[4]) | uint16(vnetHdr[5])<<8
	csumStart := int(vnetHdr[6]) | int(vnetHdr[7])<<8
	csumOffset := int(vnetHdr[8]) | int(vnetHdr[9])<<8
	if gsoSize == 0 || csumOffset != udpChecksumOffset {
		return 0
	}
	if csumStart+header.UDPMinimumSize > frameLen {
		return 0
	}
	frame, ok := pullUp(linkHdrSize + header.IPv4MinimumSize)
	if !ok {
		return 0
	}
	var udpOffset int
	switch header.IPVersion(frame[linkHdrSize:]) {
	case header.IPv4Version:
		hdr := header.IPv4(frame[linkHdrSize:])
		hdrLen := int(hdr.HeaderLength())
		if hdrLen < header.IPv4MinimumSize || hdr.Protocol() != uint8(header.UDPProtocolNumber) {
			return 0
		}
		if hdr.More() || hdr.FragmentOffset() != 0 {
			return 0
		}
		udpOffset = linkHdrSize + hdrLen
	case header.IPv6Version:
		if csumStart < linkHdrSize+header.IPv6MinimumSize {
			return 0
		}
		if len(frame) < linkHdrSize+header.IPv6MinimumSize {
			frame, ok = pullUp(linkHdrSize + header.IPv6MinimumSize)
			if !ok {
				return 0
			}
		}
		next := header.IPv6ExtensionHeaderIdentifier(header.IPv6(frame[linkHdrSize:]).NextHeader())
		udpOffset = linkHdrSize + header.IPv6MinimumSize
		for next != header.IPv6ExtensionHeaderIdentifier(header.UDPProtocolNumber) {
			switch next {
			case header.IPv6HopByHopOptionsExtHdrIdentifier,
				header.IPv6DestinationOptionsExtHdrIdentifier,
				header.IPv6RoutingExtHdrIdentifier:
			default:
				return 0
			}
			if udpOffset+2 > csumStart {
				return 0
			}
			if len(frame) < udpOffset+2 {
				frame, ok = pullUp(udpOffset + 2)
				if !ok {
					return 0
				}
			}
			next = header.IPv6ExtensionHeaderIdentifier(frame[udpOffset])
			udpOffset += (int(frame[udpOffset+1]) + 1) * 8
			if udpOffset > csumStart {
				return 0
			}
		}
	default:
		return 0
	}
	if csumStart != udpOffset {
		return 0
	}
	return gsoSize
}

// pullBuffer removes received payload views and returns them as a Buffer.
func (b *iovecBuffer) pullBuffer(n int) buffer.Buffer {
	var used int
	c := 0
	if b.skipsVnetHdr {
		c += virtioNetHdrSize
		if c >= n {
			// Nothing in the packet.
			return buffer.Buffer{}
		}
	}
	// Remove the used views from the buffer.
	for i, v := range b.views {
		c += v.Size()
		if c >= n {
			b.views[i].CapLength(v.Size() - (c - n))
			used = i + 1
			break
		}
	}
	if b.skipsVnetHdr {
		// Exclude the size of the vnet header.
		n -= virtioNetHdrSize
	}
	pulled := buffer.Buffer{}
	for i := range used {
		v := b.views[i]
		b.views[i] = nil
		pulled.Append(v)
	}
	pulled.Truncate(int64(n))
	return pulled
}

func (b *iovecBuffer) release() {
	for i := range b.views {
		if b.views[i] != nil {
			b.views[i].Release()
			b.views[i] = nil
		}
	}
}

// readVDispatcher uses readv() system call to read inbound packets and
// dispatches them.
//
// +stateify savable
type readVDispatcher struct {
	stopfd.StopFD
	// fd is the file descriptor used to send and receive packets.
	fd int

	// e is the endpoint this dispatcher is attached to.
	e *endpoint

	// buf is the iovec buffer that contains the packet contents.
	buf *iovecBuffer

	// mgr is the processor goroutine manager.
	mgr *processorManager
}

func newReadVDispatcher(fd int, e *endpoint, opts *Options) (linkDispatcher, error) {
	stopFD, err := stopfd.New()
	if err != nil {
		return nil, err
	}
	d := &readVDispatcher{
		StopFD: stopFD,
		fd:     fd,
		e:      e,
	}
	skipsVnetHdr := d.e.gsoKind == stack.HostGSOSupported
	d.buf = newIovecBuffer(BufConfig, skipsVnetHdr)
	d.mgr = newProcessorManager(opts, e)
	d.mgr.start()
	return d, nil
}

func (d *readVDispatcher) release() {
	d.buf.release()
	d.mgr.close()
}

func (d *readVDispatcher) close() {
	d.StopFD.Close()
}

// dispatch reads one packet from the file descriptor and dispatches it.
func (d *readVDispatcher) dispatch() (bool, tcpip.Error) {
	n, errno := rawfile.BlockingReadvUntilStopped(d.EFD, d.fd, d.buf.nextIovecs())
	if n <= 0 || errno != 0 {
		return false, tcpip.TranslateErrno(errno)
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: d.buf.pullBuffer(n),
	})
	defer pkt.DecRef()
	pkt.GROSegmentSize = d.buf.groSegmentSize()
	pkt.GRODatagramSize = d.buf.groDatagramSize(pkt, d.e.hdrSize)

	d.e.mu.RLock()
	addr := d.e.addr
	d.e.mu.RUnlock()
	if !d.e.parseInboundHeader(pkt, addr) {
		return true, nil
	}
	d.mgr.queuePacket(pkt, d.e.hdrSize > 0)
	d.mgr.wakeReady()
	return true, nil
}

// recvMMsgDispatcher uses the recvmmsg system call to read inbound packets and
// dispatches them.
//
// +stateify savable
type recvMMsgDispatcher struct {
	stopfd.StopFD
	// fd is the file descriptor used to send and receive packets.
	fd int

	// e is the endpoint this dispatcher is attached to.
	e *endpoint

	// bufs is an array of iovec buffers that contain packet contents.
	bufs []*iovecBuffer

	// msgHdrs is an array of MMsgHdr objects where each MMsghdr is used to
	// reference an array of iovecs in the iovecs field defined above.  This
	// array is passed as the parameter to recvmmsg call to retrieve
	// potentially more than 1 packet per unix.
	msgHdrs []rawfile.MMsgHdr `state:"nosave"`

	// pkts is reused to avoid allocations.
	pkts stack.PacketBufferList

	// mgr is the processor goroutine manager.
	mgr *processorManager

	// emptyIsEOF is true if a zero-length message means that the peer
	// closed the connection. This is true only for connection-oriented
	// sockets. On other sockets, such as SOCK_DGRAM, a zero-length message
	// is a valid empty datagram.
	emptyIsEOF bool
}

const (
	// MaxMsgsPerRecv is the maximum number of packets we want to retrieve
	// in a single RecvMMsg call.
	MaxMsgsPerRecv = 8
)

func newRecvMMsgDispatcher(fd int, e *endpoint, opts *Options) (linkDispatcher, error) {
	sockType, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return nil, fmt.Errorf("unix.GetsockoptInt(%d, SOL_SOCKET, SO_TYPE) = %v", fd, err)
	}
	stopFD, err := stopfd.New()
	if err != nil {
		return nil, err
	}
	d := &recvMMsgDispatcher{
		StopFD:     stopFD,
		fd:         fd,
		e:          e,
		bufs:       make([]*iovecBuffer, MaxMsgsPerRecv),
		msgHdrs:    make([]rawfile.MMsgHdr, MaxMsgsPerRecv),
		emptyIsEOF: sockType == unix.SOCK_SEQPACKET || sockType == unix.SOCK_STREAM,
	}
	skipsVnetHdr := d.e.gsoKind == stack.HostGSOSupported
	for i := range d.bufs {
		d.bufs[i] = newIovecBuffer(BufConfig, skipsVnetHdr)
	}
	d.mgr = newProcessorManager(opts, e)
	d.mgr.start()

	return d, nil
}

func (d *recvMMsgDispatcher) release() {
	for _, iov := range d.bufs {
		iov.release()
	}
	// dispatch treats a nonzero Iovlen as an already prepared header, so clear
	// it to make the next dispatch rebuild the iovecs from fresh views.
	for k := range d.msgHdrs {
		d.msgHdrs[k].Msg.Iovlen = 0
	}
	d.mgr.close()
}

func (d *recvMMsgDispatcher) close() {
	d.StopFD.Close()
}

// recvMMsgDispatch reads more than one packet at a time from the file
// descriptor and dispatches it.
func (d *recvMMsgDispatcher) dispatch() (bool, tcpip.Error) {
	// Fill message headers.
	for k := range d.msgHdrs {
		if d.msgHdrs[k].Msg.Iovlen > 0 {
			break
		}
		iovecs := d.bufs[k].nextIovecs()
		iovLen := len(iovecs)
		d.msgHdrs[k].Len = 0
		d.msgHdrs[k].Msg.Iov = &iovecs[0]
		d.msgHdrs[k].Msg.SetIovlen(iovLen)
	}

	nMsgs, errno := rawfile.BlockingRecvMMsgUntilStopped(d.EFD, d.fd, d.msgHdrs)
	if errno != 0 {
		return false, tcpip.TranslateErrno(errno)
	}
	if nMsgs == -1 {
		return false, nil
	}

	// Process each of received packets.

	d.e.mu.RLock()
	addr := d.e.addr
	d.e.mu.RUnlock()

	defer d.pkts.Reset()

	for k := 0; k < nMsgs; k++ {
		n := int(d.msgHdrs[k].Len)
		if n == 0 && d.emptyIsEOF {
			// A zero-length message indicates end of stream on a
			// connection-oriented socket (such as SOCK_SEQPACKET). Deliver
			// the packets received before it and stop.
			d.mgr.wakeReady()
			return false, &tcpip.ErrClosedForReceive{}
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: d.bufs[k].pullBuffer(n),
		})
		pkt.GROSegmentSize = d.bufs[k].groSegmentSize()
		pkt.GRODatagramSize = d.bufs[k].groDatagramSize(pkt, d.e.hdrSize)
		d.pkts.PushBack(pkt)

		// Mark that this iovec has been processed.
		d.msgHdrs[k].Msg.Iovlen = 0

		if d.e.parseInboundHeader(pkt, addr) {
			pkt.RXChecksumValidated = d.e.caps&stack.CapabilityRXChecksumOffload != 0
			d.mgr.queuePacket(pkt, d.e.hdrSize > 0)
		}
	}
	d.mgr.wakeReady()

	return true, nil
}
