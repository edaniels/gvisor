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
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

// chunkEnd returns the address of the last byte in v's backing chunk.
// Two non-empty views share a chunk if and only if their chunkEnd pointers match.
func chunkEnd(v *buffer.View) *byte {
	s := v.AsSlice()
	full := s[:cap(s)]
	return &full[len(full)-1]
}

// buildCoalescedPacketBuffer returns a parsed UDP PacketBuffer with linkHdrLen
// leading link header bytes, optional IPv6 destination options of extHdrLen
// bytes, and payload laid out across viewSizes (or a single view when nil).
func buildCoalescedPacketBuffer(netProto tcpip.NetworkProtocolNumber, payload []byte, datagramSize uint16, linkHdrLen, extHdrLen int, viewSizes []int) (*stack.PacketBuffer, stack.TransportEndpointID) {
	var (
		netHdrLen int
		raw       []byte
		src, dst  netip.Addr
	)
	if netProto == header.IPv4ProtocolNumber {
		src = netip.AddrFrom4([4]byte{192, 0, 2, 1})
		dst = netip.AddrFrom4([4]byte{192, 0, 2, 2})
		netHdrLen = header.IPv4MinimumSize
		raw = make([]byte, linkHdrLen+netHdrLen+header.UDPMinimumSize+len(payload))
		ip := header.IPv4(raw[linkHdrLen:])
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(netHdrLen + header.UDPMinimumSize + len(payload)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     src,
			DstAddr:     dst,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		src = netip.MustParseAddr("fd00::1")
		dst = netip.MustParseAddr("fd00::2")
		netHdrLen = header.IPv6MinimumSize + extHdrLen
		raw = make([]byte, linkHdrLen+netHdrLen+header.UDPMinimumSize+len(payload))
		nextProto := header.UDPProtocolNumber
		if extHdrLen > 0 {
			nextProto = tcpip.TransportProtocolNumber(header.IPv6DestinationOptionsExtHdrIdentifier)
			ext := raw[linkHdrLen+header.IPv6MinimumSize : linkHdrLen+netHdrLen]
			ext[0] = uint8(header.UDPProtocolNumber)
			ext[1] = uint8(extHdrLen/8 - 1)
		}
		header.IPv6(raw[linkHdrLen:]).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(extHdrLen + header.UDPMinimumSize + len(payload)),
			TransportProtocol: nextProto,
			HopLimit:          64,
			SrcAddr:           src,
			DstAddr:           dst,
		})
	}
	header.UDP(raw[linkHdrLen+netHdrLen:]).Encode(&header.UDPFields{
		SrcPort: 1234,
		DstPort: 4321,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(raw[linkHdrLen+netHdrLen+header.UDPMinimumSize:], payload)

	var buf buffer.Buffer
	if len(viewSizes) == 0 {
		buf = buffer.MakeWithData(raw)
	} else {
		rem := raw
		for _, sz := range viewSizes {
			if len(rem) == 0 {
				break
			}
			n := min(sz, len(rem))
			buf.Append(buffer.NewViewWithData(rem[:n]))
			rem = rem[n:]
		}
		if len(rem) > 0 {
			buf.Append(buffer.NewViewWithData(rem))
		}
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf})
	if linkHdrLen > 0 {
		pkt.LinkHeader().Consume(linkHdrLen)
	}
	pkt.NetworkHeader().Consume(netHdrLen)
	pkt.TransportHeader().Consume(header.UDPMinimumSize)
	pkt.NetworkProtocolNumber = netProto
	pkt.TransportProtocolNumber = ProtocolNumber
	pkt.RXChecksumValidated = true
	pkt.GRODatagramSize = datagramSize
	id := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(dst, 4321),
		Remote: netip.AddrPortFrom(src, 1234),
	}
	return pkt, id
}

// TestCoalescedDatagramsDoNotShareChunks checks that queued datagrams split
// from a coalesced packet each hold only their payload bytes in a single view
// backed by their own chunk and do not share chunks with the original buffer.
func TestCoalescedDatagramsDoNotShareChunks(t *testing.T) {
	for _, test := range []struct {
		name         string
		netProto     tcpip.NetworkProtocolNumber
		datagramSize uint16
		payloadSize  int
		linkHdrLen   int
		extHdrLen    int
		viewSizes    []int
		wantMaxCap   int
	}{
		{
			name:         "IPv4 single view",
			netProto:     header.IPv4ProtocolNumber,
			datagramSize: 1024,
			payloadSize:  63 * 1024,
			wantMaxCap:   1024,
		},
		{
			name:         "IPv4 multi view",
			netProto:     header.IPv4ProtocolNumber,
			datagramSize: 1000,
			payloadSize:  10*1000 + 420,
			linkHdrLen:   header.EthernetMinimumSize,
			viewSizes:    []int{128, 256, 256, 512, 1024, 2048, 4096, 8192},
			wantMaxCap:   1024,
		},
		{
			name:         "IPv4 view boundary at payload start",
			netProto:     header.IPv4ProtocolNumber,
			datagramSize: 1000,
			payloadSize:  4*1000 + 420,
			linkHdrLen:   header.EthernetMinimumSize,
			viewSizes:    []int{header.EthernetMinimumSize + header.IPv4MinimumSize + header.UDPMinimumSize, 4096},
			wantMaxCap:   1024,
		},
		{
			name:         "IPv6 large extension header",
			netProto:     header.IPv6ProtocolNumber,
			datagramSize: 1,
			payloadSize:  udpMaxSegments,
			extHdrLen:    1432,
			wantMaxCap:   64,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
			})
			defer func() {
				s.Close()
				s.Wait()
			}()

			var wq waiter.Queue
			ep := newEndpoint(s, test.netProto, &wq)
			defer ep.Close()
			ep.ops.SetReceiveBufferSize(MaxBufferSize, false /* notify */)
			ep.rcvMu.Lock()
			ep.rcvReady = true
			ep.rcvMu.Unlock()

			payload := make([]byte, test.payloadSize)
			for i := range payload {
				payload[i] = byte(i*31 + i/251)
			}
			// Keep pkt alive across the assertions so its chunks cannot be
			// returned to chunkPools and reused by split datagrams.
			pkt, id := buildCoalescedPacketBuffer(test.netProto, payload, test.datagramSize, test.linkHdrLen, test.extHdrLen, test.viewSizes)
			defer pkt.DecRef()

			origChunks := make(map[*byte]struct{})
			origMaxCap := 0
			origViews, _ := pkt.AsViewList()
			for v := origViews.Front(); v != nil; v = v.Next() {
				origChunks[chunkEnd(v)] = struct{}{}
				origMaxCap = max(origMaxCap, v.Capacity())
			}

			ep.HandlePacket(id, pkt)

			dgSize := int(test.datagramSize)
			wantCount := (test.payloadSize + dgSize - 1) / dgSize
			ep.rcvMu.Lock()
			if got := ep.rcvList.Len(); got != wantCount {
				ep.rcvMu.Unlock()
				t.Fatalf("queued %d datagrams, want %d", got, wantCount)
			}
			seenChunks := make(map[*byte]struct{}, wantCount)
			idx := 0
			for p := ep.rcvList.Front(); p != nil; p = p.Next() {
				wantSize := min(dgSize, test.payloadSize-idx*dgSize)
				if got := p.pkt.HeaderSize(); got != 0 {
					t.Errorf("datagram %d HeaderSize() = %d, want 0", idx, got)
				}
				if got := p.pkt.NetworkProtocolNumber; got != 0 {
					t.Errorf("datagram %d NetworkProtocolNumber = %d, want 0", idx, got)
				}
				vl, _ := p.pkt.AsViewList()
				if got := vl.Len(); got != 1 {
					t.Errorf("datagram %d has %d views, want 1", idx, got)
					idx++
					continue
				}
				v := vl.Front()
				if v.Size() != wantSize {
					t.Errorf("datagram %d view size = %d, want %d", idx, v.Size(), wantSize)
				}
				if v.Size() > 0 {
					end := chunkEnd(v)
					if _, shared := origChunks[end]; shared {
						t.Errorf("datagram %d shares chunk with original coalesced packet", idx)
					}
					if _, shared := seenChunks[end]; shared {
						t.Errorf("datagram %d shares chunk with an earlier split datagram", idx)
					}
					seenChunks[end] = struct{}{}
					if v.Capacity() >= origMaxCap {
						t.Errorf("datagram %d view capacity = %d, want < original chunk capacity %d", idx, v.Capacity(), origMaxCap)
					}
					if v.Capacity() > test.wantMaxCap {
						t.Errorf("datagram %d view capacity = %d, want <= %d", idx, v.Capacity(), test.wantMaxCap)
					}
				}
				idx++
			}
			ep.rcvMu.Unlock()

			rem := payload
			for i := range wantCount {
				wantSize := min(dgSize, len(rem))
				var b bytes.Buffer
				if _, err := ep.Read(&b, tcpip.ReadOptions{}); err != nil {
					t.Fatalf("Read datagram %d: %s", i, err)
				}
				if !bytes.Equal(b.Bytes(), rem[:wantSize]) {
					t.Errorf("datagram %d payload mismatch (got len %d, want len %d)", i, b.Len(), wantSize)
				}
				rem = rem[wantSize:]
			}
		})
	}
}
