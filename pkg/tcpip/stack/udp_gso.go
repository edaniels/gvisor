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
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// PendingUDPWriteEndpoint restores the send-buffer ownership of a pending UDP
// write.
type PendingUDPWriteEndpoint interface {
	RestorePendingUDPWrite(charge int64) (release func())
}

// UDPWriteResult tracks send-buffer ownership for one UDP GSO write.
//
// +stateify savable
type UDPWriteResult struct {
	// WriteOwner retains the originating endpoint for pending send-buffer
	// ownership independently of transport demux registration.
	WriteOwner PendingUDPWriteEndpoint
	// EndpointStats is the originating endpoint's statistics, preserved across
	// checkpoint and restore.
	EndpointStats *tcpip.TransportEndpointStats
	// SendBufferCharge is the original aggregate's send-buffer charge.
	SendBufferCharge int64
}

// NewUDPWriteResult returns a UDP write result.
func NewUDPWriteResult() *UDPWriteResult {
	return &UDPWriteResult{}
}

// NewUDPWriteResultForEndpointStats returns a UDP write result associated with
// the originating endpoint's stats.
func NewUDPWriteResultForEndpointStats(endpointStats *tcpip.TransportEndpointStats) *UDPWriteResult {
	return &UDPWriteResult{EndpointStats: endpointStats}
}

// Submitted records that the network layer accepted the aggregate and increments
// the aggregate's statistics once.
func (r *UDPWriteResult) Submitted(stackStats *tcpip.UDPStats) {
	if stackStats != nil {
		stackStats.PacketsSent.Increment()
	}
	if r.EndpointStats != nil {
		r.EndpointStats.PacketsSent.Increment()
	}
}

// WriteUDPSegments writes each standalone segment through writePacket. IPv6
// segmentation continues after an MTU error and returns the first error. Any
// other transmission error releases every remaining segment immediately.
func WriteUDPSegments(pkt *PacketBuffer, writePacket func(*PacketBuffer) tcpip.Error) tcpip.Error {
	segments := SegmentUDPGSO(pkt)
	var firstErr tcpip.Error
	for i, segment := range segments {
		err := writePacket(segment)
		segment.DecRef()
		if err == nil {
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
		_, mtuError := err.(*tcpip.ErrMessageTooLong)
		if pkt.NetworkProtocolNumber == header.IPv6ProtocolNumber && mtuError {
			continue
		}
		for _, remaining := range segments[i+1:] {
			remaining.DecRef()
		}
		return firstErr
	}
	return firstErr
}

// UDPDataExceedsMTU reports whether one UDP datagram of pkt exceeds
// networkMTU. An aggregate is measured by its largest standalone segment.
func UDPDataExceedsMTU(pkt *PacketBuffer, networkMTU uint32) bool {
	dataSize := pkt.Data().Size()
	if IsUDPGSO(pkt) {
		dataSize = min(dataSize, int(pkt.GSOOptions.MSS))
	}
	return uint32(len(pkt.TransportHeader().Slice())+dataSize) > networkMTU
}

// UDPAnySegmentFitsMTU reports whether at least one standalone segment fits
// networkMTU without fragmentation.
func UDPAnySegmentFitsMTU(pkt *PacketBuffer, networkMTU uint32) bool {
	if !UDPDataExceedsMTU(pkt, networkMTU) {
		return true
	}
	if !IsUDPGSO(pkt) {
		return false
	}
	tailSize := pkt.Data().Size() % int(pkt.GSOOptions.MSS)
	if tailSize == 0 {
		return false
	}
	return uint32(len(pkt.TransportHeader().Slice())+tailSize) <= networkMTU
}

// IsUDPGSO reports whether pkt carries gVisor UDP GSO metadata.
func IsUDPGSO(pkt *PacketBuffer) bool {
	return pkt.TransportProtocolNumber == header.UDPProtocolNumber &&
		pkt.GSOOptions.Type == GSOGvisor &&
		pkt.GSOOptions.MSS != 0
}

// SegmentUDPGSO splits an aggregate UDP packet into standalone datagrams. It
// returns nil when pkt does not need UDP GSO segmentation. Each returned packet
// holds pkt alive so that resources charged to the aggregate are released only
// after every segment is released.
func SegmentUDPGSO(pkt *PacketBuffer) []*PacketBuffer {
	if !IsUDPGSO(pkt) {
		return nil
	}

	networkHeader := pkt.NetworkHeader().Slice()
	transportHeader := pkt.TransportHeader().Slice()
	if len(transportHeader) != header.UDPMinimumSize {
		panic("UDP GSO packet has no complete UDP header")
	}
	payload := pkt.Data().ToBuffer()
	defer payload.Release()
	segmentSize := int(pkt.GSOOptions.MSS)
	reserveHeaderBytes := pkt.AvailableHeaderBytes() + len(networkHeader) + header.UDPMinimumSize
	segments := make([]*PacketBuffer, 0, int((payload.Size()+int64(segmentSize)-1)/int64(segmentSize)))
	for i := 0; payload.Size() > 0 || i == 0; i++ {
		size := min(segmentSize, int(payload.Size()))
		segment := pkt.Clone()
		segment.buf.Release()
		segment.buf = buffer.Buffer{}
		segment.reserved = 0
		segment.pushed = 0
		segment.consumed = 0
		segment.headers = [numHeaderType]headerInfo{}
		segment.GSOOptions = GSO{
			WriteResult:                 pkt.GSOOptions.WriteResult,
			IPv4AllowLocalFragmentation: pkt.GSOOptions.IPv4AllowLocalFragmentation,
			IPv6AllowLocalFragmentation: pkt.GSOOptions.IPv6AllowLocalFragmentation,
			UseDeviceMTU:                pkt.GSOOptions.UseDeviceMTU,
			EgressMTU:                   pkt.GSOOptions.EgressMTU,
		}
		segment.GROSegmentSize = 0
		segment.RXChecksumValidated = false
		segment.ReserveHeaderBytes(reserveHeaderBytes)
		segment.Data().ReadFrom(&payload, size)

		udp := header.UDP(segment.TransportHeader().Push(header.UDPMinimumSize))
		copy(udp, transportHeader)
		udp.SetLength(uint16(header.UDPMinimumSize + size))
		segmentNetworkHeader := segment.NetworkHeader().Push(len(networkHeader))
		copy(segmentNetworkHeader, networkHeader)
		switch pkt.NetworkProtocolNumber {
		case header.IPv4ProtocolNumber:
			ip := header.IPv4(segmentNetworkHeader)
			ip.SetTotalLength(uint16(len(segmentNetworkHeader) + header.UDPMinimumSize + size))
			ip.SetID(header.IPv4(networkHeader).ID() + uint16(i))
			if pkt.GSOOptions.IPv4FragmentSegments {
				ip.SetFlagsFragmentOffset(ip.Flags()&^header.IPv4FlagDontFragment, ip.FragmentOffset())
			}
			ip.SetChecksum(0)
			ip.SetChecksum(^ip.CalculateChecksum())
		case header.IPv6ProtocolNumber:
			ip := header.IPv6(segmentNetworkHeader)
			ip.SetPayloadLength(uint16(len(segmentNetworkHeader) - header.IPv6MinimumSize + header.UDPMinimumSize + size))
		default:
			panic("UDP GSO packet has an unsupported network protocol")
		}
		segment.CalculateTransportChecksum()
		segment.RetainUntilRelease(pkt)
		segments = append(segments, segment)
	}
	return segments
}
