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

//go:build (linux && amd64) || (linux && arm64)
// +build linux,amd64 linux,arm64

package fdbased

import (
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestPacketMMapHostGRO(t *testing.T) {
	// A ring with one packet that the host coalesced from 1448-byte TCPv4
	// segments, preceded by its virtioNetHdr.
	ring := make([]byte, 2*tpFrameSize)
	frame := tPacketHdr(ring)
	const mac = 64
	payload := []byte{1, 2, 3, 4}
	copy(frame[mac-virtioNetHdrSize:], (&virtioNetHdr{gsoType: _VIRTIO_NET_HDR_GSO_TCPV4, gsoSize: 1448}).marshal())
	copy(frame[mac:], payload)
	binary.LittleEndian.PutUint16(frame[tpMacOffset:], mac)
	binary.LittleEndian.PutUint32(frame[tpSnapLenOffset:], uint32(len(payload)))
	frame.setTPStatus(tpStatusUser)

	d := &packetMMapDispatcher{
		e:          &endpoint{gsoKind: stack.HostGSOSupported},
		ringBuffer: ring,
	}
	pkts, _, err := d.readMMappedPackets()
	if err != nil {
		t.Fatalf("readMMappedPackets: %s", err)
	}
	defer pkts.DecRef()
	if got := pkts.Len(); got != 1 {
		t.Fatalf("got %d packets, want 1", got)
	}
	pkt := pkts.AsSlice()[0]
	if got := pkt.Data().Size(); got != len(payload) {
		t.Errorf("pkt.Data().Size() = %d, want %d", got, len(payload))
	}
	if got := pkt.GROSegmentSize; got != 1448 {
		t.Errorf("pkt.GROSegmentSize = %d, want 1448", got)
	}
}

func TestPacketMMapHostUDPGRO(t *testing.T) {
	const (
		udpV4 = header.EthernetMinimumSize + header.IPv4MinimumSize
		udpV6 = header.EthernetMinimumSize + header.IPv6MinimumSize
	)
	malformedIHL4 := hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize)
	malformedIHL4[header.EthernetMinimumSize] = 0x44
	ihl15Truncated := hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, 0)
	ihl15Truncated[header.EthernetMinimumSize] = 0x4f

	for _, test := range []struct {
		name         string
		vnetHdr      virtioNetHdr
		payload      []byte
		wantDatagram uint16
	}{
		{
			name:         "UDPv4",
			vnetHdr:      virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV4, csumOffset: 6},
			payload:      hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000),
			wantDatagram: 1000,
		},
		{
			name:         "UDPv6",
			vnetHdr:      virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6, csumOffset: 6},
			payload:      hostGSOFrame(header.IPv6Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000),
			wantDatagram: 1000,
		},
		{
			name:         "UDPv6 with destination options",
			vnetHdr:      virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV6 + 8, csumOffset: 6},
			payload:      hostGSOFrameWithIPv6ExtHdrs(header.UDPProtocolNumber, header.UDPMinimumSize+3000, ipv6ExtHdrSpec{id: header.IPv6DestinationOptionsExtHdrIdentifier, size: 8}),
			wantDatagram: 1000,
		},
		{
			name:    "IPv4 first fragment",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 500, csumStart: udpV4, csumOffset: 6},
			payload: hostGSOIPv4Fragment(header.IPv4FlagMoreFragments, 0, header.UDPMinimumSize+1000),
		},
		{
			name:    "IPv4 non-first fragment",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 500, csumStart: udpV4, csumOffset: 6},
			payload: hostGSOIPv4Fragment(0, 1008, 1000),
		},
		{
			name:    "IPv4 header shorter than minimum",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: header.EthernetMinimumSize + 16, csumOffset: 6},
			payload: malformedIHL4,
		},
		{
			name:    "IPv4 header length exceeds frame",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: header.EthernetMinimumSize + 60, csumOffset: 6},
			payload: ihl15Truncated,
		},
		{
			name:    "truncated UDP header",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: udpV4, csumOffset: 6},
			payload: hostGSOFrame(header.IPv4Version, header.UDPProtocolNumber, 0),
		},
		{
			name:    "csumStart inside link header",
			vnetHdr: virtioNetHdr{flags: _VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: _VIRTIO_NET_HDR_GSO_UDP_L4, gsoSize: 1000, csumStart: header.EthernetMinimumSize - 4, csumOffset: 6},
			payload: hostGSOFrame(header.IPv6Version, header.UDPProtocolNumber, header.UDPMinimumSize+3000),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ring := make([]byte, 2*tpFrameSize)
			frame := tPacketHdr(ring)
			const mac = 64
			copy(frame[mac-virtioNetHdrSize:], test.vnetHdr.marshal())
			copy(frame[mac:], test.payload)
			binary.LittleEndian.PutUint16(frame[tpMacOffset:], mac)
			binary.LittleEndian.PutUint32(frame[tpSnapLenOffset:], uint32(len(test.payload)))
			frame.setTPStatus(tpStatusUser)

			d := &packetMMapDispatcher{
				e:          &endpoint{gsoKind: stack.HostGSOSupported, hdrSize: header.EthernetMinimumSize},
				ringBuffer: ring,
			}
			pkts, _, err := d.readMMappedPackets()
			if err != nil {
				t.Fatalf("readMMappedPackets: %s", err)
			}
			defer pkts.DecRef()
			if got := pkts.Len(); got != 1 {
				t.Fatalf("got %d packets, want 1", got)
			}
			if got := pkts.AsSlice()[0].GRODatagramSize; got != test.wantDatagram {
				t.Errorf("pkt.GRODatagramSize = %d, want %d", got, test.wantDatagram)
			}
		})
	}
}
