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

package experiment_option_test

import (
	"net/netip"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestExperimentOptionValueIPv6(t *testing.T) {
	src := netip.AddrFrom16([16]byte{0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	dst := netip.AddrFrom16([16]byte{0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})

	for _, tc := range []struct {
		name       string
		extHdrs    header.IPv6ExtHdrSerializer
		transProto tcpip.TransportProtocolNumber
		wantVal    uint16
		wantOK     bool
	}{
		{
			name:       "experiment header",
			extHdrs:    header.IPv6ExtHdrSerializer{&header.IPv6ExperimentExtHdr{Value: 0x1234}},
			transProto: header.UDPProtocolNumber,
			wantVal:    0x1234,
			wantOK:     true,
		},
		{
			name: "experiment header after hop-by-hop",
			extHdrs: header.IPv6ExtHdrSerializer{
				&header.IPv6SerializableHopByHopExtHdr{},
				&header.IPv6ExperimentExtHdr{Value: 0x5678},
			},
			transProto: header.UDPProtocolNumber,
			wantVal:    0x5678,
			wantOK:     true,
		},
		{
			name:       "no next header with payload",
			transProto: tcpip.TransportProtocolNumber(header.IPv6NoNextHeaderIdentifier),
		},
		{
			name:       "no experiment header",
			transProto: header.UDPProtocolNumber,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer refs.DoRepeatedLeakCheck()

			extHdrsLen := tc.extHdrs.Length()
			headerSize := header.IPv6MinimumSize + extHdrsLen
			if tc.transProto == header.UDPProtocolNumber {
				headerSize += header.UDPMinimumSize
			}
			pk := stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: headerSize,
				Payload:            buffer.MakeWithData([]byte{1, 2, 3, 4}),
			})
			defer pk.DecRef()

			pk.NetworkProtocolNumber = header.IPv6ProtocolNumber
			if tc.transProto == header.UDPProtocolNumber {
				pk.TransportProtocolNumber = tc.transProto
				udp := header.UDP(pk.TransportHeader().Push(header.UDPMinimumSize))
				udp.SetLength(uint16(header.UDPMinimumSize + pk.Data().Size()))
			}
			header.IPv6(pk.NetworkHeader().Push(header.IPv6MinimumSize + extHdrsLen)).Encode(&header.IPv6Fields{
				PayloadLength:     uint16(extHdrsLen + len(pk.TransportHeader().Slice()) + pk.Data().Size()),
				TransportProtocol: tc.transProto,
				SrcAddr:           src,
				DstAddr:           dst,
				ExtensionHeaders:  tc.extHdrs,
			})

			gotVal, gotOK := pk.ExperimentOptionValue()
			if gotVal != tc.wantVal || gotOK != tc.wantOK {
				t.Errorf("ExperimentOptionValue() = (%#x, %t), want (%#x, %t)", gotVal, gotOK, tc.wantVal, tc.wantOK)
			}
		})
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}
