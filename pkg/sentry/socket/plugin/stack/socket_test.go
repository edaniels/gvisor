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
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/socket"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestConcurrentReadiness(t *testing.T) {
	// Include a high bit to catch truncation of the full-width cache.
	const common = waiter.EventErr | waiter.EventHUp | waiter.EventMask(1<<40)
	const initial = waiter.EventIn | waiter.EventOut | common
	var s socketOperations
	s.eventInfo.Ready.Store(uint64(initial))

	// Each caller consumes a different I/O bit, so neither needs to query C.
	masks := [...]waiter.EventMask{waiter.EventIn | common, waiter.EventOut | common}
	var got [len(masks)]waiter.EventMask
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, mask := range masks {
		wg.Go(func() {
			<-start
			got[i] = s.Readiness(mask)
		})
	}
	close(start)
	wg.Wait()
	for i, mask := range masks {
		if got[i] != mask {
			t.Errorf("Readiness(%#x) = %#x, want %#x", mask, got[i], mask)
		}
	}
	if got := s.eventInfo.Ready.Load(); got != uint64(common) {
		t.Errorf("cached readiness = %#x, want %#x", got, common)
	}
}

func TestSetSockOptRefusesUDPSegment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		family   int
		skType   linux.SockType
		protocol int
		optVal   []byte
		want     *syserr.Error
	}{
		{name: "IPv4 UDP", family: linux.AF_INET, skType: linux.SOCK_DGRAM, protocol: linux.IPPROTO_UDP, optVal: make([]byte, 4), want: syserr.ErrProtocolNotAvailable},
		{name: "IPv6 UDP default protocol", family: linux.AF_INET6, skType: linux.SOCK_DGRAM, optVal: make([]byte, 4), want: syserr.ErrProtocolNotAvailable},
		{name: "UDP short optval", family: linux.AF_INET, skType: linux.SOCK_DGRAM, protocol: linux.IPPROTO_UDP, optVal: make([]byte, 2), want: syserr.ErrInvalidArgument},
		{name: "TCP", family: linux.AF_INET, skType: linux.SOCK_STREAM, protocol: linux.IPPROTO_TCP, optVal: make([]byte, 2), want: syserr.ErrProtocolNotAvailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := socketOperations{family: tc.family, skType: tc.skType, protocol: tc.protocol}
			for _, level := range []int{linux.SOL_UDP, linux.SOL_UDPLITE} {
				if got := s.SetSockOpt(nil, level, linux.UDP_SEGMENT, tc.optVal); got != tc.want {
					t.Errorf("SetSockOpt(level %d, UDP_SEGMENT, %d bytes) = %v, want %v", level, len(tc.optVal), got, tc.want)
				}
			}
		})
	}
}

func TestGetSockOptRefusesUDPSegment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		family   int
		skType   linux.SockType
		protocol int
		outLen   int
	}{
		{name: "IPv4 UDP", family: linux.AF_INET, skType: linux.SOCK_DGRAM, protocol: linux.IPPROTO_UDP, outLen: 4},
		{name: "IPv6 UDP default protocol", family: linux.AF_INET6, skType: linux.SOCK_DGRAM, outLen: 4},
		{name: "UDP zero optlen", family: linux.AF_INET, skType: linux.SOCK_DGRAM, protocol: linux.IPPROTO_UDP},
		{name: "TCP", family: linux.AF_INET, skType: linux.SOCK_STREAM, protocol: linux.IPPROTO_TCP, outLen: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := socketOperations{family: tc.family, skType: tc.skType, protocol: tc.protocol}
			// Without a plugin, the backend entrypoints panic, so this also
			// checks that the plugin is not asked.
			for _, level := range []int{linux.SOL_UDP, linux.SOL_UDPLITE} {
				if _, got := s.GetSockOpt(nil, level, linux.UDP_SEGMENT, 0, tc.outLen); got != syserr.ErrProtocolNotAvailable {
					t.Errorf("GetSockOpt(level %d, UDP_SEGMENT, %d bytes) error = %v, want %v", level, tc.outLen, got, syserr.ErrProtocolNotAvailable)
				}
			}
		})
	}
}

func TestSendMsgRefusesUDPSegment(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family int
		flags  int
	}{
		{name: "IPv4 blocking", family: linux.AF_INET},
		{name: "IPv6 nonblocking", family: linux.AF_INET6, flags: linux.MSG_DONTWAIT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := socketOperations{family: tc.family, skType: linux.SOCK_DGRAM, protocol: linux.IPPROTO_UDP}
			var cms socket.ControlMessages
			cms.IP.HasGSOSize = true
			cms.IP.GSOSize = 600
			// Without a plugin, the backend entrypoints panic, so this also
			// checks that nothing is sent.
			n, err := s.SendMsg(nil, usermem.BytesIOSequence(make([]byte, 1200)), nil, tc.flags, false, ktime.Time{}, cms)
			if n != 0 || err != syserr.ErrInvalidArgument {
				t.Errorf("SendMsg(1200 bytes, UDP_SEGMENT 600) = (%d, %v), want (0, %v)", n, err, syserr.ErrInvalidArgument)
			}
		})
	}
}
