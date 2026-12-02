// Copyright 2020 The gVisor Authors.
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
	"context"
	"fmt"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/tcpip"
)

const (
	// maxPendingResolutions is the maximum number of pending link-address
	// resolutions.
	maxPendingResolutions          = 64
	maxPendingPacketsPerResolution = 256
)

// +stateify savable
type pendingPacket struct {
	routeInfo RouteInfo
	pkt       *PacketBuffer
}

type packetsPendingLinkResolutionMu struct {
	packetsPendingLinkResolutionMutex

	// The packets to send once the resolver completes.
	//
	// The link resolution channel is used as the key for this map.
	//
	// +checklocks:packetsPendingLinkResolutionMutex
	packets map[<-chan struct{}][]pendingPacket

	// FIFO of channels used to cancel the oldest goroutine waiting for
	// link-address resolution.
	//
	// cancelChans holds the same channels that are used as keys to packets.
	//
	// +checklocks:packetsPendingLinkResolutionMutex
	cancelChans []<-chan struct{}

	// retainedBytes holds the independent clone storage and distinct UDP write
	// charges of each packet queue.
	//
	// +checklocks:packetsPendingLinkResolutionMutex
	retainedBytes map[<-chan struct{}]int

	// writeCharges holds the number of pending clones for each UDP write result.
	//
	// +checklocks:packetsPendingLinkResolutionMutex
	writeCharges map[<-chan struct{}]map[*UDPWriteResult]int
}

// packetsPendingLinkResolution is a queue of packets pending link resolution.
//
// Once link resolution completes successfully, the packets will be written.
//
// +stateify savable
type packetsPendingLinkResolution struct {
	nic *nic
	mu  packetsPendingLinkResolutionMu `state:"nosave"`
}

func (f *packetsPendingLinkResolution) incrementOutgoingPacketErrors(pkt *PacketBuffer) {
	increment := func() {
		f.nic.stack.stats.IP.OutgoingPacketErrors.Increment()
		if ipEndpointStats, ok := f.nic.getNetworkEndpoint(pkt.NetworkProtocolNumber).Stats().(IPNetworkEndpointStats); ok {
			ipEndpointStats.IPStats().OutgoingPacketErrors.Increment()
		}
	}
	if pkt.GSOOptions.WriteResult == nil && len(pkt.GSOOptions.AdditionalWriteResults) == 0 {
		increment()
		return
	}
	ForEachUDPWriteResult(pkt, func(result *UDPWriteResult) {
		result.ReportOutgoingPacketError(increment)
	})
}

func (f *packetsPendingLinkResolution) init(nic *nic) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nic = nic
	f.mu.packets = make(map[<-chan struct{}][]pendingPacket)
	f.mu.retainedBytes = make(map[<-chan struct{}]int)
	f.mu.writeCharges = make(map[<-chan struct{}]map[*UDPWriteResult]int)
}

// afterLoad is invoked by stateify.
func (f *packetsPendingLinkResolution) afterLoad(context.Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mu.packets = make(map[<-chan struct{}][]pendingPacket)
	f.mu.retainedBytes = make(map[<-chan struct{}]int)
	f.mu.writeCharges = make(map[<-chan struct{}]map[*UDPWriteResult]int)
}

// validateUDPWriteResultForSave returns an error when a pending write lacks
// the originating endpoint identity needed after restore.
func validateUDPWriteResultForSave(pkt *PacketBuffer) error {
	var validationErr error
	ForEachUDPWriteResult(pkt, func(result *UDPWriteResult) {
		if validationErr != nil {
			return
		}
		if result.EndpointStats == nil {
			validationErr = fmt.Errorf("pending UDP write result has no originating endpoint stats")
			return
		}
		if result.WriteOwner == nil {
			validationErr = fmt.Errorf("pending UDP write result has no originating endpoint")
		}
	})
	return validationErr
}

func validateUDPWriteResultsForSave(pending []pendingPacket) error {
	for _, p := range pending {
		if err := validateUDPWriteResultForSave(p.pkt); err != nil {
			return err
		}
	}
	return nil
}

func validateUDPWritePacketsForSave(packets []*PacketBuffer) error {
	for _, pkt := range packets {
		if err := validateUDPWriteResultForSave(pkt); err != nil {
			return err
		}
	}
	return nil
}

type restoredUDPWriteCharge struct {
	release   func()
	remaining atomicbitops.Int64
}

func (c *restoredUDPWriteCharge) attach(pkt *PacketBuffer) {
	previousRelease := pkt.onRelease
	pkt.onRelease = func() {
		if previousRelease != nil {
			previousRelease()
		}
		if c.remaining.Add(-1) == 0 {
			c.release()
		}
	}
}

type udpWriteRestoreState struct {
	charges map[*UDPWriteResult]*restoredUDPWriteCharge
}

func newUDPWriteRestoreState(pendingQueues [][]pendingPacket) *udpWriteRestoreState {
	state := &udpWriteRestoreState{charges: make(map[*UDPWriteResult]*restoredUDPWriteCharge)}
	for _, pending := range pendingQueues {
		for _, p := range pending {
			ForEachUDPWriteResult(p.pkt, func(result *UDPWriteResult) {
				if result.EndpointStats == nil || p.pkt.onRelease != nil {
					return
				}
				if charge, ok := state.charges[result]; ok {
					charge.remaining.Add(1)
					return
				}
				if result.WriteOwner == nil {
					panic("pending UDP write result has no originating endpoint")
				}
				charge := result.SendBufferCharge
				if charge == 0 {
					charge = int64(p.pkt.ReservedHeaderBytes()) + int64(p.pkt.Data().Size())
				}
				restoredCharge := &restoredUDPWriteCharge{release: result.WriteOwner.RestorePendingUDPWrite(charge)}
				restoredCharge.remaining.Store(1)
				state.charges[result] = restoredCharge
			})
		}
	}
	return state
}

// restoreUDPWriteResults restores send-buffer ownership for pending packets
// before link resolution restarts.
func (s *Stack) restoreUDPWriteResults(pending []pendingPacket, state *udpWriteRestoreState) {
	for _, p := range pending {
		if p.pkt.onRelease != nil {
			continue
		}
		ForEachUDPWriteResult(p.pkt, func(result *UDPWriteResult) {
			if result.EndpointStats == nil {
				return
			}
			state.charges[result].attach(p.pkt)
		})
	}
}

// pendingPacketMemSize returns the clone memory charged to a pending queue.
// Intact UDP GSO packets with shared payload exclude payload represented by the
// original write's send-buffer charge. Other live pending clones include their
// independent storage and every retained ancestor. Payload shared with the
// original write or an immediate parent is charged only once.
func pendingPacketMemSize(pkt *PacketBuffer) int {
	if HasUDPWriteCharge(pkt) && pkt.GSOOptions.WriteResultPendingClone {
		charge := pkt.MemSize()
		if pkt.GSOOptions.WriteResultPayloadShared || pkt.GSOOptions.WriteResultParentPayloadShared {
			charge -= int(pkt.Data().Size())
		}
		return charge + pkt.GSOOptions.WriteResultRetainedParentMemSize
	}
	if IsUDPGSO(pkt) && HasUDPWriteCharge(pkt) && pkt.GSOOptions.WriteResultPayloadShared {
		return pkt.MemSize() - int(pkt.Data().Size())
	}
	return pkt.MemSize()
}

// queueRetainedBytesLocked returns the queue's saved byte charge, rebuilding
// it and the per-result clone counts once from restored packets. The first
// intact packet for each write result represents the original payload charge,
// and later independently restored clones retain their full memory charge.
//
// +checklocks:f.mu.packetsPendingLinkResolutionMutex
func (f *packetsPendingLinkResolution) queueRetainedBytesLocked(ch <-chan struct{}, packets []pendingPacket) int {
	if bytes, ok := f.mu.retainedBytes[ch]; ok {
		return bytes
	}
	bytes := 0
	charges := make(map[*UDPWriteResult]int)
	for _, p := range packets {
		result := p.pkt.GSOOptions.WriteResult
		if result != nil && len(p.pkt.GSOOptions.AdditionalWriteResults) == 0 && charges[result] == 0 && IsUDPGSO(p.pkt) && !p.pkt.NetworkPacketInfo.IsForwardedPacket {
			p.pkt.GSOOptions.WriteResultPayloadShared = true
		}
		bytes += pendingPacketMemSize(p.pkt)
		ForEachUDPWriteResult(p.pkt, func(result *UDPWriteResult) {
			if result.SendBufferCharge == 0 {
				return
			}
			charges[result]++
			if charges[result] == 1 {
				bytes += int(result.SendBufferCharge)
			}
		})
	}
	f.mu.writeCharges[ch] = charges
	f.mu.retainedBytes[ch] = bytes
	return bytes
}

// cancel drains all pending packet queues and release all packet
// references.
func (f *packetsPendingLinkResolution) cancel() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ch, pendingPackets := range f.mu.packets {
		for _, p := range pendingPackets {
			p.pkt.DecRef()
		}
		delete(f.mu.packets, ch)
		delete(f.mu.retainedBytes, ch)
		delete(f.mu.writeCharges, ch)
	}
	f.mu.cancelChans = nil
}

// dequeue any pending packets associated with ch.
//
// If err is nil, packets will be written and sent to the given remote link
// address.
func (f *packetsPendingLinkResolution) dequeue(ch <-chan struct{}, linkAddr tcpip.LinkAddress, err tcpip.Error) {
	f.mu.Lock()
	packets, ok := f.mu.packets[ch]
	delete(f.mu.packets, ch)
	delete(f.mu.retainedBytes, ch)
	delete(f.mu.writeCharges, ch)

	if ok {
		for i, cancelChan := range f.mu.cancelChans {
			if cancelChan == ch {
				f.mu.cancelChans = append(f.mu.cancelChans[:i], f.mu.cancelChans[i+1:]...)
				break
			}
		}
	}

	f.mu.Unlock()

	if ok {
		f.dequeuePackets(packets, linkAddr, err)
	}
}

// enqueue a packet to be sent once link resolution completes.
//
// If the maximum number of pending resolutions is reached, the packets
// associated with the oldest link resolution will be dequeued as if they failed
// link resolution.
func (f *packetsPendingLinkResolution) enqueue(r *Route, pkt *PacketBuffer) tcpip.Error {
	f.mu.Lock()
	// Make sure we attempt resolution while holding f's lock so that we avoid
	// a race where link resolution completes before we enqueue the packets.
	//
	//   A @ T1: Call ResolvedFields (get link resolution channel)
	//   B @ T2: Complete link resolution, dequeue pending packets
	//   C @ T1: Enqueue packet that already completed link resolution (which will
	//       never dequeue)
	//
	// To make sure B does not interleave with A and C, we make sure A and C are
	// done while holding the lock.
	routeInfo, ch, err := r.resolvedFields(nil)
	switch err.(type) {
	case nil:
		// The route resolved immediately, so we don't need to wait for link
		// resolution to send the packet.
		f.mu.Unlock()
		pkt.EgressRoute = routeInfo
		return f.nic.writePacket(pkt)
	case *tcpip.ErrWouldBlock:
		// We need to wait for link resolution to complete.
	default:
		f.mu.Unlock()
		return err
	}

	defer f.mu.Unlock()

	pendingPkt := CloneForUDPWrite(pkt)
	pendingPkt.GSOOptions.WriteResultPendingClone = true
	packets, ok := f.mu.packets[ch]
	packets = append(packets, pendingPacket{
		routeInfo: routeInfo,
		pkt:       pendingPkt,
	})
	retainedBytes := f.queueRetainedBytesLocked(ch, packets[:len(packets)-1]) + pendingPacketMemSize(pendingPkt)
	if result := pendingPkt.GSOOptions.WriteResult; result != nil && result.SendBufferCharge != 0 {
		charges := f.mu.writeCharges[ch]
		if charges == nil {
			charges = make(map[*UDPWriteResult]int)
			f.mu.writeCharges[ch] = charges
		}
		charges[result]++
		if charges[result] == 1 {
			retainedBytes += int(result.SendBufferCharge)
		}
	}
	for _, result := range pendingPkt.GSOOptions.AdditionalWriteResults {
		if result.SendBufferCharge != 0 {
			charges := f.mu.writeCharges[ch]
			if charges == nil {
				charges = make(map[*UDPWriteResult]int)
				f.mu.writeCharges[ch] = charges
			}
			charges[result]++
			if charges[result] == 1 {
				retainedBytes += int(result.SendBufferCharge)
			}
		}
	}

	// Bound the queue to full-sized skbs and evict only whole aggregates.
	maxRetainedBytes := maxPendingPacketsPerResolution * int(f.nic.MTU())
	for len(packets) > 1 && (len(packets) > maxPendingPacketsPerResolution || retainedBytes > maxRetainedBytes) {
		oldest := packets[0].pkt
		f.incrementOutgoingPacketErrors(oldest)
		retainedBytes -= pendingPacketMemSize(oldest)
		if result := oldest.GSOOptions.WriteResult; result != nil && result.SendBufferCharge != 0 {
			charges := f.mu.writeCharges[ch]
			charges[result]--
			if charges[result] == 0 {
				retainedBytes -= int(result.SendBufferCharge)
				delete(charges, result)
			}
		}
		for _, result := range oldest.GSOOptions.AdditionalWriteResults {
			if result.SendBufferCharge != 0 {
				charges := f.mu.writeCharges[ch]
				charges[result]--
				if charges[result] == 0 {
					retainedBytes -= int(result.SendBufferCharge)
					delete(charges, result)
				}
			}
		}
		oldest.DecRef()
		packets[0] = pendingPacket{}
		packets = packets[1:]
	}
	if len(packets) > maxPendingPacketsPerResolution {
		panic(fmt.Sprintf("holding more queued packets than expected; got = %d, want <= %d", len(packets), maxPendingPacketsPerResolution))
	}

	f.mu.packets[ch] = packets
	f.mu.retainedBytes[ch] = retainedBytes

	if ok {
		return nil
	}

	cancelledPackets := f.newCancelChannelLocked(ch)

	if len(cancelledPackets) != 0 {
		// Dequeue the pending packets in a new goroutine to not hold up the current
		// goroutine as handing link resolution failures may be a costly operation.
		go f.dequeuePackets(cancelledPackets, "" /* linkAddr */, &tcpip.ErrAborted{})
	}

	return nil
}

// newCancelChannelLocked appends the link resolution channel to a FIFO. If the
// maximum number of pending resolutions is reached, the oldest channel will be
// removed and its associated pending packets will be returned.
//
// +checklocks:f.mu.packetsPendingLinkResolutionMutex
func (f *packetsPendingLinkResolution) newCancelChannelLocked(newCH <-chan struct{}) []pendingPacket {
	f.mu.cancelChans = append(f.mu.cancelChans, newCH)
	if len(f.mu.cancelChans) <= maxPendingResolutions {
		return nil
	}

	ch := f.mu.cancelChans[0]
	f.mu.cancelChans[0] = nil
	f.mu.cancelChans = f.mu.cancelChans[1:]
	if l := len(f.mu.cancelChans); l > maxPendingResolutions {
		panic(fmt.Sprintf("max pending resolutions reached; got %d active resolutions, max = %d", l, maxPendingResolutions))
	}

	packets, ok := f.mu.packets[ch]
	if !ok {
		panic("must have a packet queue for an uncancelled channel")
	}
	delete(f.mu.packets, ch)
	delete(f.mu.retainedBytes, ch)
	delete(f.mu.writeCharges, ch)

	return packets
}

func (f *packetsPendingLinkResolution) dequeuePackets(packets []pendingPacket, linkAddr tcpip.LinkAddress, err tcpip.Error) {
	for _, p := range packets {
		if err == nil {
			p.routeInfo.RemoteLinkAddress = linkAddr
			p.pkt.EgressRoute = p.routeInfo
			_ = f.nic.writePacket(p.pkt)
		} else {
			f.incrementOutgoingPacketErrors(p.pkt)

			if linkResolvableEP, ok := f.nic.getNetworkEndpoint(p.pkt.NetworkProtocolNumber).(LinkResolvableNetworkEndpoint); ok {
				linkResolvableEP.HandleLinkResolutionFailure(p.pkt)
			}
		}
		p.pkt.DecRef()
	}
}
