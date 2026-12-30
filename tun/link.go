// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package tun

import (
	"io"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// link connects the TCP stack with the interface. It implements
// stack.LinkEndpoint.
//
// The stack sends with the lock of the connection held. Its packets are therefore
// queued for a goroutine that writes them, which takes less CPU time than writing
// them on the spot. If the queue is full, the stack waits: a packet that is lost
// costs a TCP timeout.
type link struct {
	dev      io.ReadWriteCloser
	mtu      int
	headroom int // the header of utun, if any
	buffers  sync.Pool
	to       atomic.Pointer[stack.NetworkDispatcher]
	queue    chan *stack.PacketBuffer
	closed   chan struct{}
	written  chan struct{} // closed when the goroutine has ended

	sent atomic.Uint64 // bytes of IP packets given to the interface

	mu   sync.RWMutex // held for reading while something is put into queue
	gone bool         // nobody takes anything out of it any more
}

const linkQueue = 256 // packets

func newLink(dev io.ReadWriteCloser, mtu int, utun bool) *link {
	l := &link{dev: dev, mtu: mtu, queue: make(chan *stack.PacketBuffer, linkQueue),
		closed: make(chan struct{}), written: make(chan struct{})}
	if utun {
		l.headroom = 4
	}
	l.buffers.New = func() any { b := make([]byte, 0, l.headroom+mtu); return &b }
	go l.write()
	return l
}

// close closes the interface. When it returns, nothing is written to it any more,
// nothing is in the queue, and the stack does not wait.
func (l *link) close() error {
	close(l.closed)
	err := l.dev.Close()
	<-l.written
	l.mu.Lock()
	l.gone = true
	l.mu.Unlock()
	for len(l.queue) > 0 {
		(<-l.queue).DecRef()
	}
	return err
}

func (l *link) write() {
	defer close(l.written)
	for {
		select {
		case pkt := <-l.queue:
			// What cannot be written is lost; TCP sends it again.
			_ = l.send(func(b []byte) []byte {
				for _, v := range pkt.AsSlices() {
					b = append(b, v...)
				}
				return b
			})
			pkt.DecRef()
		case <-l.closed:
			return
		}
	}
}

// send writes the packet that fill appends to its argument.
func (l *link) send(fill func([]byte) []byte) error {
	p := l.buffers.Get().(*[]byte)
	defer l.buffers.Put(p)
	b := fill((*p)[:l.headroom])
	if l.headroom > 0 { // the address family, as macOS and iOS number them
		family := byte(2)
		if len(b) > l.headroom && b[l.headroom]>>4 == 6 {
			family = 30
		}
		b[0], b[1], b[2], b[3] = 0, 0, 0, family
	}
	_, err := l.dev.Write(b)
	if err == nil {
		l.sent.Add(uint64(len(b) - l.headroom))
	}
	return err
}

// deliver gives an IPv4 packet to the stack, which copies it.
func (l *link) deliver(p []byte) {
	to := l.to.Load()
	if to == nil {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	(*to).DeliverNetworkPacket(header.IPv4ProtocolNumber, pkt)
	pkt.DecRef()
}

func (l *link) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.gone {
		return 0, &tcpip.ErrClosedForSend{}
	}
	for i, pkt := range pkts.AsSlice() {
		select {
		case l.queue <- pkt.IncRef():
		case <-l.closed:
			pkt.DecRef()
			return i, &tcpip.ErrClosedForSend{}
		}
	}
	return pkts.Len(), nil
}

func (l *link) Attach(d stack.NetworkDispatcher) {
	if d == nil {
		l.to.Store(nil)
	} else {
		l.to.Store(&d)
	}
}

// Capabilities: the sums of what apps send were computed on this device, and
// nothing has touched the packets since.
func (l *link) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}

func (l *link) MTU() uint32                             { return uint32(l.mtu) }
func (l *link) SetMTU(uint32)                           {}
func (l *link) MaxHeaderLength() uint16                 { return 0 }
func (l *link) LinkAddress() tcpip.LinkAddress          { return "" }
func (l *link) SetLinkAddress(tcpip.LinkAddress)        {}
func (l *link) IsAttached() bool                        { return l.to.Load() != nil }
func (l *link) Wait()                                   {}
func (l *link) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (l *link) AddHeader(*stack.PacketBuffer)           {}
func (l *link) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (l *link) Close()                                  {}
func (l *link) SetOnCloseAction(func())                 {}
