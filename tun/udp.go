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
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/phantom-go/phantom/client"
)

const (
	// udpIdle is how long a socket may be silent before it is forgotten here and
	// on the server.
	udpIdle = time.Minute
	// udpQueue is how many datagrams wait for the server; what comes beyond is
	// lost, as anywhere on the internet.
	udpQueue = 64
	// udpOpen is how long the server may take to open a socket.
	udpOpen = 10 * time.Second
)

// flowKey identifies what one socket on the server is for: a socket of an app,
// which may then exchange datagrams with anyone (calls and games need that), or
// what it sends to a name. A name needs a socket of its own, because the answers
// come from an address that the app does not know, and must seem to come from the
// one that stands for the name. So does each target that is reached directly.
type flowKey struct {
	app    netip.AddrPort
	to     netip.AddrPort // zero for a socket that is for anyone, with port 0 for a name
	direct bool
}

type flow struct {
	t    *Tunnel
	key  flowKey
	open func(context.Context) (packetConn, error)
	send chan datagram
	last atomic.Int64 // UnixNano
	ctx  context.Context
	end  context.CancelFunc
}

type datagram struct {
	b    []byte
	host string
	port uint16
}

// handleUDP takes a datagram from an app. It never waits.
func (t *Tunnel) handleUDP(ip header.IPv4) {
	u := header.UDP(ip.Payload())
	// Fragments are not put together: nothing that large would get through the
	// internet as one datagram either.
	if ip.More() || ip.FragmentOffset() != 0 || len(u) < header.UDPMinimumSize ||
		int(u.Length()) < header.UDPMinimumSize || int(u.Length()) > len(u) {
		return
	}
	app := netip.AddrPortFrom(addrOf(ip.SourceAddress()), u.SourcePort())
	to := netip.AddrPortFrom(addrOf(ip.DestinationAddress()), u.DestinationPort())
	payload := u[header.UDPMinimumSize:u.Length()]
	if to.Port() == 53 {
		if a := t.names.answer(payload, t.direct.Load().has); a != nil {
			t.sendUDP(to, app, a)
		}
		return
	}
	if to.Addr().IsMulticast() || to.Addr().IsUnspecified() ||
		to.Addr() == Prefix.Addr() || to.Addr() == prefixBroadcast || to.Addr() == broadcast {
		return // meant for a local network
	}
	d := t.direct.Load()
	host, isDirect, ok := t.target(to.Addr(), d)
	if !ok || to.Port() == 443 {
		t.refuseUDP(ip)
		return
	}
	if len(payload) > client.MaxDatagram {
		return
	}
	key, open := flowKey{app: app, direct: isDirect}, t.dialer.ListenPacket
	switch {
	case isDirect:
		key.to = to
		open = func(ctx context.Context) (packetConn, error) { return t.listenDirect(ctx, host, to.Port()) }
	case Prefix.Contains(to.Addr()):
		key.to = netip.AddrPortFrom(to.Addr(), 0)
	}
	f := t.flow(key, open)
	if f == nil {
		return
	}
	f.last.Store(time.Now().UnixNano())
	select {
	case f.send <- datagram{append([]byte(nil), payload...), host, to.Port()}:
	default:
	}
}

var (
	broadcast       = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	prefixBroadcast = netip.AddrFrom4([4]byte{198, 19, 255, 255})
)

// flow returns the flow for key, starting it with a socket from open if there is
// none.
func (t *Tunnel) flow(key flowKey, open func(context.Context) (packetConn, error)) *flow {
	t.mu.Lock()
	defer t.mu.Unlock()
	if f := t.flows[key]; f != nil {
		return f
	}
	// Those that are ending count too, so that they cannot pile up.
	if t.closed || t.sockets >= 2*t.cfg.MaxUDP {
		return nil
	}
	if len(t.flows) >= t.cfg.MaxUDP {
		var oldest *flow
		for _, f := range t.flows {
			if oldest == nil || f.last.Load() < oldest.last.Load() {
				oldest = f
			}
		}
		oldest.closeLocked()
	}
	f := &flow{t: t, key: key, open: open, send: make(chan datagram, udpQueue)}
	f.ctx, f.end = context.WithCancel(t.ctx)
	t.flows[key] = f
	t.sockets++
	t.work.Go(func() {
		f.run()
		t.mu.Lock()
		f.closeLocked()
		t.sockets--
		t.mu.Unlock()
	})
	return f
}

// closeLocked ends f. Caller holds t.mu.
func (f *flow) closeLocked() {
	f.end()
	if f.t.flows[f.key] == f {
		delete(f.t.flows, f.key)
	}
}

// run carries what the app sends, until the flow ends and nothing of it is left.
func (f *flow) run() {
	ctx, cancel := context.WithTimeout(f.ctx, udpOpen)
	p, err := f.open(ctx)
	cancel()
	if err != nil {
		return
	}
	received := make(chan struct{})
	go func() { f.receive(p); f.end(); close(received) }()
	defer func() { p.Close(); <-received }()
	defer context.AfterFunc(f.ctx, func() { p.Close() })() // ends a write in progress
	idle := time.NewTimer(udpIdle)
	defer idle.Stop()
	for {
		select {
		case d := <-f.send:
			if p.WriteTo(d.b, d.host, d.port) != nil {
				return
			}
		case <-idle.C:
			left := udpIdle - time.Since(time.Unix(0, f.last.Load()))
			if left <= 0 {
				return
			}
			idle.Reset(left)
		case <-f.ctx.Done():
			return
		}
	}
}

// receive carries what comes back.
func (f *flow) receive(p packetConn) {
	b := make([]byte, client.MaxDatagram)
	for {
		n, host, port, err := p.ReadFrom(b)
		if err != nil || f.ctx.Err() != nil { // another one may have taken its place
			return
		}
		f.last.Store(time.Now().UnixNano())
		from := f.key.to.Addr()
		if !from.IsValid() {
			if from, err = netip.ParseAddr(host); err != nil || !from.Is4() {
				continue
			}
		}
		f.t.sendUDP(netip.AddrPortFrom(from, port), f.key.app, b[:n])
	}
}

// sendUDP gives an app a datagram. One larger than the MTU is dropped.
func (t *Tunnel) sendUDP(from, to netip.AddrPort, payload []byte) {
	size := header.UDPMinimumSize + len(payload)
	if header.IPv4MinimumSize+size > t.cfg.MTU {
		return
	}
	t.sendIPv4(from.Addr(), to.Addr(), header.UDPProtocolNumber, size, func(b []byte) {
		u := header.UDP(b)
		u.Encode(&header.UDPFields{SrcPort: from.Port(), DstPort: to.Port(), Length: uint16(size)})
		copy(u.Payload(), payload)
		sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber,
			tcpip.AddrFrom4(from.Addr().As4()), tcpip.AddrFrom4(to.Addr().As4()), uint16(size))
		if sum = ^checksum.Checksum(b, sum); sum == 0 {
			sum = 0xffff // 0 means that there is none
		}
		u.SetChecksum(sum)
	})
}
