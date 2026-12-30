// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phantom-go/phantom/internal/metrics"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/relay"
)

// udpTarget is one destination of a UDP association.
type udpTarget struct {
	dst  netip.AddrPort   // resolved, SSRF-checked address
	name protocol.Address // the name the client used (reported back)
	last time.Time        // last datagram in either direction; guarded by mu
}

// udpTargets remembers the destinations of one association. When it is full
// the destinations idle for udpTargetIdle are forgotten, or failing that the
// least recently used one. (v2.0.0 never forgot a destination, so a
// long-lived association — BitTorrent DHT, games, P2P — silently stopped
// working after 256 distinct peers.)
type udpTargets struct {
	mu       sync.Mutex
	byName   map[string]*udpTarget         // client-supplied "host:port"
	byAddr   map[netip.AddrPort]*udpTarget // inbound filter
	capacity int
}

func newUDPTargets(capacity int) *udpTargets {
	return &udpTargets{
		byName:   make(map[string]*udpTarget),
		byAddr:   make(map[netip.AddrPort]*udpTarget),
		capacity: capacity,
	}
}

// lookup returns the destination for key and marks it used.
func (u *udpTargets) lookup(key string, now time.Time) (netip.AddrPort, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	t, ok := u.byName[key]
	if !ok {
		return netip.AddrPort{}, false
	}
	t.last = now
	return t.dst, true
}

// add records a new destination, making room first if needed.
func (u *udpTargets) add(key string, dst netip.AddrPort, name protocol.Address, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.byName) >= u.capacity {
		u.evictLocked(now)
	}
	t := &udpTarget{dst: dst, name: name, last: now}
	u.byName[key] = t
	u.byAddr[dst] = t
}

// inbound reports the name to use for a datagram from src, if src is a
// destination the client has sent to, and marks it used.
func (u *udpTargets) inbound(src netip.AddrPort, now time.Time) (protocol.Address, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	t, ok := u.byAddr[src]
	if !ok {
		return protocol.Address{}, false
	}
	t.last = now
	return t.name, true
}

func (u *udpTargets) evictLocked(now time.Time) {
	for k, t := range u.byName {
		if now.Sub(t.last) > udpTargetIdle {
			u.removeLocked(k, t)
		}
	}
	if len(u.byName) < u.capacity {
		return
	}
	var oldestKey string
	var oldest *udpTarget
	for k, t := range u.byName {
		if oldest == nil || t.last.Before(oldest.last) {
			oldestKey, oldest = k, t
		}
	}
	if oldest != nil {
		u.removeLocked(oldestKey, oldest)
	}
}

func (u *udpTargets) removeLocked(key string, t *udpTarget) {
	delete(u.byName, key)
	if u.byAddr[t.dst] != t {
		return
	}
	delete(u.byAddr, t.dst)
	// Another name may resolve to the same address: keep accepting replies.
	for _, o := range u.byName {
		if o.dst == t.dst {
			u.byAddr[t.dst] = o
			return
		}
	}
}

// udpCodec frames the datagrams of one association on its stream.
type udpCodec interface {
	// read returns the next datagram from the client; payload may alias buf
	// (MaxUDPPayloadLength bytes) and is valid until the next call.
	read(r *bufio.Reader, buf []byte) (dst protocol.Address, payload []byte, err error)
	// write sends a datagram received from src to the client.
	write(w io.Writer, src protocol.Address, payload []byte) error
}

// trojanUDP is the Trojan framing: ATYP|ADDR|PORT|LEN|CRLF|PAYLOAD.
type trojanUDP struct{}

func (trojanUDP) read(r *bufio.Reader, buf []byte) (protocol.Address, []byte, error) {
	return protocol.ReadUDPPacketInto(r, buf)
}

func (trojanUDP) write(w io.Writer, src protocol.Address, payload []byte) error {
	return protocol.WriteUDPPacket(w, src.Host, src.Port, payload)
}

// handleUDPRelay serves one UDP association.
//
// Since 2.0 an association uses ONE unconnected UDP socket for all its
// destinations (previously one connected socket + goroutine per destination,
// up to 256). This gives:
//
//   - endpoint-independent mapping: every destination sees the same source
//     port, the NAT behaviour games, WebRTC and other P2P traffic need;
//   - address-and-port-dependent filtering: inbound datagrams are accepted
//     only from address:port pairs the client has sent to, so the socket is
//     never an open inbound port;
//   - one fd and one reader goroutine per association instead of up to 256.
//
// It returns only after its reader goroutine has stopped writing to stream.
func handleUDPRelay(stream net.Conn, stats *metrics.UserStats, codec udpCodec) {
	sock, err := net.ListenUDP("udp", nil) // dual-stack, ephemeral port
	if err != nil {
		log.Debug("udp listen", "err", err)
		return
	}

	targets := newUDPTargets(maxUDPTargetsPerStream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Track activity in both directions so receive-only UDP streams are not
	// torn down while replies are still arriving.
	start := time.Now()
	var lastActivity atomic.Int64
	markActive := func() { lastActivity.Store(int64(time.Since(start))) }
	markActive()

	// Inbound: target -> client.
	inboundDone := make(chan struct{})
	go func() {
		defer close(inboundDone)
		bp := relay.GetBuffer()
		defer relay.PutBuffer(bp)
		buf := *bp
		for {
			n, from, err := sock.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			name, ok := targets.inbound(from, time.Now())
			if !ok || n > protocol.MaxUDPPayloadLength {
				continue // unsolicited or oversized: drop
			}
			markActive()
			if err := codec.write(stream, name, buf[:n]); err != nil {
				cancel()
				stream.Close()
				return
			}
			stats.Received.Add(uint64(n))
		}
	}()
	defer func() {
		cancel()
		sock.Close()
		stream.SetWriteDeadline(time.Now()) // unblock a pending write
		<-inboundDone
	}()

	// Outbound: client -> targets.
	br := bufio.NewReaderSize(stream, 16<<10)
	payloadBuf := make([]byte, protocol.MaxUDPPayloadLength)
	for {
		stream.SetReadDeadline(time.Now().Add(relay.DefaultIdleTimeout))
		addr, payload, err := codec.read(br, payloadBuf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(start)-time.Duration(lastActivity.Load()) < relay.DefaultIdleTimeout {
				continue
			}
			return
		}
		markActive()
		key := addr.String()
		now := time.Now()

		dst, ok := targets.lookup(key, now)
		if !ok {
			dst, err = safeResolveUDPContext(ctx, key, allowPrivateTargets)
			if err != nil {
				log.Debug("blocked or unresolvable udp target", "err", err)
				continue
			}
			targets.add(key, dst, addr, now)
		}

		if _, err := sock.WriteToUDPAddrPort(payload, dst); err != nil {
			log.Debug("udp send", "err", err)
			continue
		}
		stats.Sent.Add(uint64(len(payload)))
	}
}
