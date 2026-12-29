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
	"context"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/socks5"
)

const (
	socksTimeout = 10 * time.Second
	udpTimeout   = 30 * time.Second // to open an association
	// maxApps limits the connections of apps served at one time. Beyond it new
	// ones are closed at once: while the server cannot be reached, a program
	// that keeps trying would otherwise use up memory and file descriptors.
	maxApps = 4096
)

// serve accepts SOCKS5 connections until ln is closed.
func serve(ln net.Listener, c *client.Client) {
	slots := make(chan struct{}, maxApps)
	var warned time.Time
	acceptLoop(ln, func(conn net.Conn) {
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			if now := time.Now(); now.Sub(warned) > time.Minute {
				warned = now
				log.Warn("too many connections at once; new ones are refused", "limit", maxApps)
			}
			return
		}
		go func() {
			defer func() { <-slots }()
			defer conn.Close()
			serveApp(conn, c)
		}()
	})
}

// acceptLoop accepts until ln is closed. After an error that may last, such as
// too many open files, it waits a little longer each time.
func acceptLoop(ln net.Listener, handle func(net.Conn)) {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			log.Error("accept", "err", err, "backoff", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		handle(conn)
	}
}

// serveApp serves one SOCKS5 connection. Nothing is sent to the server before
// its handshake has succeeded, so that apps that only check whether the proxy is
// there cost nothing.
func serveApp(conn net.Conn, c *client.Client) {
	// An app that connects and never completes the handshake must not stay.
	conn.SetDeadline(time.Now().Add(socksTimeout))
	req, err := socks5.Handshake(conn)
	if err != nil {
		log.Debug("socks5 handshake", "err", err)
		return
	}
	conn.SetDeadline(time.Time{})

	if !req.IsUDP {
		if err := c.Relay(context.Background(), conn, net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))); err != nil {
			log.Debug("relay", "err", err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), udpTimeout)
	pc, err := c.ListenPacket(ctx)
	cancel()
	if err != nil {
		log.Debug("udp associate", "err", err)
		return
	}
	serveUDP(conn, pc)
}

// packetConn is what serveUDP needs of a client.PacketConn.
type packetConn interface {
	WriteTo(b []byte, host string, port uint16) error
	ReadFrom(b []byte) (n int, host string, port uint16, err error)
	Close() error
}

// serveUDP serves one SOCKS5 UDP ASSOCIATE until the TCP connection it belongs
// to, or the association on the server, ends. It closes pc.
//
// Security: the relay socket accepts datagrams only from the IP that opened
// the TCP control connection, and locks onto the first sender's port
// (RFC 1928 §7): no other process can inject datagrams into the association
// or have its replies sent to it. The socket is bound to the control
// connection's local IP, so UDP works when the SOCKS listener is on a LAN
// address.
func serveUDP(tcpConn net.Conn, pc packetConn) {
	defer pc.Close()
	localIP := net.IPv4(127, 0, 0, 1)
	if la, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
		localIP = la.IP
	}
	var peerIP net.IP
	if ra, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok {
		peerIP = ra.IP
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		log.Error("listen local udp", "err", err)
		return
	}
	defer udpConn.Close()
	bound := udpConn.LocalAddr().(*net.UDPAddr)
	if err := socks5.SendReply(tcpConn, socks5.RepSuccess, bound.IP.String(), uint16(bound.Port)); err != nil {
		return
	}

	done := make(chan struct{}, 3)
	var app atomic.Pointer[net.UDPAddr]
	go func() { // app -> server
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if peerIP != nil && !addr.IP.Equal(peerIP) {
				continue // not the owner of this association
			}
			if cur := app.Load(); cur == nil {
				app.Store(addr)
			} else if cur.Port != addr.Port {
				continue
			}
			req, err := socks5.ParseUDPHeader(buf[:n])
			if err != nil {
				continue
			}
			if len(req.Payload) > client.MaxDatagram {
				log.Debug("dropping oversized udp datagram", "size", len(req.Payload), "max", client.MaxDatagram)
				continue
			}
			if err := pc.WriteTo(req.Payload, req.Host, req.Port); err != nil {
				return
			}
		}
	}()
	go func() { // server -> app
		defer func() { done <- struct{}{} }()
		buf := make([]byte, client.MaxDatagram)
		out := make([]byte, 0, 4+1+255+2+client.MaxDatagram)
		for {
			n, host, port, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			to := app.Load()
			if to == nil {
				continue
			}
			packet, err := socks5.AppendUDPResponse(out[:0], host, port, buf[:n])
			if err != nil {
				continue
			}
			_, _ = udpConn.WriteToUDP(packet, to)
		}
	}()
	go func() { // the association lasts as long as the TCP connection
		defer func() { done <- struct{}{} }()
		var discard [256]byte
		for {
			if _, err := tcpConn.Read(discard[:]); err != nil {
				return
			}
		}
	}()
	<-done
}
