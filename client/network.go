// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// route is the address from which the device reaches the internet, one for each
// version of IP; it is invalid for one that has no way there. It changes when the
// device moves to another network.
type route struct{ v4, v6 netip.Addr }

// currentRoute asks the system, which sends nothing for that. It is a variable
// for tests.
var currentRoute = func() route {
	from := func(to string) netip.Addr { // an address reserved for documentation
		c, err := net.Dial("udp", net.JoinHostPort(to, "9"))
		if err != nil {
			return netip.Addr{}
		}
		defer c.Close()
		return addrOf(c.LocalAddr())
	}
	return route{from("192.0.2.1"), from("2001:db8::1")}
}

func addrOf(a net.Addr) netip.Addr {
	var ap netip.AddrPort
	switch a := a.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	}
	return ap.Addr().Unmap().WithZone("")
}

// of returns the address used to reach remote.
func (r route) of(remote netip.Addr) netip.Addr {
	if remote.Is4() {
		return r.v4
	}
	return r.v6
}

// ours reports whether a still is an address of the device.
func ours(a netip.Addr) bool {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 0)))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// NetworkChanged is for when the device may have changed networks, which it need
// not be sure of. If it now reaches the internet from another address than a
// connection to the server, that gets no new streams. Those it has may go on for
// half a minute if the old address still exists; otherwise they end at once.
//
// Nothing is sent. Whether a connection has survived in a network that is still
// the same shows when it is next used: one that has been silent for a while is
// first asked for a sign of life, and replaced if there is none.
func (c *Client) NetworkChanged() { c.pool.moved() }

// attemptDelay is how long a connection attempt to one of the server's addresses
// has a head start before the next one (RFC 8305).
const attemptDelay = 250 * time.Millisecond

// dialTCP connects to the server.
//
// TCP's own keep-alive is off: it would wake the radio of a phone every 15 s, and
// there is one for the session.
func (c *Client) dialTCP(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: -1}
	if c.cfg.Lookup == nil {
		return d.DialContext(ctx, "tcp", c.cfg.Server)
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel() // ends the attempts that are still under way
	addrs, port, err := c.lookup(ctx)
	if err != nil {
		return nil, err
	}
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(addrs))
	next := time.NewTimer(0)
	defer next.Stop()
	started, failed := 0, 0
	for {
		select {
		case <-next.C:
			to := netip.AddrPortFrom(addrs[started], port).String()
			started++
			go func() {
				conn, err := d.DialContext(ctx, "tcp", to)
				results <- result{conn, err}
			}()
			if started < len(addrs) {
				next.Reset(attemptDelay)
			}
		case r := <-results:
			if r.err == nil {
				go func(others int) {
					for range others {
						if r := <-results; r.err == nil {
							r.conn.Close()
						}
					}
				}(started - failed - 1)
				return r.conn, nil
			}
			if failed++; failed == len(addrs) {
				return nil, r.err
			}
			if ctx.Err() != nil {
				go func(others int) {
					for range others {
						if r := <-results; r.err == nil {
							r.conn.Close()
						}
					}
				}(started - failed)
				return nil, ctx.Err()
			}
			if started < len(addrs) {
				next.Reset(0)
			}
		}
	}
}

// lookup returns the server's addresses. There is at least one.
func (c *Client) lookup(ctx context.Context) ([]netip.Addr, uint16, error) {
	host, p, err := net.SplitHostPort(c.cfg.Server)
	if err != nil {
		return nil, 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return nil, 0, err
	}
	addrs, err := c.cfg.Lookup(ctx, host)
	if err == nil && len(addrs) == 0 {
		err = errors.New("the server's name has no address")
	}
	if err != nil {
		return nil, 0, err
	}
	return addrs, uint16(port), nil
}
