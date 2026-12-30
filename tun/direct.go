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
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/phantom-go/phantom/internal/relay"
)

const (
	// directTimeout is how long a target that is reached directly may take to
	// answer.
	directTimeout = 10 * time.Second
	// directIdle is how long a direct connection may be silent. Without the tunnel
	// nothing would end it; when there is no more room, those silent for longest
	// are ended anyway.
	directIdle = time.Hour
)

// direct is what goes past the server.
type direct struct {
	names    map[string]struct{}
	prefixes []netip.Prefix
}

func parseDirect(list []string) (*direct, error) {
	d := &direct{names: make(map[string]struct{})}
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			a := p.Addr().Unmap()
			bits := p.Bits()
			if p.Addr().Is4In6() {
				if bits -= 96; bits < 0 {
					return nil, fmt.Errorf("tun: %q has more in it than IPv4 addresses", s)
				}
			}
			d.prefixes = append(d.prefixes, netip.PrefixFrom(a, bits).Masked())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			d.prefixes = append(d.prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(s, "."))
		if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, "..") || strings.ContainsAny(name, " */:\t\r\n") {
			return nil, fmt.Errorf("tun: %q is not a name, an address or a prefix", s)
		}
		for _, c := range []byte(name) {
			if c < 0x21 || c > 0x7e {
				return nil, fmt.Errorf("tun: %q is not a name, an address or a prefix", s)
			}
		}
		d.names[name] = struct{}{}
	}
	return d, nil
}

// has reports whether host, a name in lower case or an address, goes directly.
func (d *direct) has(host string) bool {
	if len(d.names) == 0 && len(d.prefixes) == 0 {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		for _, p := range d.prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for {
		if _, ok := d.names[host]; ok {
			return true
		}
		_, parent, ok := strings.Cut(host, ".")
		if !ok {
			return false
		}
		host = parent
	}
}

// SetDirect replaces Config.Direct, for connections that begin from now on. It
// needs Config.DialDirect, unless list is empty.
func (t *Tunnel) SetDirect(list []string) error {
	if len(list) > 0 && t.cfg.DialDirect == nil {
		return fmt.Errorf("tun: Direct requires DialDirect to bypass the tunnel interface")
	}
	d, err := parseDirect(list)
	if err != nil {
		return err
	}
	t.direct.Store(d)
	return nil
}

func (t *Tunnel) dialDirect(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, directTimeout)
	defer cancel()
	return t.cfg.DialDirect(ctx, network, address)
}

// relayDirect carries c to a target past the server.
func (t *Tunnel) relayDirect(ctx context.Context, c net.Conn, address string) error {
	target, err := t.dialDirect(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer target.Close()
	relay.Pipe(ctx, c, target, directIdle)
	return ctx.Err()
}

// directPacket is a socket for the datagrams that an app sends to one target.
type directPacket struct {
	net.Conn
	host string
	port uint16
}

func (d directPacket) WriteTo(b []byte, _ string, _ uint16) error {
	_, err := d.Write(b)
	return err
}

func (d directPacket) ReadFrom(b []byte) (int, string, uint16, error) {
	n, err := d.Read(b)
	return n, d.host, d.port, err
}

func (t *Tunnel) listenDirect(ctx context.Context, host string, port uint16) (packetConn, error) {
	c, err := t.dialDirect(ctx, "udp", hostPort(host, port))
	if err != nil {
		return nil, err
	}
	return directPacket{c, host, port}, nil
}
