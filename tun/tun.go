// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

// Package tun sends the traffic of a virtual network interface through a Phantom
// server: every app of a device is covered, without settings of its own.
//
//	c, err := client.New(cfg)
//	...
//	t, err := tun.New(dev, tun.Config{Client: c})
//	...
//	defer t.Close()
//
// The caller creates the interface, gives it Address and the MTU, makes it the
// default route for IPv4 and IPv6 and DNS the only DNS server, and keeps the
// connection to the Phantom server and the local network off it. How that is done
// differs from system to system.
//
// What happens to the packets:
//
//   - TCP goes to its target through the server.
//   - DNS queries are answered here. A name gets an address in Prefix that stands
//     for it; the server looks up the name when something connects to that address.
//     So no query leaves the device, and a connection does not wait for one.
//   - UDP goes through the server, except to port 443: HTTP/3 brings its own
//     encryption and congestion control, which gains nothing inside a tunnel, and
//     the sizes of its packets are not padded. It is refused at once, and apps use
//     TCP instead.
//   - IPv6 is refused at once, and apps use IPv4. The server still reaches targets
//     that have only IPv6, by name.
//   - Everything else is dropped, including what is meant for a private network.
//
// Nothing goes past the server except what Config.Direct names. While the server
// cannot be reached, connections fail.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/resolver"
)

var (
	// Address is for the interface.
	Address = netip.MustParsePrefix("198.18.0.1/15")
	// DNS is for the system's DNS settings. Queries to other servers are
	// answered in the same way.
	DNS = netip.MustParseAddr("198.18.0.2")
	// Prefix contains the addresses that stand for names. It is reserved for
	// network tests (RFC 2544), so nothing else uses it.
	Prefix = Address.Masked()
)

// Config configures a Tunnel. Only Client is required.
type Config struct {
	Client *client.Client

	// MTU is that of the interface, by default 1500. The packets do not leave
	// the device, so a larger one costs nothing and saves CPU time: 4000 more
	// than a third of all that downloads take.
	MTU int
	// Utun says that every packet has the 4-byte header of macOS and iOS.
	Utun bool

	// MaxTCP and MaxUDP limit the connections and the UDP sockets of apps, by
	// default 1024 and 128. For one more, that which has been silent for longest
	// is ended.
	MaxTCP, MaxUDP int
	// MaxPaused limits the TCP connections that an app has stopped reading, such
	// as paused videos, by default 8. Each occupies up to 1.2 MB. For one more,
	// that which was paused first is ended.
	MaxPaused int

	// Direct lists what does not go through the server: names, each of which
	// stands for all below it too, addresses and prefixes such as
	// "192.0.2.0/24". Those targets see the device's own address, and the network
	// it is in sees that it uses them.
	Direct []string
	// DialDirect connects to them like net.Dialer.DialContext; network is "tcp" or
	// "udp". There is no default: Direct needs it. It has to connect past the
	// interface, and must not look up names here: it would get addresses that lead
	// back here. On a phone TCP's keep-alive should be off, which wakes the radio
	// every 15 s.
	DialDirect func(ctx context.Context, network, address string) (net.Conn, error)
}

// Dialer is what a Tunnel needs of a client.Client.
type dialer interface {
	Relay(ctx context.Context, local net.Conn, target string) error
	ListenPacket(ctx context.Context) (packetConn, error)
}

type packetConn interface {
	WriteTo(b []byte, host string, port uint16) error
	ReadFrom(b []byte) (n int, host string, port uint16, err error)
	Close() error
}

type clientDialer struct{ *client.Client }

func (c clientDialer) ListenPacket(ctx context.Context) (packetConn, error) {
	p, err := c.Client.ListenPacket(ctx)
	if err != nil {
		return nil, err // not a nil *PacketConn
	}
	return p, nil
}

// Tunnel carries the traffic of one interface.
type Tunnel struct {
	cfg    Config
	dialer dialer
	link   *link
	stack  *stack.Stack
	names  *names
	direct atomic.Pointer[direct]
	read   atomic.Uint64 // bytes of IP packets from the interface

	ctx  context.Context // ended by Close
	end  context.CancelFunc
	work sync.WaitGroup // everything that uses the stack or the dialer
	done chan struct{}  // closed when the interface is no longer read
	err  error          // why, valid after done

	closing  sync.Once
	closeErr error

	// slots has an element for every connection that still occupies anything,
	// which one that was ended to make room does for a moment longer.
	slots chan struct{}
	watch watch

	// mu is not to be held while an endpoint is ended: that sends a packet, which
	// may have to wait.
	mu      sync.Mutex
	closed  bool
	conns   map[*appConn]struct{}
	flows   map[flowKey]*flow
	sockets int // flows that still occupy anything
}

// New starts to carry the traffic of dev, which returns one IP packet per Read
// and takes one per Write; both may be called at the same time, and Write
// concurrently. It does not connect to the server until there is something to
// carry. Close closes dev, which must end a Read and a Write in progress, but not
// the client.
func New(dev io.ReadWriteCloser, cfg Config) (*Tunnel, error) {
	if cfg.Client == nil {
		return nil, errors.New("tun: no client")
	}
	return newTunnel(dev, cfg, clientDialer{cfg.Client})
}

func newTunnel(dev io.ReadWriteCloser, cfg Config, d dialer) (*Tunnel, error) {
	for _, v := range []struct {
		p         *int
		def, most int
		name      string
	}{
		{&cfg.MTU, 1500, 65535, "MTU"},
		{&cfg.MaxTCP, 1024, 1 << 20, "MaxTCP"},
		{&cfg.MaxUDP, 128, 1 << 16, "MaxUDP"},
		{&cfg.MaxPaused, 8, 1 << 20, "MaxPaused"},
	} {
		if *v.p == 0 {
			*v.p = v.def
		}
		if *v.p < 1 || *v.p > v.most {
			return nil, fmt.Errorf("tun: %s %d is out of range", v.name, *v.p)
		}
	}
	if cfg.MTU < header.IPv4MinimumMTU {
		return nil, fmt.Errorf("tun: MTU %d is less than %d", cfg.MTU, header.IPv4MinimumMTU)
	}
	if len(cfg.Direct) > 0 && cfg.DialDirect == nil {
		return nil, errors.New("tun: Direct requires DialDirect to bypass the tunnel interface")
	}
	initialDirect, err := parseDirect(cfg.Direct)
	if err != nil {
		return nil, err
	}
	t := &Tunnel{
		cfg:    cfg,
		dialer: d,
		link:   newLink(dev, cfg.MTU, cfg.Utun),
		names:  newNames(),
		done:   make(chan struct{}),
		slots:  make(chan struct{}, cfg.MaxTCP),
		conns:  make(map[*appConn]struct{}),
		flows:  make(map[flowKey]*flow),
	}
	t.direct.Store(initialDirect)
	t.ctx, t.end = context.WithCancel(context.Background())
	if err := t.startStack(); err != nil {
		t.end()
		t.link.close()
		return nil, fmt.Errorf("tun: %v", err)
	}
	go t.receive()
	return t, nil
}

func (t *Tunnel) startStack() tcpip.Error {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.stack = s
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: uploadBuffer, Max: 2 * uploadBuffer}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: downloadBuffer, Max: 2 * downloadBuffer}
	wait, linger := tcpip.TCPTimeWaitTimeoutOption(timeWait), tcpip.TCPLingerTimeoutOption(finWait)
	for _, o := range []tcpip.SettableTransportProtocolOption{&rcv, &snd, &wait, &linger} {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return err
		}
	}
	const nic = 1
	if err := s.CreateNIC(nic, t.link); err != nil {
		return err
	}
	// It answers in the place of every address there is.
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		return err
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		return err
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	f := tcp.NewForwarder(s, uploadBuffer, maxHandshakes, t.acceptTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, f.HandlePacket)
	return nil
}

// receive distributes what the apps send, until the interface is closed.
func (t *Tunnel) receive() {
	defer close(t.done)
	b := make([]byte, t.link.headroom+t.cfg.MTU)
	for {
		n, err := t.link.dev.Read(b)
		if err != nil {
			t.err = err
			return
		}
		p := b[min(n, t.link.headroom):n]
		if len(p) == 0 {
			continue
		}
		t.read.Add(uint64(len(p)))
		switch p[0] >> 4 {
		case 4:
			ip := header.IPv4(p)
			if !ip.IsValid(len(p)) || addrOf(ip.DestinationAddress()).IsLoopback() || addrOf(ip.SourceAddress()).IsLoopback() {
				continue
			}
			switch ip.TransportProtocol() {
			case header.TCPProtocolNumber:
				t.link.deliver(p)
			case header.UDPProtocolNumber:
				t.handleUDP(ip)
			}
		case 6:
			t.refuseIPv6(p)
		}
	}
}

// target returns the name or address that an app means by an address it uses,
// using a single snapshot d of the Direct policy to avoid TOCTOU races and
// stale private-name leaks after SetDirect removes a private domain.
func (t *Tunnel) target(a netip.Addr, d *direct) (host string, isDirect bool, ok bool) {
	if Prefix.Contains(a) {
		name, found := t.names.name(a)
		if !found {
			return "", false, false
		}
		if d.has(name) {
			return name, true, true
		}
		if resolver.Public(name) && !strings.HasSuffix(name, ".arpa") {
			return name, false, true
		}
		return "", false, false
	}
	host = a.String()
	if d.has(host) {
		return host, true, true
	}
	return host, false, public(a)
}

// public reports whether a can be on the internet. Others would mean something
// else to the server than to the app.
func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && a.As4() != [4]byte{255, 255, 255, 255} &&
		!sharedAddresses.Contains(a) && !thisNetwork.Contains(a) &&
		!reservedAddresses.Contains(a) && !ietfProtocolAddresses.Contains(a)
}

var (
	sharedAddresses       = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598
	thisNetwork           = netip.MustParsePrefix("0.0.0.0/8")
	reservedAddresses     = netip.MustParsePrefix("240.0.0.0/4")
	ietfProtocolAddresses = netip.MustParsePrefix("192.0.0.0/24")
)

// Status describes a Tunnel at one moment.
type Status struct {
	TCP int // connections of apps
	UDP int // UDP sockets of apps
	// Sent and Received count the bytes that apps have sent and received so far,
	// with the headers of their packets.
	Sent, Received uint64
}

// Status returns the current status. That of the connection to the server is the
// client's.
func (t *Tunnel) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Status{TCP: len(t.slots), UDP: t.sockets, Sent: t.read.Load(), Received: t.link.sent.Load()}
}

// Wait returns when the tunnel no longer carries anything, with the reason: the
// error from reading the interface, or nil after Close.
func (t *Tunnel) Wait() error {
	<-t.done
	if t.ctx.Err() != nil {
		return nil
	}
	return t.err
}

// Close closes the interface, ends every connection and returns when nothing of
// them is left. If the server no longer takes anything, telling it is given up
// after a moment.
func (t *Tunnel) Close() error {
	t.closing.Do(func() { // whoever comes second waits
		t.mu.Lock()
		t.closed = true
		t.mu.Unlock()
		t.end()
		// First the interface: whatever ends a connection sends a packet, and
		// waits for room if the interface takes nothing. The watch ends
		// connections too.
		t.closeErr = t.link.close()
		t.watch.stop()
		<-t.done
		finished := make(chan struct{})
		go func() { t.work.Wait(); close(finished) }()
		for waiting := true; waiting; {
			// A handshake can only be ended this way, once it has begun.
			for _, e := range t.stack.RegisteredEndpoints() {
				e.Abort()
			}
			select {
			case <-finished:
				waiting = false
			case <-time.After(10 * time.Millisecond):
			}
		}
		t.stack.Destroy()
	})
	return t.closeErr
}

func addrOf(a tcpip.Address) netip.Addr { return netip.AddrFrom4(a.As4()) }

func hostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}
