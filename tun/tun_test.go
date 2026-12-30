package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// wire is one end of an interface: what is written to it is read at the other.
type wire struct {
	in, out chan []byte
	closed  chan struct{}
	once    *sync.Once
}

func newWire() (a, b *wire) {
	x, y, closed, once := make(chan []byte, 4096), make(chan []byte, 4096), make(chan struct{}), new(sync.Once)
	return &wire{x, y, closed, once}, &wire{y, x, closed, once}
}

func (w *wire) Read(b []byte) (int, error) {
	select {
	case p := <-w.in:
		return copy(b, p), nil
	case <-w.closed:
		return 0, os.ErrClosed
	}
}

func (w *wire) Write(b []byte) (int, error) {
	select {
	case w.out <- bytes.Clone(b):
		return len(b), nil
	case <-w.closed:
		return 0, os.ErrClosed
	}
}

// Close may be called from both ends.
func (w *wire) Close() error { w.once.Do(func() { close(w.closed) }); return nil }

// server stands for a client.Client: it connects targets to functions.
type server struct {
	relay func(local net.Conn, target string) error
	// relayUntil stands for a relay that is waiting for the server.
	relayUntil func(ctx context.Context) error
	udp        func(b []byte, host string, port uint16) (answers [][]byte, from string)

	sockets atomic.Int64
}

func (s *server) Relay(ctx context.Context, local net.Conn, target string) error {
	if s.relayUntil != nil {
		return s.relayUntil(ctx)
	}
	defer context.AfterFunc(ctx, func() { local.SetDeadline(time.Unix(1, 0)) })()
	return s.relay(local, target)
}

func (s *server) ListenPacket(ctx context.Context) (packetConn, error) {
	if s.udp == nil {
		return nil, errors.New("no UDP")
	}
	s.sockets.Add(1)
	return &fakeSocket{s: s, answers: make(chan answer, 100), closed: make(chan struct{})}, nil
}

type answer struct {
	b    []byte
	host string
	port uint16
}

type fakeSocket struct {
	s       *server
	answers chan answer
	closed  chan struct{}
	once    sync.Once
}

func (f *fakeSocket) WriteTo(b []byte, host string, port uint16) error {
	bs, from := f.s.udp(b, host, port)
	for _, b := range bs {
		f.answers <- answer{b, from, port}
	}
	return nil
}

func (f *fakeSocket) ReadFrom(b []byte) (int, string, uint16, error) {
	select {
	case a := <-f.answers:
		return copy(b, a.b), a.host, a.port, nil
	case <-f.closed:
		return 0, "", 0, net.ErrClosed
	}
}

func (f *fakeSocket) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

const nic = 1

var (
	phone4 = tcpip.AddrFrom4(Address.Addr().As4())
	phone6 = tcpip.AddrFrom16(netip.MustParseAddr("fd00::1").As16())
)

// phone is a device with a network stack of its own whose only interface leads
// to a Tunnel.
type phone struct {
	*stack.Stack
	t   *testing.T
	tun *Tunnel
}

func newPhone(t *testing.T, cfg Config, s *server) *phone {
	t.Helper()
	near, far := newWire()
	tunnel, err := newTunnel(near, cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	return phoneOn(t, far, tunnel)
}

// phoneOn returns a device at the other end of the interface of tunnel.
func phoneOn(t *testing.T, far *wire, tunnel *Tunnel) *phone {
	t.Helper()
	p := &phone{t: t, tun: tunnel, Stack: stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})}
	l := newLink(far, tunnel.cfg.MTU, tunnel.cfg.Utun)
	if err := p.CreateNIC(nic, l); err != nil {
		t.Fatal(err)
	}
	for proto, a := range map[tcpip.NetworkProtocolNumber]tcpip.Address{ipv4.ProtocolNumber: phone4, ipv6.ProtocolNumber: phone6} {
		if err := p.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: a.WithPrefix()}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	p.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	go func() {
		b := make([]byte, l.headroom+l.mtu)
		for {
			n, err := far.Read(b)
			if err != nil {
				return
			}
			q := b[l.headroom:n]
			proto := header.IPv4ProtocolNumber
			if q[0]>>4 == 6 {
				proto = header.IPv6ProtocolNumber
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(q)})
			(*l.to.Load()).DeliverNetworkPacket(proto, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() { p.Close(); l.close() })
	return p
}

func (p *phone) dial(ctx context.Context, to netip.AddrPort) (*gonet.TCPConn, error) {
	proto, a := ipv4.ProtocolNumber, tcpip.AddrFromSlice(to.Addr().AsSlice())
	if to.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	return gonet.DialContextTCP(ctx, p.Stack, tcpip.FullAddress{NIC: nic, Addr: a, Port: to.Port()}, proto)
}

func (p *phone) mustDial(to netip.AddrPort) *gonet.TCPConn {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := p.dial(ctx, to)
	if err != nil {
		p.t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func (p *phone) socket(to netip.AddrPort) *gonet.UDPConn {
	p.t.Helper()
	proto := ipv4.ProtocolNumber
	if to.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	c, err := gonet.DialUDP(p.Stack, nil, &tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}, proto)
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// lookup asks the DNS server for the addresses of name.
func (p *phone) lookup(name string) netip.Addr {
	p.t.Helper()
	c := p.socket(netip.AddrPortFrom(DNS, 53))
	if _, err := c.Write(query(p.t, name, dnsmessage.TypeA)); err != nil {
		p.t.Fatal(err)
	}
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil {
		p.t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(b[:n]); err != nil {
		p.t.Fatal(err)
	}
	if m.ID != 7 || !m.Response || len(m.Answers) != 1 {
		p.t.Fatalf("answer %+v", m)
	}
	return netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A)
}

func echo(local net.Conn, _ string) error { _, err := io.Copy(local, local); return err }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return b
}

// Connections to names and addresses reach the server as such, and carry any
// amount of data both ways.
func TestTCP(t *testing.T) {
	for _, cfg := range []Config{{}, {MTU: 4000}, {MTU: 1280, Utun: true}} {
		t.Run(fmt.Sprintf("%d %v", cfg.MTU, cfg.Utun), func(t *testing.T) {
			targets := make(chan string, 100)
			p := newPhone(t, cfg, &server{relay: func(c net.Conn, target string) error { targets <- target; return echo(c, "") }})
			name := p.lookup("Www.Example.COM")
			if !Prefix.Contains(name) || p.lookup("www.example.com") != name || p.lookup("example.com") == name {
				t.Errorf("address %v", name)
			}
			for to, want := range map[netip.AddrPort]string{
				netip.AddrPortFrom(name, 443):         "www.example.com:443",
				netip.MustParseAddrPort("8.8.4.4:80"): "8.8.4.4:80",
			} {
				c := p.mustDial(to)
				msg := randomBytes(3 << 20)
				go func() { c.Write(msg); c.CloseWrite() }()
				got, err := io.ReadAll(c)
				if err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("%d of %d bytes back, %v", len(got), len(msg), err)
				}
				if target := <-targets; target != want {
					t.Errorf("target %q, want %q", target, want)
				}
			}
		})
	}
}

// refused fails unless a connection to is refused at once.
func (p *phone) refused(to string) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	begin := time.Now()
	c, err := p.dial(ctx, netip.MustParseAddrPort(to))
	if err == nil {
		c.Close()
		p.t.Errorf("%s: connected", to)
	} else if took := time.Since(begin); !strings.Contains(err.Error(), "refused") || took > 500*time.Millisecond {
		p.t.Errorf("%s: %v after %v", to, err, took)
	}
}

// What the server cannot reach, or what would mean something else there, is
// refused without a word to it.
func TestRefusedTCP(t *testing.T) {
	p := newPhone(t, Config{}, &server{relay: func(_ net.Conn, target string) error { t.Errorf("asked for %s", target); return nil }})
	for _, to := range []string{"192.168.1.1:80", "10.0.0.1:443", "172.16.0.1:22", "100.64.0.1:80", "169.254.1.1:80",
		"0.1.2.3:80", "198.18.0.77:443", "198.19.255.255:80", "[2001:4860:4860::8888]:443"} {
		p.refused(to)
	}
}

// If the server does not take a connection, the app learns that it failed.
func TestRelayFails(t *testing.T) {
	p := newPhone(t, Config{}, &server{relay: func(net.Conn, string) error { return errors.New("no server") }})
	c, err := p.dial(context.Background(), netip.MustParseAddrPort("8.8.8.8:443"))
	if err == nil { // the reset may come even before that
		_, err = c.Read(make([]byte, 1))
	}
	if err == nil || err == io.EOF {
		t.Errorf("got %v, want an error that is not the regular end", err)
	}
}

func unpack(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDNS(t *testing.T) {
	p := newPhone(t, Config{}, &server{})
	ask := func(server, name string, typ dnsmessage.Type) dnsmessage.Message {
		c := p.socket(netip.AddrPortFrom(netip.MustParseAddr(server), 53))
		c.Write(query(t, name, typ))
		b := make([]byte, 512)
		n, err := c.Read(b)
		if err != nil {
			t.Fatalf("%s from %s: %v", name, server, err)
		}
		return unpack(t, b[:n])
	}
	for _, tc := range []struct {
		server, name string
		typ          dnsmessage.Type
		rcode        dnsmessage.RCode
		answers      int
	}{
		{"198.18.0.2", "example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1},
		{"9.9.9.9", "example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1}, // an app with its own server
		{"192.168.1.1", "example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1},
		{"198.18.0.2", "example.com", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, 0},
		{"198.18.0.2", "example.com", dnsmessage.Type(65), dnsmessage.RCodeSuccess, 0},
		{"198.18.0.2", "printer.local", dnsmessage.TypeA, dnsmessage.RCodeNameError, 0},
		{"198.18.0.2", "router", dnsmessage.TypeA, dnsmessage.RCodeNameError, 0},
		{"198.18.0.2", "1.0.18.198.in-addr.arpa", dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0},
		{"198.18.0.2", "_dns.resolver.arpa", dnsmessage.Type(64), dnsmessage.RCodeNameError, 0},
	} {
		if m := ask(tc.server, tc.name, tc.typ); m.RCode != tc.rcode || len(m.Answers) != tc.answers || len(m.Questions) != 1 {
			t.Errorf("%s %v from %s: %v with %d answers", tc.name, tc.typ, tc.server, m.RCode, len(m.Answers))
		}
	}
	// The same over TCP, twice on one connection.
	c := p.mustDial(netip.AddrPortFrom(DNS, 53))
	for range 2 {
		q := query(t, "example.com", dnsmessage.TypeA)
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		if m := unpack(t, b); len(m.Answers) != 1 {
			t.Errorf("over TCP: %+v", m)
		}
	}
}

// Names are forgotten in the order of their last use, and an address goes to
// another name only after all the others.
func TestNames(t *testing.T) {
	n := newNames()
	n.next = lastName - 3 // near the end of the range
	now := time.Now()
	give := func(name string) netip.Addr {
		now = now.Add(time.Second)
		a, ok := n.address(name, now)
		if !ok {
			t.Fatalf("no address for %s", name)
		}
		return a
	}
	first, kept := give("first.example"), give("kept.example")
	seen := map[netip.Addr]bool{first: true, kept: true}
	for i := range 2 * maxNames {
		a := give(fmt.Sprintf("%d.example", i))
		if seen[a] || !Prefix.Contains(a) || a == Address.Addr() || a == DNS || a == netip.MustParseAddr("198.19.255.255") {
			t.Fatalf("address %v", a)
		}
		seen[a] = true
		n.name(kept)
	}
	if _, ok := n.name(first); ok {
		t.Error("the oldest name is still there")
	}
	if name, ok := n.name(kept); !ok || name != "kept.example" {
		t.Errorf("a name in use: %q %v", name, ok)
	}
	if len(n.byName) != maxNames || len(n.byAddr) != maxNames || n.recent.Len() != maxNames {
		t.Errorf("%d %d %d names", len(n.byName), len(n.byAddr), n.recent.Len())
	}
	for _, q := range [][]byte{nil, {1}, make([]byte, 12), bytes.Repeat([]byte{0xff}, 40), query(t, "x.example", dnsmessage.TypeA)[:20]} {
		if n.answer(q, notDirect) != nil {
			t.Errorf("an answer to % x", q)
		}
	}
}

// Datagrams go both ways. The answers seem to come from the address the app has
// used, whatever address the name has.
func TestUDP(t *testing.T) {
	s := &server{udp: func(b []byte, host string, port uint16) ([][]byte, string) {
		from := host
		if host == "voice.example" {
			from = "203.0.113.9"
		}
		return [][]byte{[]byte(host + " " + string(b))}, from
	}}
	p := newPhone(t, Config{}, s)
	name := p.lookup("voice.example")
	for to, want := range map[netip.AddrPort]string{
		netip.AddrPortFrom(name, 3478):          "voice.example hello",
		netip.MustParseAddrPort("8.8.8.8:3478"): "8.8.8.8 hello",
	} {
		c := p.socket(to)
		for range 3 {
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 100)
			n, err := c.Read(b)
			if err != nil || string(b[:n]) != want {
				t.Fatalf("%v: %q, %v", to, b[:n], err)
			}
		}
	}
	// One socket of an app that talks to several addresses is one on the server.
	before := s.sockets.Load()
	c, err := gonet.DialUDP(p.Stack, &tcpip.FullAddress{NIC: nic, Addr: phone4, Port: 5000}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	for _, host := range []string{"8.8.8.8", "8.8.4.4"} {
		c.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP(host), Port: 9999})
		b := make([]byte, 100)
		n, from, err := c.ReadFrom(b)
		if err != nil || from.String() != host+":9999" || string(b[:n]) != host+" x" {
			t.Errorf("%q from %v, %v", b[:n], from, err)
		}
	}
	if n := s.sockets.Load() - before; n != 1 {
		t.Errorf("%d sockets on the server, want 1", n)
	}
}

// HTTP/3, IPv6 and private networks are refused at once.
func TestRefusedUDP(t *testing.T) {
	p := newPhone(t, Config{}, &server{udp: func(_ []byte, host string, port uint16) ([][]byte, string) {
		t.Errorf("a datagram for %s:%d", host, port)
		return nil, ""
	}})
	for _, to := range []netip.AddrPort{
		netip.AddrPortFrom(p.lookup("example.com"), 443),
		netip.MustParseAddrPort("8.8.8.8:443"),
		netip.MustParseAddrPort("192.168.1.1:5000"),
		netip.MustParseAddrPort("[2001:4860:4860::8888]:443"),
	} {
		c := p.socket(to)
		c.Write([]byte("hello"))
		time.Sleep(50 * time.Millisecond) // gonet does not wake for errors
		if _, err := c.Read(make([]byte, 10)); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%v: %v", to, err)
		}
	}
}

// Beyond MaxTCP and MaxUDP, that which has been silent for longest makes room.
func TestLimits(t *testing.T) {
	s := &server{relay: echo, udp: func(b []byte, host string, _ uint16) ([][]byte, string) { return [][]byte{b}, host }}
	p := newPhone(t, Config{MaxTCP: 3, MaxUDP: 3}, s)
	talk := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 1))
		return err
	}
	var conns, socks []net.Conn
	for i := range 4 {
		c, u := p.mustDial(netip.MustParseAddrPort("8.8.8.8:80")), p.socket(netip.MustParseAddrPort("8.8.8.8:9999"))
		conns, socks = append(conns, c), append(socks, u)
		if err := errors.Join(talk(c), talk(u)); err != nil {
			t.Fatal(i, err)
		}
		time.Sleep(5 * time.Millisecond)
		talk(conns[0]) // the first is always the last used
		talk(socks[0])
	}
	time.Sleep(50 * time.Millisecond)
	for i, want := range []bool{true, false, true, true} {
		if err := talk(conns[i]); (err == nil) != want {
			t.Errorf("connection %d: %v", i, err)
		}
	}
	if st := p.tun.Status(); st.TCP != 3 || st.UDP != 3 {
		t.Errorf("status %+v", st)
	}
}

// Of the connections that apps have stopped reading, MaxPaused stay, those paused
// last; one that is slow, or silent, is not among them.
func TestPaused(t *testing.T) {
	s := &server{relay: func(c net.Conn, target string) error {
		if target == "8.8.4.4:80" {
			return echo(c, "")
		}
		_, err := c.Write(make([]byte, 4<<20)) // one write, so that it waits once
		return err
	}}
	p := newPhone(t, Config{MaxPaused: 2}, s)
	waiting := func() (n int) {
		p.tun.mu.Lock()
		defer p.tun.mu.Unlock()
		for c := range p.tun.conns {
			if c.since.Load() != 0 {
				n++
			}
		}
		return n
	}
	silent := p.mustDial(netip.MustParseAddrPort("8.8.4.4:80"))
	var paused []*gonet.TCPConn
	for i := range 5 {
		paused = append(paused, p.mustDial(netip.MustParseAddrPort("8.8.8.8:80")))
		for waiting() <= i { // so that they are paused in this order
			time.Sleep(time.Millisecond)
		}
	}
	back := func(d time.Duration) { // as if that much time had passed
		p.tun.mu.Lock()
		defer p.tun.mu.Unlock()
		for c := range p.tun.conns {
			if since := c.since.Load(); since != 0 {
				c.since.Store(since - int64(d))
			}
		}
	}
	if !p.tun.endPaused() {
		t.Error("connections that may soon be paused are not looked at again")
	}
	back(pausedAfter)
	if p.tun.endPaused() {
		t.Error("connections are looked at again although nothing can change")
	}
	for i, c := range paused {
		n, err := io.Copy(io.Discard, io.LimitReader(c, 2<<20))
		if ended := err != nil || n < 2<<20; ended != (i < 3) {
			t.Errorf("connection %d: %d bytes, %v", i, n, err)
		}
	}
	if _, err := silent.Write([]byte("x")); err != nil {
		t.Error(err)
	}
	if _, err := io.ReadFull(silent, make([]byte, 1)); err != nil {
		t.Errorf("the silent connection: %v", err)
	}
}

// Nothing of a connection that has ended stays in memory, not even a timer for a
// deadline that has not passed: the relay sets one minutes ahead.
func TestNothingLeftOfConns(t *testing.T) {
	p := newPhone(t, Config{}, &server{relay: func(c net.Conn, _ string) error {
		c.SetDeadline(time.Now().Add(time.Hour))
		return nil
	}})
	objects := func(conns int) uint64 {
		for range conns {
			c := p.mustDial(netip.MustParseAddrPort("8.8.8.8:80"))
			c.SetDeadline(time.Time{})
			io.Copy(io.Discard, c)
			c.Close()
		}
		time.Sleep(timeWait + 500*time.Millisecond)
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapObjects
	}
	// What other tests have left behind can add some at any time, but not every
	// time.
	const n = 300
	before := objects(n)
	for i := 1; ; i++ {
		after := objects(n)
		if after <= before+2*n {
			return
		}
		if i == 3 {
			t.Fatalf("%d objects more after %d connections", after-before, n)
		}
		before = after
	}
}

// Many connections at once, opened and ended in every way.
func TestMany(t *testing.T) {
	s := &server{relay: echo, udp: func(b []byte, host string, _ uint16) ([][]byte, string) { return [][]byte{b}, host }}
	p := newPhone(t, Config{MTU: 4000, MaxTCP: 100, MaxUDP: 20}, s)
	var wg sync.WaitGroup
	var ok, ended atomic.Int64
	for range 40 {
		wg.Go(func() {
			for i := range 25 {
				to := netip.AddrPortFrom(p.lookup(fmt.Sprintf("%d.example.com", rand.IntN(50))), 443)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				c, err := p.dial(ctx, to)
				cancel()
				if err != nil {
					t.Error(err)
					return
				}
				c.SetDeadline(time.Now().Add(10 * time.Second))
				msg := randomBytes(1 + rand.IntN(100<<10))
				if i%5 == 0 { // leaves in the middle
					c.Write(msg)
					c.Close()
					continue
				}
				go func() { c.Write(msg); c.CloseWrite() }()
				got, err := io.ReadAll(c)
				if err != nil {
					ended.Add(1)
				} else if !bytes.Equal(got, msg) {
					t.Errorf("%d bytes back, not the %d sent", len(got), len(msg))
				} else {
					ok.Add(1)
				}
				c.Close()
			}
		})
	}
	wg.Wait()
	if ok.Load() < 790 {
		t.Errorf("%d of 800 went through, %d failed", ok.Load(), ended.Load())
	}
	for i := 0; p.tun.Status().TCP > 0; i++ {
		if i == 200 {
			t.Fatalf("%d connections left", p.tun.Status().TCP)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Close ends everything, in whatever state it is, and leaves nothing behind.
func TestClose(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 5 {
		s := &server{relay: func(c net.Conn, target string) error { return echo(c, "") },
			udp: func(b []byte, host string, _ uint16) ([][]byte, string) { return [][]byte{b}, host }}
		near, far := newWire()
		tunnel, err := newTunnel(near, Config{}, s)
		if err != nil {
			t.Fatal(err)
		}
		// The first packet of connections whose device then is silent.
		l := newLink(far, 1500, false)
		sender := &Tunnel{cfg: Config{MTU: 1500}, link: l}
		for port := range uint16(20) {
			sender.sendIPv4(Address.Addr(), netip.MustParseAddr("8.8.8.8"), header.TCPProtocolNumber, header.TCPMinimumSize, func(b []byte) {
				header.TCP(b).Encode(&header.TCPFields{SrcPort: 1000 + port, DstPort: 80, SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 65535})
			})
			sender.sendUDP(netip.AddrPortFrom(Address.Addr(), 2000+port), netip.MustParseAddrPort("8.8.8.8:9999"), []byte("x"))
		}
		time.Sleep(20 * time.Millisecond)
		done := make(chan struct{})
		go func() { tunnel.Close(); tunnel.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			b := make([]byte, 1<<20)
			t.Fatalf("Close hangs\n%s", b[:runtime.Stack(b, true)])
		}
		if err := tunnel.Wait(); err != nil {
			t.Errorf("Wait: %v", err)
		}
		l.close()
	}
	for i := 0; runtime.NumGoroutine() > before+2; i++ {
		if i == 100 {
			b := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, %d before\n%s", runtime.NumGoroutine(), before, b[:runtime.Stack(b, true)])
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Wait reports why the interface has gone.
func TestInterfaceGone(t *testing.T) {
	near, _ := newWire()
	tunnel, err := newTunnel(near, Config{}, &server{})
	if err != nil {
		t.Fatal(err)
	}
	near.Close()
	if err := tunnel.Wait(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("got %v", err)
	}
	tunnel.Close()
}

func TestNewChecksConfig(t *testing.T) {
	near, _ := newWire()
	if _, err := New(near, Config{}); err == nil {
		t.Error("no client")
	}
	for _, cfg := range []Config{{MTU: -1}, {MTU: 60}, {MTU: 70000}, {MaxTCP: -1}, {MaxUDP: -1}, {MaxPaused: -1}} {
		if _, err := newTunnel(near, cfg, &server{}); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

// Garbage does no harm.
func TestGarbage(t *testing.T) {
	near, far := newWire()
	tunnel, err := newTunnel(near, Config{}, &server{relay: echo})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	var valid [][]byte
	sender := &Tunnel{cfg: Config{MTU: 1500}, link: newLink(capture{&valid}, 1500, false)}
	a := netip.MustParseAddr("8.8.8.8")
	sender.sendUDP(netip.AddrPortFrom(Address.Addr(), 1), netip.AddrPortFrom(a, 53), query(t, "example.com", dnsmessage.TypeA))
	sender.sendUDP(netip.AddrPortFrom(Address.Addr(), 1), netip.AddrPortFrom(a, 443), []byte("hello"))
	sender.sendIPv4(Address.Addr(), a, header.TCPProtocolNumber, 40, func(b []byte) {
		header.TCP(b).Encode(&header.TCPFields{SrcPort: 1, DstPort: 80, DataOffset: 40, Flags: header.TCPFlagSyn})
	})
	six := make([]byte, 60)
	header.IPv6(six).Encode(&header.IPv6Fields{PayloadLength: 20, TransportProtocol: header.TCPProtocolNumber, HopLimit: 1, SrcAddr: phone6, DstAddr: tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::1").As16())})
	valid = append(valid, six)
	go func() { // what comes back is of no interest
		b := make([]byte, 2000)
		for {
			if _, err := far.Read(b); err != nil {
				return
			}
		}
	}()
	for range 200000 {
		p := bytes.Clone(valid[rand.IntN(len(valid))])
		for range 1 + rand.IntN(4) {
			p[rand.IntN(len(p))] = byte(rand.Uint32())
		}
		far.Write(p[:rand.IntN(len(p)+1)])
	}
}

type capture struct{ to *[][]byte }

func (c capture) Write(b []byte) (int, error) {
	*c.to = append(*c.to, bytes.Clone(b))
	return len(b), nil
}
func (capture) Read([]byte) (int, error) { return 0, io.EOF }
func (capture) Close() error             { return nil }
