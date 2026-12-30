package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func notDirect(string) bool { return false }

func TestDirectList(t *testing.T) {
	d, err := parseDirect([]string{"Example.com.", "a.b.example.net", "lan", "192.0.2.0/24", "198.51.100.7"})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "a.b.c.example.com": true,
		"badexample.com": false, "com": false, "example.com.org": false, "": false,
		"b.example.net": false, "x.a.b.example.net": true,
		"printer.lan": true, "192.0.2.200": true, "192.0.3.1": false, "198.51.100.7": true, "198.51.100.8": false,
	} {
		if d.has(host) != want {
			t.Errorf("%q: %v", host, !want)
		}
	}
	for _, bad := range []string{"", ".", ".example.com", "*.example.com", "https://example.com", "example.com:443", "a b"} {
		if _, err := parseDirect([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// internet is what is reached directly.
type internet struct {
	mu   sync.Mutex
	seen []string
	tcp  net.Listener
	udp  net.PacketConn
}

func newInternet(t *testing.T) *internet {
	t.Helper()
	n := new(internet)
	var err error
	if n.tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if n.udp, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.tcp.Close(); n.udp.Close() })
	go func() {
		for {
			c, err := n.tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	go func() {
		b := make([]byte, 2000)
		for {
			k, from, err := n.udp.ReadFrom(b)
			if err != nil {
				return
			}
			n.udp.WriteTo(append([]byte("direct "), b[:k]...), from)
		}
	}()
	return n
}

func (n *internet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	n.mu.Lock()
	n.seen = append(n.seen, network+" "+address)
	n.mu.Unlock()
	if address == "gone.example.com:80" {
		return nil, errors.New("nothing there")
	}
	to := n.tcp.Addr().String()
	if network == "udp" {
		to = n.udp.LocalAddr().String()
	}
	return new(net.Dialer).DialContext(ctx, network, to)
}

func (n *internet) saw(what string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Contains(n.seen, what)
}

func TestDirect(t *testing.T) {
	n := newInternet(t)
	s := &server{relay: func(local net.Conn, target string) error {
		_, err := io.WriteString(local, "server "+target)
		return err
	}}
	p := newPhone(t, Config{Direct: []string{"example.com", "192.0.2.0/24", "10.0.0.0/8"}, DialDirect: n.dial}, s)

	big := randomBytes(3 << 20)
	for _, to := range []struct {
		addr netip.AddrPort
		seen string
	}{
		{netip.AddrPortFrom(p.lookup("www.example.com"), 80), "tcp www.example.com:80"},
		{netip.MustParseAddrPort("192.0.2.9:81"), "tcp 192.0.2.9:81"},
		{netip.MustParseAddrPort("10.1.2.3:82"), "tcp 10.1.2.3:82"},
	} {
		c := p.mustDial(to.addr)
		go func() { c.Write(big); c.CloseWrite() }()
		got, err := io.ReadAll(c)
		if err != nil || !slices.Equal(got, big) {
			t.Errorf("%s: %d bytes of %d, %v", to.seen, len(got), len(big), err)
		}
		c.Close()
		if !n.saw(to.seen) {
			t.Errorf("%s: seen %q", to.seen, n.seen)
		}
	}
	if st := p.tun.Status(); st.Sent < 3*uint64(len(big)) || st.Received < 3*uint64(len(big)) {
		t.Errorf("counted %+v", st)
	}

	// One that fails is reset, maybe so soon that the app has not even seen it
	// begin, and does not go through the server instead.
	c, err := p.dial(context.Background(), netip.AddrPortFrom(p.lookup("gone.example.com"), 80))
	if err == nil {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var got []byte
		if got, err = io.ReadAll(c); len(got) > 0 {
			t.Errorf("read %q", got)
		}
	}
	if err == nil {
		t.Error("the app is not told")
	}

	// Everything else does go through the server.
	other := p.lookup("example.org")
	c = p.mustDial(netip.AddrPortFrom(other, 80))
	if got, _ := io.ReadAll(c); string(got) != "server example.org:80" {
		t.Errorf("got %q", got)
	}

	// Until it is on the list too.
	if err := p.tun.SetDirect([]string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	c = p.mustDial(netip.AddrPortFrom(other, 80))
	c.Write([]byte("hello"))
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || !n.saw("tcp example.org:80") {
		t.Errorf("%q %v", b, err)
	}
	if p.tun.SetDirect([]string{"a b"}) == nil {
		t.Error("nonsense was accepted")
	}
}

func TestDirectUDP(t *testing.T) {
	n := newInternet(t)
	p := newPhone(t, Config{Direct: []string{"example.com", "192.0.2.9"}, DialDirect: n.dial}, &server{})
	for _, to := range []struct {
		addr netip.AddrPort
		seen string
	}{
		{netip.AddrPortFrom(p.lookup("example.com"), 3478), "udp example.com:3478"},
		{netip.AddrPortFrom(p.lookup("example.com"), 3479), "udp example.com:3479"},
		{netip.MustParseAddrPort("192.0.2.9:3478"), "udp 192.0.2.9:3478"},
	} {
		c := p.socket(to.addr)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		k, err := c.Read(b) // from the address it was sent to, or it would not arrive
		if err != nil || string(b[:k]) != "direct hello" || !n.saw(to.seen) {
			t.Errorf("%s: %q %v", to.seen, b[:k], err)
		}
		c.Close()
	}
}

// Two targets of one socket of an app do not get mixed up, even if they differ only
// in the port.
func TestDirectUDPTargets(t *testing.T) {
	n := newInternet(t)
	p := newPhone(t, Config{Direct: []string{"example.com"}, DialDirect: n.dial}, &server{})
	a := p.lookup("example.com")
	c, err := gonet.DialUDP(p.Stack, &tcpip.FullAddress{NIC: nic, Addr: phone4}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	for _, port := range []uint16{3478, 3479} {
		to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, port))
		if _, err := c.WriteTo([]byte("hello"), to); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		if k, from, err := c.ReadFrom(b); err != nil || string(b[:k]) != "direct hello" || from.String() != to.String() {
			t.Errorf("port %d: %q from %v, %v", port, b[:k], from, err)
		}
	}
}

// A name of a private network exists only if it is on the list.
func TestDirectPrivateName(t *testing.T) {
	names := newNames()
	for direct, want := range map[bool]dnsmessage.RCode{false: dnsmessage.RCodeNameError, true: dnsmessage.RCodeSuccess} {
		m := unpack(t, names.answer(query(t, "printer.lan", dnsmessage.TypeA), func(string) bool { return direct }))
		if m.RCode != want || (len(m.Answers) == 1) != direct {
			t.Errorf("direct %v: %+v", direct, m)
		}
	}
	// *.localhost and IPv4 literals must never be treated as public names.
	for _, nonPublic := range []string{"app.localhost", "127.0.0.1", "169.254.169.254", "192.168.1.1"} {
		m := unpack(t, names.answer(query(t, nonPublic, dnsmessage.TypeA), notDirect))
		if m.RCode != dnsmessage.RCodeNameError {
			t.Errorf("%q: RCode = %v, want NXDOMAIN", nonPublic, m.RCode)
		}
	}
}

func TestDirectRequiresDialDirect(t *testing.T) {
	dev := &memDev{closed: make(chan struct{})}
	if _, err := newTunnel(dev, Config{Direct: []string{"example.com"}}, &server{}); err == nil {
		t.Fatal("expected Direct without DialDirect to be rejected")
	}
	select {
	case <-dev.closed:
		t.Fatal("failed newTunnel must not close caller-owned dev on config error")
	default:
	}
}

type memDev struct {
	closed chan struct{}
}

func (m *memDev) Read(b []byte) (int, error)  { <-m.closed; return 0, io.EOF }
func (m *memDev) Write(b []byte) (int, error) { return len(b), nil }
func (m *memDev) Close() error                { close(m.closed); return nil }

func TestStalePrivateNameNotForwardedAfterSetDirectRemoval(t *testing.T) {
	n := newInternet(t)
	forwarded := make(chan string, 1)
	s := &server{relay: func(local net.Conn, target string) error {
		forwarded <- target
		return nil
	}}
	p := newPhone(t, Config{Direct: []string{"lan"}, DialDirect: n.dial}, s)
	addr := p.lookup("printer.lan")
	if err := p.tun.SetDirect(nil); err != nil {
		t.Fatal(err)
	}
	c, err := p.dial(context.Background(), netip.AddrPortFrom(addr, 80))
	if err == nil {
		c.Close()
		t.Fatal("expected connection to removed private name to be refused")
	}
	select {
	case got := <-forwarded:
		t.Fatalf("removed private name leaked to proxy server: %s", got)
	default:
	}
}

// What stands for IPv4 addresses in IPv6 means those, and more than those is not
// taken for something else. (PH-075)
func TestDirectMappedPrefix(t *testing.T) {
	d, err := parseDirect([]string{"::ffff:192.0.2.0/120"})
	if err != nil || !d.has("192.0.2.7") || d.has("192.0.3.7") {
		t.Errorf("%+v, %v", d, err)
	}
	if d, err := parseDirect([]string{"::ffff:0:0/95"}); err == nil {
		t.Errorf("accepted as %v", d.prefixes)
	}
}
