package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/protocol"
)

// v2.0.0 bug: a short but complete request waited handshakeTimeout (10 s in
// production) before the website answered it — a timing fingerprint.
func TestV201ShortProbesAnsweredImmediately(t *testing.T) {
	h := startServer(t, 1000)
	for _, tc := range []struct {
		name  string
		alpn  string
		probe string
		want  string
	}{
		{"HTTP/1.0 GET (18 B)", "http/1.1", "GET / HTTP/1.0\r\n\r\n", "FALLBACK"},
		{"HTTP/1.1 GET (27 B)", "http/1.1", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "FALLBACK"},
		{"h2 preface + SETTINGS (33 B)", "h2", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00", "FALLBACK-H2"},
		{"one byte", "http/1.1", "\x16", "FALLBACK"},
	} {
		cfg := h.tlsCli.Clone()
		cfg.NextProtos = []string{tc.alpn}
		c, err := tls.Dial("tcp", h.addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c.Write([]byte(tc.probe))
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(tc.want))
		_, err = io.ReadFull(c, buf)
		c.Close()
		if err != nil || string(buf) != tc.want {
			t.Fatalf("%s: got %q %v", tc.name, buf, err)
		}
		if d := time.Since(start); d > handshakeTimeout/2 {
			t.Fatalf("%s: website answered after %v (handshakeTimeout %v)", tc.name, d, handshakeTimeout)
		}
	}
}

// v2.0.0 bug: a silent connection was closed after handshakeTimeout +
// probeIdleTimeout instead of probeIdleTimeout (nginx's 60 s).
func TestV201SilentConnectionClosedAtProbeIdle(t *testing.T) {
	h := startServer(t, 1000)
	start := time.Now()
	c, err := tls.Dial("tcp", h.addr, h.tlsCli)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = c.Read(make([]byte, 1))
	d := time.Since(start)
	if err == nil || isTimeout(err) {
		t.Fatalf("not closed: %v", err)
	}
	if d < probeIdleTimeout-300*time.Millisecond || d > probeIdleTimeout+500*time.Millisecond {
		t.Fatalf("closed after %v, want ~%v", d, probeIdleTimeout)
	}
}

// A Trojan client that sends its header late (e.g. waiting for a
// server-first application) is still served, as long as it starts within
// probeIdleTimeout. v2.0.0 sent it to the website after handshakeTimeout.
func TestV201LateTrojanHeaderIsServed(t *testing.T) {
	h := startServer(t, 1000)
	c, err := tls.Dial("tcp", h.addr, h.tlsCli)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(handshakeTimeout + 300*time.Millisecond)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(append(header(testPassword, "127.0.0.1", h.echoPort), "ok"...))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("late header not served: %q %v", buf, err)
	}
}

// v2.0.0 bug: after 256 distinct destinations a UDP association dropped
// every new one for the rest of its life.
func TestV201UDPDestinationsAreRecycled(t *testing.T) {
	h := startServer(t, 1000)
	const n = maxUDPTargetsPerStream + 44
	ports := make([]uint16, n)
	for i := range ports {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			b := make([]byte, 64)
			for {
				m, from, err := pc.ReadFromUDP(b)
				if err != nil {
					return
				}
				pc.WriteToUDP(b[:m], from)
			}
		}()
		ports[i] = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	}
	c, err := tls.Dial("tcp", h.addr, h.tlsCli)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hdr := []byte(protocol.HashPassword(testPassword) + "\r\n")
	hdr = append(hdr, protocol.CmdUDP, protocol.AtypIPv4, 0, 0, 0, 0, 0, 0, '\r', '\n')
	c.Write(hdr)
	ask := func(i int) {
		t.Helper()
		protocol.WriteUDPPacket(c, "127.0.0.1", ports[i], []byte(fmt.Sprint(i)))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		pkt, err := protocol.ReadUDPPacket(c)
		if err != nil || string(pkt.Payload) != fmt.Sprint(i) || pkt.Address.Port != ports[i] {
			t.Fatalf("destination #%d: %v %v", i+1, pkt, err)
		}
	}
	for i := range ports {
		ask(i)
	}
	ask(0) // forgotten long ago (least recently used): re-learned on demand
}

func TestV201UDPTargetsEviction(t *testing.T) {
	u := newUDPTargets(3)
	now := time.Now()
	ap := func(p uint16) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), p) }
	name := func(h string) protocol.Address { return protocol.Address{Type: protocol.AtypDomain, Host: h, Port: 1} }

	u.add("a:1", ap(1), name("a"), now.Add(-2*time.Minute)) // idle
	u.add("b2:1", ap(2), name("b2"), now)
	u.add("b:1", ap(2), name("b"), now.Add(-time.Second)) // same address; now owns replies
	u.add("c:1", ap(3), name("c"), now)                   // full: the idle one goes
	if _, ok := u.lookup("a:1", now); ok {
		t.Fatal("idle destination kept while full")
	}
	if len(u.byName) != 3 {
		t.Fatalf("size %d", len(u.byName))
	}
	u.add("d:1", ap(4), name("d"), now) // nothing idle: LRU (b) goes
	if _, ok := u.lookup("b:1", now); ok {
		t.Fatal("least recently used destination kept")
	}
	// b2 still resolves to ap(2), so replies from it must still be accepted.
	if n, ok := u.inbound(ap(2), now); !ok || n.Host != "b2" {
		t.Fatalf("replies from a shared address dropped: %v %v", n, ok)
	}
}

// Multiplexing schemes of third-party clients are refused at once, without
// resolving their pseudo-domains.
func TestV201ClientMuxRefusedQuickly(t *testing.T) {
	h := startServer(t, 1000)
	for _, host := range []string{"sp.mux.sing-box.arpa", "v1.mux.cool", "MUX_CONN"} {
		c, err := tls.Dial("tcp", h.addr, h.tlsCli)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c.Write(header(testPassword, host, 444))
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = c.Read(make([]byte, 1))
		c.Close()
		if err == nil || isTimeout(err) || time.Since(start) > 500*time.Millisecond {
			t.Fatalf("%s: %v after %v", host, err, time.Since(start))
		}
	}
}
