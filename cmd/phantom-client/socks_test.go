package main

import (
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/socks5"
)

// countingServer counts connections to the server and answers none of them.
func countingServer(t *testing.T) (*client.Client, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	c, err := client.New(client.Config{Server: ln.Addr().String(), Password: "pw", SkipVerify: true, PinnedCertSHA256: strings.Repeat("00", 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, &n
}

// An app that only checks whether the proxy is there, fails the handshake, or
// completes it and closes without sending anything, costs no connection.
func TestNothingSentWithoutPayload(t *testing.T) {
	c, dials := countingServer(t)
	for name, app := range map[string]func(net.Conn){
		"connects and closes": func(net.Conn) {},
		"SOCKS4":              func(a net.Conn) { a.Write([]byte{4, 1, 0, 80, 127, 0, 0, 1, 0}) },
		"sends nothing": func(a net.Conn) {
			a.Write([]byte{5, 1, 0}) // no authentication
			io.ReadFull(a, make([]byte, 2))
			a.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}) // CONNECT 127.0.0.1:80
			io.ReadFull(a, make([]byte, 10))
		},
	} {
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { serveApp(b, c); b.Close(); close(done) }()
		go func() { app(a); a.Close() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: not finished", name)
		}
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("%d connections to the server", n)
	}
}

type fakePackets struct {
	sent   chan string
	closed chan struct{}
}

func (f *fakePackets) WriteTo(b []byte, host string, port uint16) error {
	f.sent <- host + " " + string(b)
	return nil
}
func (f *fakePackets) ReadFrom(b []byte) (int, string, uint16, error) {
	select {
	case s := <-f.sent:
		return copy(b, "re "+s), "192.0.2.9", 99, nil
	case <-f.closed:
		return 0, "", 0, net.ErrClosed
	}
}
func (f *fakePackets) Close() error { close(f.closed); return nil }

// A UDP association carries datagrams both ways, for its owner only, and ends
// with the TCP connection it belongs to.
func TestUDPAssociation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	app, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pc := &fakePackets{sent: make(chan string, 4), closed: make(chan struct{})}
	returned := make(chan struct{})
	go func() { serveUDP(conn, pc); close(returned) }()

	var reply [10]byte
	if _, err := io.ReadFull(app, reply[:]); err != nil {
		t.Fatal(err)
	}
	relay := &net.UDPAddr{IP: reply[4:8], Port: int(reply[8])<<8 | int(reply[9])}
	owner, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	ask := func(c *net.UDPConn, what string, wait time.Duration) string {
		pkt, _ := socks5.NewUDPResponseHeader("192.0.2.1", 53, []byte(what))
		c.Write(pkt)
		c.SetReadDeadline(time.Now().Add(wait))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			return ""
		}
		p, err := socks5.ParseUDPHeader(buf[:n])
		if err != nil || p.Host != "192.0.2.9" || p.Port != 99 {
			t.Fatalf("reply %+v, %v", p, err)
		}
		return string(p.Payload)
	}
	if got := ask(owner, "query", 3*time.Second); got != "re 192.0.2.1 query" {
		t.Fatalf("got %q", got)
	}
	other, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if got := ask(other, "intruder", 200*time.Millisecond); got != "" {
		t.Errorf("another program got %q", got)
	}

	app.Close()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("the association did not end")
	}
	select {
	case <-pc.closed:
	default:
		t.Error("the association on the server was left open")
	}
}
