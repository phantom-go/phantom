package main

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/config"
	"github.com/phantom-go/phantom/internal/protocol"
)

// The session header (protocol 0.4) goes out exactly once, in front of the
// first smux frame, and Write still reports the caller's byte count.
func TestV3HeaderConnPrependsOnce(t *testing.T) {
	a, b := net.Pipe()
	hc := &headerConn{Conn: a, header: []byte("HDR|")}
	done := make(chan []int, 1)
	go func() {
		n1, _ := hc.Write([]byte("one"))
		n2, _ := hc.Write([]byte("two"))
		a.Close()
		done <- []int{n1, n2}
	}()
	got, _ := io.ReadAll(b)
	if string(got) != "HDR|onetwo" {
		t.Fatalf("wire: %q", got)
	}
	if n := <-done; n[0] != 3 || n[1] != 3 {
		t.Fatalf("Write returned %v, want [3 3]", n)
	}
}

// The session header carries CmdMux with a random placeholder domain, so its
// length differs from session to session; servers ignore the address.
func TestV3SessionHeader(t *testing.T) {
	hash := protocol.HashPassword("pw")
	lengths := map[int]bool{}
	for i := 0; i < 200; i++ {
		raw := buildSessionHeader(hash)
		h, err := protocol.ParseHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		a := h.Request.Address
		if h.PasswordHash != hash || h.Request.Command != protocol.CmdMux || a.Type != protocol.AtypDomain || a.Port != 0 {
			t.Fatalf("session header: %+v", h)
		}
		if len(a.Host) < 8 || len(a.Host) > 247 || strings.Trim(a.Host, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
			t.Fatalf("placeholder %q", a.Host)
		}
		lengths[len(raw)] = true
	}
	if len(lengths) < 50 {
		t.Fatalf("header length barely varies: %d distinct", len(lengths))
	}
}

// An app that completes the SOCKS handshake and closes without sending
// anything costs no tunnel stream: the stream opens with the first payload.
func TestV3NoStreamWithoutFirstPayload(t *testing.T) {
	dial, dials, _, _ := dialerFactory(0)
	p := newSessionPool(1, 16, dial)
	defer p.Close()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { handleClientConn(b, p, &config.Config{}); b.Close(); close(done) }()
	// greeting (no auth), then CONNECT 127.0.0.1:80
	a.Write([]byte{5, 1, 0})
	io.ReadFull(a, make([]byte, 2))
	a.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	io.ReadFull(a, make([]byte, 10))
	a.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not return")
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("opened %d tunnel sessions for a connection that sent nothing", n)
	}
}
