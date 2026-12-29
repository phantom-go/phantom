package client

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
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

func TestV2WebSocketALPNKeepsChromeFingerprint(t *testing.T) {
	cert := testcert.Get(t)
	seen := make(chan string, 4)
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			seen <- fmt.Sprintf("%v|%v", h.SupportedProtos, h.SupportedCurves)
			return nil, nil
		},
	})
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	sum := sha256.Sum256(cert.Certificate[0])
	c, err := newClient(t, Config{Server: ln.Addr().String(), Password: "pw", SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(sum[:])}).
		dialUTLS(t.Context(), []string{"http/1.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	got := <-seen
	if got[:10] != "[http/1.1]" {
		t.Fatalf("ws ALPN = %s, want [http/1.1]", got)
	}
	if !strings.Contains(got, "X25519MLKEM768") {
		t.Fatalf("ALPN override dropped the Chrome key shares: %s", got)
	}
}
