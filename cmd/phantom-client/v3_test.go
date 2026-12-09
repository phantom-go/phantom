package main

import (
	"bytes"
	"io"
	"net"
	"testing"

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

func TestV3SessionHeader(t *testing.T) {
	hash := protocol.HashPassword("pw")
	h, err := protocol.ParseHeader(bytes.NewReader(buildSessionHeader(hash)))
	if err != nil {
		t.Fatal(err)
	}
	if h.PasswordHash != hash || h.Request.Command != protocol.CmdMux || h.Request.Address != protocol.MuxAddress {
		t.Fatalf("session header: %+v", h)
	}
}
