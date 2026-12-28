package main

import (
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/socks5"
)

// stuckStream blocks every Write until its write deadline.
type stuckStream struct {
	writing  chan struct{}
	deadline chan struct{}
	inWrite  atomic.Bool
	block    chan struct{}
}

func (s *stuckStream) Read([]byte) (int, error) { <-s.block; return 0, io.EOF }
func (s *stuckStream) Write([]byte) (int, error) {
	s.inWrite.Store(true)
	defer s.inWrite.Store(false)
	close(s.writing)
	<-s.deadline
	return 0, os.ErrDeadlineExceeded
}
func (s *stuckStream) SetWriteDeadline(time.Time) error { close(s.deadline); return nil }

// When the control connection ends, handleUDP returns only after its writer
// has let go of the stream, so the caller can close it.
func TestUDPAssociationEndsItsWriter(t *testing.T) {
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

	st := &stuckStream{writing: make(chan struct{}), deadline: make(chan struct{}), block: make(chan struct{})}
	defer close(st.block)
	returned := make(chan struct{})
	go func() { handleUDP(conn, st); close(returned) }()

	var reply [10]byte
	if _, err := io.ReadFull(app, reply[:]); err != nil {
		t.Fatal(err)
	}
	udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: reply[4:8], Port: int(reply[8])<<8 | int(reply[9])})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	pkt, _ := socks5.NewUDPResponseHeader("192.0.2.1", 53, []byte("query"))
	udp.Write(pkt)
	<-st.writing

	app.Close()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("handleUDP did not return")
	}
	if st.inWrite.Load() {
		t.Fatal("handleUDP returned during a write to the stream")
	}
}
