package client

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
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
func (s *stuckStream) SetReadDeadline(time.Time) error  { return nil }
func (s *stuckStream) SetWriteDeadline(time.Time) error { close(s.deadline); return nil }
func (s *stuckStream) Close() error {
	if s.inWrite.Load() {
		return errors.New("closed during a write")
	}
	return nil
}

// Close ends a write in progress first: an HTTP/3 stream must not be closed
// during one.
func TestPacketConnCloseEndsWrite(t *testing.T) {
	st := &stuckStream{writing: make(chan struct{}), deadline: make(chan struct{}), block: make(chan struct{})}
	defer close(st.block)
	p := newPacketConn(st)
	wrote := make(chan error, 1)
	go func() { wrote <- p.WriteTo([]byte("query"), "192.0.2.1", 53) }()
	<-st.writing
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the write: %v", err)
	}
	if err := p.WriteTo([]byte("query"), "192.0.2.1", 53); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a write after Close: %v", err)
	}
	if err := p.WriteTo(make([]byte, MaxDatagram+1), "192.0.2.1", 53); err == nil {
		t.Error("an oversized datagram was accepted")
	}
}
