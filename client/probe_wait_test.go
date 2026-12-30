package client

import (
	"context"
	"net"
	"testing"
	"time"
)

type heldProbe struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
}

func (h *heldProbe) Write(b []byte) (int, error) {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	<-h.release
	return len(b), nil
}
func TestBlockedProbeRespectsCaller(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	h := &heldProbe{a, make(chan struct{}, 1), make(chan struct{})}
	defer close(h.release)
	s := smuxOn(t, h)
	s.doubt = 0
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- s.answers(ctx) }()
	select {
	case <-h.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("probe did not start")
	}
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("no peer reply")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation waited for blocked writer")
	}
}
