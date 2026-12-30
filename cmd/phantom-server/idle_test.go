package main

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/transport"
)

// A session without streams stays as long as its client is heard, and is closed
// when that has vanished.
func TestVanishedClient(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	sess, err := transport.AcceptMuxSession(b)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	var silent atomic.Int64
	go closeIdleSmux(sess, 50*time.Millisecond, func() time.Duration { return time.Duration(silent.Load()) })
	time.Sleep(200 * time.Millisecond)
	if sess.IsClosed() {
		t.Fatal("closed although the client is there")
	}
	silent.Store(int64(time.Hour))
	select {
	case <-sess.CloseChan():
	case <-time.After(2 * time.Second):
		t.Error("still open although the client has vanished")
	}
}
