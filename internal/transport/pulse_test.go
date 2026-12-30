package transport

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// smux reads a frame in pieces, which need not be those that arrive.
func TestPulseFollowsFrames(t *testing.T) {
	frame := func(cmd byte, content []byte) []byte {
		return append([]byte{2, cmd, byte(len(content)), byte(len(content) >> 8), 1, 0, 0, 0}, content...)
	}
	// Content that looks like a NOP is not one.
	fake := bytes.Repeat(frame(smuxNOP, nil), 200)
	var all []byte
	all = append(all, frame(0, nil)...)
	all = append(all, frame(smuxPSH, fake)...)
	all = append(all, frame(smuxNOP, nil)...)
	all = append(all, frame(4, make([]byte, 8))...)
	for _, size := range []int{1, 3, 7, 8, 9, 100, 5000} {
		near, far := net.Pipe()
		p := NewPulseConn(near, 2)
		go func() {
			for rest := all; len(rest) > 0; {
				k := min(size, len(rest))
				if _, err := far.Write(rest[:k]); err != nil {
					return
				}
				rest = rest[k:]
			}
		}()
		answers := make(chan []byte, 10)
		go func() {
			for {
				b := make([]byte, 100)
				n, err := far.Read(b)
				if err != nil {
					close(answers)
					return
				}
				answers <- b[:n]
			}
		}()
		if _, err := io.ReadFull(p, make([]byte, len(all))); err != nil {
			t.Fatal(err)
		}
		select {
		case a := <-answers:
			if !bytes.Equal(a, []byte{2, smuxNOP, 0, 0, 0, 0, 0, 0}) {
				t.Errorf("size %d: answered with % x", size, a)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("size %d: no answer", size)
		}
		select {
		case a := <-answers:
			t.Errorf("size %d: another answer: % x", size, a)
		case <-time.After(20 * time.Millisecond):
		}
		p.Close()
		far.Close()
	}
}

// lagConn takes a write at once, as TCP does, and delivers it a little later.
type lagConn struct {
	net.Conn
	writes atomic.Int64
	queue  chan []byte
	closed chan struct{}
}

func newLagConn(c net.Conn) *lagConn {
	l := &lagConn{Conn: c, queue: make(chan []byte, 64), closed: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-l.queue:
				time.Sleep(25 * time.Millisecond)
				if _, err := c.Write(b); err != nil {
					return
				}
			case <-l.closed:
				return
			}
		}
	}()
	return l
}

func (l *lagConn) Write(b []byte) (int, error) {
	l.writes.Add(1)
	select {
	case l.queue <- append([]byte(nil), b...):
	default: // far more than there should be; the test fails
	}
	return len(b), nil
}

func (l *lagConn) Close() error {
	close(l.closed)
	return l.Conn.Close()
}

// Several questions before the first answer are answered, and that is all: neither
// side takes an answer for a question. (PH-077)
func TestPulseManyAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		near, far := newLagConn(a), newLagConn(b)
		client, server := NewPulseConn(near, 2), NewPulseConn(far, 2)
		for _, p := range []*PulseConn{client, server} {
			go io.Copy(io.Discard, p)
		}
		const asks = 5
		for range asks {
			if err := client.Ask(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(time.Minute)
		if n := near.writes.Load(); n != asks {
			t.Errorf("the client has sent %d, want %d", n, asks)
		}
		if n := far.writes.Load(); n < 1 || n > asks {
			t.Errorf("the server has sent %d, want 1 to %d", n, asks)
		}
		client.Close()
		server.Close()
		time.Sleep(time.Second) // what is under way ends
	})
}
