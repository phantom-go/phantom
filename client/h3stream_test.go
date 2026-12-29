package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

// quicServer accepts every stream after delay and passes it to serve, with the
// name of its target, once the request has been read.
func quicServer(t *testing.T, delay time.Duration, serve func(st *http3.Stream, target string)) *Client {
	t.Helper()
	cert := testcert.Get(t)
	ln, err := transport.ListenQUIC("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		w.WriteHeader(http.StatusOK)
		http.NewResponseController(w).Flush()
		st := w.(http3.HTTPStreamer).HTTPStream()
		defer st.Close()
		req, err := protocol.ParseRequest(st)
		if err != nil {
			return
		}
		serve(st, req.Address.Host)
	})}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go srv.ServeQUICConn(c)
		}
	}()
	t.Cleanup(func() { srv.Close(); ln.Close() })
	pin := sha256.Sum256(cert.Certificate[0])
	return newClient(t, Config{Server: ln.Addr().String(), Password: "pw", Transport: "quic", SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(pin[:])})
}

// pattern is an endless stream in which a missing or repeated byte shows.
type pattern struct{ at int }

func (p *pattern) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte(p.at ^ p.at>>8 ^ p.at>>16)
		p.at++
	}
	return len(b), nil
}

func openH3(t *testing.T, c *Client, target string) *h3Stream {
	t.Helper()
	addr, err := parseTarget(target + ":1")
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.open(context.Background(), protocol.CmdConnect, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st.(*h3Stream)
}

// A connection survives timeouts, also one before the server has answered at
// all. (PH-055)
func TestQUICTimeoutBeforeAnswer(t *testing.T) {
	c := quicServer(t, 300*time.Millisecond, func(st *http3.Stream, _ string) {
		io.WriteString(st, "one")
		time.Sleep(300 * time.Millisecond)
		io.WriteString(st, "two")
		io.Copy(io.Discard, st)
	})
	st := openH3(t, c, "x.test")
	b := make([]byte, 3)
	for _, want := range []string{"one", "two"} {
		for range 2 {
			begin := time.Now()
			st.SetReadDeadline(begin.Add(50 * time.Millisecond))
			if _, err := st.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(begin) > 200*time.Millisecond {
				t.Fatalf("before %q: %v after %v", want, err, time.Since(begin))
			}
		}
		st.SetReadDeadline(time.Time{})
		if _, err := io.ReadFull(st, b); err != nil || string(b) != want {
			t.Fatalf("got %q, %v; want %q", b, err, want)
		}
	}
	// A deadline set, or moved, during a read counts too.
	for _, first := range []time.Time{{}, time.Now().Add(time.Hour)} {
		st := openH3(t, c, "x.test")
		st.SetReadDeadline(first)
		time.AfterFunc(50*time.Millisecond, func() { st.SetReadDeadline(time.Unix(1, 0)) })
		begin := time.Now()
		if _, err := st.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(begin) > 200*time.Millisecond {
			t.Errorf("deadline during the read: %v after %v", err, time.Since(begin))
		}
	}
}

// A stream that is read directly ends with a timeout: whoever reads on, the app
// or the reading ahead, must not get to the http3 package, which may have lost
// its place.
func TestQUICDirectTimeoutIsFinal(t *testing.T) {
	c := quicServer(t, 0, func(st *http3.Stream, _ string) {
		io.WriteString(st, "1")
		time.Sleep(200 * time.Millisecond)
		io.WriteString(st, "2")
		io.Copy(io.Discard, st)
	})
	st := openH3(t, c, "x.test")
	readDirectly(st)
	b := make([]byte, 1)
	if _, err := st.Read(b); err != nil {
		t.Fatal(err)
	}
	st.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := st.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v, want a timeout", err)
	}
	st.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := st.Read(b); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a read after the timeout: %d bytes, %v", n, err)
	}
	st.leftAlone()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.helping {
		t.Error("the stream is read ahead after the timeout")
	}
}

// Two streams with much to read that nobody reads fill the window of their
// connection. New ones go to another, until they are read again; and nothing is
// lost by having been read ahead. (PH-053)
func TestQUICUnread(t *testing.T) {
	c := quicServer(t, 0, func(st *http3.Stream, target string) {
		if target == "large.test" {
			io.Copy(st, &pattern{})
			return
		}
		io.WriteString(st, "small")
		io.Copy(io.Discard, st)
	})
	connections := func() int { return c.Status().Connections }

	// Little to read, or nothing any more, is no reason for a connection.
	idle := openH3(t, c, "small.test")
	idle.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // passes while nobody reads
	time.Sleep(stallTime + 300*time.Millisecond)
	openH3(t, c, "small.test")
	if n := connections(); n != 1 {
		t.Errorf("%d connections because of a small answer that was not read", n)
	}

	var unread []*h3Stream
	for i := range 2 {
		st := openH3(t, c, "large.test")
		st.SetReadDeadline(time.Now().Add(200 * time.Millisecond)) // as above
		if i == 1 {                                                // the first one is not read at all
			if _, err := io.ReadFull(st, make([]byte, 1000)); err != nil {
				t.Fatal(err)
			}
		}
		unread = append(unread, st)
	}
	time.Sleep(stallTime + 300*time.Millisecond)
	b := make([]byte, 5)
	st := openH3(t, c, "small.test")
	st.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(st, b); err != nil || string(b) != "small" {
		t.Errorf("beside two unread streams: %q, %v", b, err)
	}
	if n := connections(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}

	for i, st := range unread {
		if _, err := st.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("the deadline has passed, but Read returned %v", err)
		}
		st.SetReadDeadline(time.Now().Add(10 * time.Second))
		want, got := make([]byte, 3<<20), make([]byte, 3<<20)
		p := &pattern{at: i * 1000}
		p.Read(want)
		if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("stream %d does not go on where it stopped: %v", i, err)
		}
		st.Close()
	}
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	for i, s := range c.pool.sessions {
		if n := s.(*quicSession).stalled.Load(); n != 0 {
			t.Errorf("connection %d: %d stalled streams left", i, n)
		}
	}
}

// Whenever the reading ahead starts and stops, and whatever deadlines pass, the
// app reads every byte once and in order.
func TestQUICReadAheadOrder(t *testing.T) {
	const size = 2 << 20
	c := quicServer(t, 5*time.Millisecond, func(st *http3.Stream, _ string) {
		p := &pattern{}
		for left := size; left > 0; {
			n := min(left, 1+rand.IntN(9000))
			if _, err := io.CopyN(st, p, int64(n)); err != nil {
				return
			}
			if left -= n; rand.IntN(20) == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	})
	want := make([]byte, size)
	(&pattern{}).Read(want)
	for i := range 16 {
		direct := i%2 == 1
		t.Run(fmt.Sprintf("direct=%v", direct), func(t *testing.T) {
			t.Parallel()
			st := openH3(t, c, "x.test")
			if direct {
				readDirectly(st)
			}
			stop := make(chan struct{})
			defer close(stop)
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(time.Duration(rand.IntN(500)) * time.Microsecond):
						st.leftAlone()
					}
				}
			}()
			var got []byte
			b := make([]byte, 20<<10)
			for limit := time.Now().Add(20 * time.Second); time.Now().Before(limit); {
				if rand.IntN(10) == 0 {
					time.Sleep(time.Duration(rand.IntN(2000)) * time.Microsecond)
				}
				if !direct {
					st.SetReadDeadline(time.Now().Add(time.Duration(rand.IntN(1000)) * time.Microsecond))
				}
				n, err := st.Read(b[:1+rand.IntN(len(b))])
				got = append(got, b[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Errorf("got %d bytes, not the %d that were sent", len(got), size)
			}
		})
	}
}
