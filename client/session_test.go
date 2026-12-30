package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

// fakeServer accepts TLS connections and passes each to serve.
func fakeServer(t *testing.T, serve func(net.Conn)) (Config, *atomic.Int64) {
	t.Helper()
	cert := testcert.Get(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	pin := sha256.Sum256(cert.Certificate[0])
	return Config{Server: ln.Addr().String(), Password: "pw", SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(pin[:])}, &accepted
}

func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// phantomServer serves a session: every stream's request is read and the
// stream closed, as for a target the server refuses.
func phantomServer(c net.Conn) {
	if _, err := protocol.ParseHeader(c); err != nil {
		return
	}
	sess, err := smux.Server(c, transport.MuxConfig(transport.ClientMuxVersion))
	if err != nil {
		return
	}
	defer sess.Close()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go func() { protocol.ParseRequest(st); st.Close() }()
	}
}

// echoServer serves a session and leaves its streams open.
func echoServer(c net.Conn) {
	if _, err := protocol.ParseHeader(c); err != nil {
		return
	}
	sess, err := smux.Server(c, transport.MuxConfig(transport.ClientMuxVersion))
	if err != nil {
		return
	}
	defer sess.Close()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go func() {
			req, err := protocol.ParseRequest(st)
			if err != nil || req.Address.Host == "0.0.0.0" { // Ping
				st.Close()
				return
			}
			io.Copy(io.Discard, st)
		}()
	}
}

// website answers like the web server a client without a valid password gets.
func website(c net.Conn) {
	c.Read(make([]byte, 512))
	io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
}

// A session whose connection has ended is replaced by the next request. It
// used to be handed out until the keep-alive timeout, for up to a minute.
func TestPoolReplacesEndedSession(t *testing.T) {
	var mu sync.Mutex
	var conns []net.Conn
	cfg, accepted := fakeServer(t, func(c net.Conn) {
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
		phantomServer(c)
	})
	p := newClient(t, cfg).pool
	open := func() {
		t.Helper()
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
	}
	open()
	mu.Lock()
	first := p.sessions[0]
	for _, c := range conns {
		c.Close() // the server restarts
	}
	mu.Unlock()
	for end := time.Now().Add(3 * time.Second); first.Healthy(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the ended session still counts as healthy")
		}
	}
	open()
	if n := accepted.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

func TestPing(t *testing.T) {
	ping := func(cfg Config) error { _, err := newClient(t, cfg).Ping(context.Background()); return err }
	cfg, _ := fakeServer(t, phantomServer)
	if err := ping(cfg); err != nil {
		t.Errorf("a server that accepts the password: %v", err)
	}
	cfg.PinnedCertSHA256 = strings.Repeat("00", 32)
	if err := ping(cfg); !errors.Is(err, ErrPinMismatch) {
		t.Errorf("another certificate: %v, want ErrPinMismatch", err)
	}
	cfg, _ = fakeServer(t, func(c net.Conn) { c.Read(make([]byte, 512)) })
	if err := ping(cfg); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a server that hangs up: %v, want ErrNoAnswer", err)
	}
	cfg, _ = fakeServer(t, website)
	if err := ping(cfg); !errors.Is(err, ErrRefused) {
		t.Errorf("a website: %v, want ErrRefused", err)
	}
	// A server that never answers: ctx ends the wait.
	cfg, _ = fakeServer(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := newClient(t, cfg).Ping(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a mute server: %v, want DeadlineExceeded", err)
	}
}

// After a refusal the client pauses: one page with many requests would
// otherwise have its address blocked by the server.
func TestRefusedPause(t *testing.T) {
	cfg, accepted := fakeServer(t, website)
	c := newClient(t, cfg)
	if _, err := c.Ping(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	for i := range 50 {
		if _, err := c.Dial(context.Background(), "example.com:443"); !errors.Is(err, ErrRefused) {
			t.Fatalf("request %d: %v, want ErrRefused", i, err)
		}
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("%d connections to a server that refuses the password, want 1", n)
	}
	if err := c.Status().LastError; !errors.Is(err, ErrRefused) {
		t.Errorf("status: %v", err)
	}
	c.refusedAt.Store(time.Now().Add(-refusedPause).UnixNano())
	if c.refusedRecently() {
		t.Error("the pause does not end")
	}
}

// Callers that wait for a dial share its failure instead of dialling in turn.
func TestPoolWaitersShareFailure(t *testing.T) {
	down := errors.New("down")
	var dials atomic.Int64
	p := newPool(1, 1, 16, time.Minute, func(_, _ context.Context) (session, error) {
		dials.Add(1)
		time.Sleep(100 * time.Millisecond)
		return nil, down
	})
	defer p.Close()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.OpenStream(context.Background()); !errors.Is(err, down) {
				t.Errorf("got %v", err)
			}
		}()
	}
	wg.Wait()
	if n := dials.Load(); n != 1 {
		t.Errorf("%d dials for one failure, want 1", n)
	}
}

// What the session's reader sees, and that a failure is reported once.
func TestHeaderConnRead(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		want       error
	}{
		{"session", "\x02\x03\x00\x00", io.ErrUnexpectedEOF},
		{"website", "HTTP/1.1 400", ErrRefused},
		{"nothing", "", ErrNoAnswer},
	} {
		a, b := net.Pipe()
		go func() { io.WriteString(b, tc.data); b.Close() }()
		var ends []error
		c := &headerConn{Conn: a, onEnd: func(err error) { ends = append(ends, err) }}
		_, err := io.Copy(io.Discard, c)
		c.Read(make([]byte, 1))
		if !errors.Is(err, tc.want) || len(ends) != 1 || !errors.Is(ends[0], tc.want) {
			t.Errorf("%s: error %v, reported %v, want %v once", tc.name, err, ends, tc.want)
		}
		a.Close()
	}
}
