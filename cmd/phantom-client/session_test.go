package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/config"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

// fakeServer accepts TLS connections and passes each to serve.
func fakeServer(t *testing.T, serve func(net.Conn)) (*config.Config, *atomic.Int64) {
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
	cfg := &config.Config{Client: config.ClientConfig{ServerAddr: ln.Addr().String(), Password: "pw",
		Socks5Addr: config.DefaultSocks5Addr, Verify: new(bool), PinnedCertSHA256: hex.EncodeToString(pin[:])}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rejectedAt.Store(0)
	t.Cleanup(func() { rejectedAt.Store(0) })
	return cfg, &accepted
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
	p := newSessionPool(1, 16, func() (pooledSession, error) { return dialSmuxSession(cfg) })
	defer p.Close()
	open := func() {
		t.Helper()
		st, err := p.OpenStream()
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

func TestCheckServer(t *testing.T) {
	cfg, _ := fakeServer(t, phantomServer)
	if err := checkServer(cfg); err != nil {
		t.Errorf("a server that accepts the password: %v", err)
	}
	wrong := *cfg
	wrong.Client.PinnedCertSHA256 = strings.Repeat("00", 32)
	if err := checkServer(&wrong); !errors.Is(err, errPinMismatch) {
		t.Errorf("another certificate: %v, want errPinMismatch", err)
	}

	cfg, _ = fakeServer(t, func(c net.Conn) { c.Read(make([]byte, 512)) })
	if err := checkServer(cfg); !errors.Is(err, errNoAnswer) {
		t.Errorf("a server that hangs up: %v, want errNoAnswer", err)
	}

	cfg, _ = fakeServer(t, website)
	if err := checkServer(cfg); !errors.Is(err, errRejected) {
		t.Errorf("a website: %v, want errRejected", err)
	}
}

// After a refusal the client pauses: one page with many requests would
// otherwise have its address blocked by the server.
func TestRejectedPause(t *testing.T) {
	cfg, accepted := fakeServer(t, website)
	p := newSessionPool(1, 16, func() (pooledSession, error) { return dialSmuxSession(cfg) })
	defer p.Close()
	if st, err := p.OpenStream(); err == nil {
		st.Read(make([]byte, 1))
		st.Close()
	}
	for i := 0; i < 50; i++ {
		if _, err := p.OpenStream(); !errors.Is(err, errRejected) {
			t.Fatalf("request %d: %v, want errRejected", i, err)
		}
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("%d connections to a server that refuses the password, want 1", n)
	}
	rejectedAt.Store(time.Now().Add(-rejectedPause).UnixNano())
	if rejectedRecently() {
		t.Error("the pause does not end")
	}
}

// Callers that wait for a dial share its failure instead of dialling in turn.
func TestPoolWaitersShareFailure(t *testing.T) {
	down := errors.New("down")
	var dials atomic.Int64
	p := newSessionPool(1, 16, func() (pooledSession, error) {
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
			if _, err := p.OpenStream(); !errors.Is(err, down) {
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
		{"website", "HTTP/1.1 400", errRejected},
		{"nothing", "", errNoAnswer},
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

func TestImportTriesLink(t *testing.T) {
	link := "phantom://s3cret@example.com:443\n"
	for _, tc := range []struct {
		name  string
		err   error
		saved bool
	}{
		{"accepted", nil, true},
		{"unreachable", &net.OpError{Op: "dial", Err: errors.New("no route to host")}, true},
		{"refused", errRejected, false},
		{"another certificate", errPinMismatch, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		var out bytes.Buffer
		err := importLink(strings.NewReader(link), &out, path, func(cfg *config.Config) error {
			if cfg.Client.Password != "s3cret" || cfg.Client.TLSFingerprint == "" {
				t.Errorf("tried an incomplete configuration: %+v", cfg.Client)
			}
			return tc.err
		})
		_, serr := os.Stat(path)
		if saved := serr == nil; saved != tc.saved || (err == nil) != tc.saved {
			t.Errorf("%s: saved %v, error %v; want saved %v", tc.name, saved, err, tc.saved)
		}
		if strings.Contains(out.String(), "s3cret") {
			t.Errorf("%s: the password was printed", tc.name)
		}
	}
}
