package client

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewChecksConfig(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"verified", Config{Server: "example.com:443", Password: "pw"}, true},
		{"pinned", Config{Server: "192.0.2.1:443", Password: "pw", SkipVerify: true, PinnedCertSHA256: pin}, true},
		{"pin with colons", Config{Server: "192.0.2.1:443", Password: "pw", PinnedCertSHA256: "AB" + strings.Repeat(":AB", 31)}, true},
		{"WebSocket", Config{Server: "example.com:443", Password: "pw", Transport: "ws", WSPath: "/x"}, true},
		{"not verified", Config{Server: "192.0.2.1:443", Password: "pw", SkipVerify: true}, false},
		{"bad pin", Config{Server: "192.0.2.1:443", Password: "pw", PinnedCertSHA256: "abcd"}, false},
		{"no port", Config{Server: "example.com", Password: "pw"}, false},
		{"no password", Config{Server: "example.com:443"}, false},
		{"no WebSocket path", Config{Server: "example.com:443", Password: "pw", Transport: "ws"}, false},
		{"port 0", Config{Server: "example.com:0", Password: "pw"}, false},
		{"port too large", Config{Server: "example.com:65536", Password: "pw"}, false},
		{"unknown fingerprint", Config{Server: "example.com:443", Password: "pw", Fingerprint: "Chrome"}, false},
		{"limits", Config{Server: "example.com:443", Password: "pw", Connections: 4, StreamsPerConnection: 8, MaxConnections: 4}, true},
		{"many connections", Config{Server: "example.com:443", Password: "pw", Connections: 40}, true},
		{"negative connections", Config{Server: "example.com:443", Password: "pw", Connections: -1}, false},
		{"negative streams", Config{Server: "example.com:443", Password: "pw", StreamsPerConnection: -1}, false},
		{"negative maximum", Config{Server: "example.com:443", Password: "pw", MaxConnections: -1}, false},
		{"maximum below connections", Config{Server: "example.com:443", Password: "pw", Connections: 4, MaxConnections: 3}, false},
		{"small buffer", Config{Server: "example.com:443", Password: "pw", ReceiveBuffer: 2 << 20}, true},
		{"buffer too small", Config{Server: "example.com:443", Password: "pw", ReceiveBuffer: 1 << 20}, false},
		{"unknown transport", Config{Server: "example.com:443", Password: "pw", Transport: "udp"}, false},
	} {
		c, err := New(tc.cfg)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err == nil {
			c.Close()
		}
	}
}

func TestParseLink(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	cfg, err := ParseLink("phantom://pw@192.0.2.1:443?type=quic&allowInsecure=1&pinSHA256=" + pin)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Config{Server: "192.0.2.1:443", Password: "pw", Transport: "quic", SkipVerify: true, PinnedCertSHA256: pin}); !reflect.DeepEqual(*cfg, want) {
		t.Errorf("got %+v, want %+v", *cfg, want)
	}
	if _, err := ParseLink("phantom://pw@192.0.2.1:443?allowInsecure=1"); err == nil {
		t.Error("accepted a link that does not identify the server")
	}
}

// Close ends an attempt to connect that would take seconds more, whoever waits
// for it, and waits until it has ended.
func TestCloseEndsDial(t *testing.T) {
	for _, transport := range []string{"tcp", "quic"} {
		var addr string
		if transport == "tcp" { // accepts, but never answers the handshake
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr = ln.Addr().String()
		} else {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			addr = pc.LocalAddr().String()
		}
		c := newClient(t, Config{Server: addr, Password: "pw", Transport: transport})
		failed := make(chan error, 1)
		go func() { _, err := c.Dial(context.Background(), "example.com:443"); failed <- err }()
		time.Sleep(100 * time.Millisecond)
		begin := time.Now()
		c.Close()
		if err := <-failed; !errors.Is(err, ErrClosed) {
			t.Errorf("%s: the waiting request: %v, want ErrClosed", transport, err)
		}
		if took := time.Since(begin); took > time.Second {
			t.Errorf("%s: Close took %v", transport, took)
		}
		if _, err := c.Dial(context.Background(), "example.com:443"); !errors.Is(err, ErrClosed) {
			t.Errorf("%s: a request after Close: %v", transport, err)
		}
	}
}

// Reset ends what goes through the old connection at once, and the next request
// makes a new one.
func TestReset(t *testing.T) {
	cfg, accepted := fakeServer(t, func(c net.Conn) { echoServer(c) })
	c := newClient(t, cfg)
	conn, err := c.Dial(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Status(); got.Connections != 1 || got.Streams != 1 || got.Connects != 1 || got.LastError != nil {
		t.Errorf("status %+v", got)
	}
	read := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
	c.Reset()
	select {
	case err := <-read:
		if err == nil || err == io.EOF {
			t.Errorf("read: %v, want an error that is not the regular end", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a read on the old connection still waits")
	}
	conn.Close()
	if _, err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := accepted.Load(); n != 2 || c.Status().Connects != 2 {
		t.Errorf("%d connections, status %+v", n, c.Status())
	}
}

// Requests that wait for a dial made before Reset get the next one.
func TestResetDuringDial(t *testing.T) {
	var dials atomic.Int64
	first := make(chan struct{})
	p := newPool(1, 1, 16, time.Minute, func(ctx, _ context.Context) (session, error) {
		if dials.Add(1) == 1 {
			close(first)
			<-ctx.Done() // the network is gone
			return nil, ctx.Err()
		}
		return newFakeSession(2), nil
	})
	defer p.Close()
	got := make(chan error, 1)
	go func() { _, err := p.OpenStream(context.Background()); got <- err }()
	<-first
	p.reset()
	if err := <-got; err != nil || dials.Load() != 2 {
		t.Errorf("%v after %d dials", err, dials.Load())
	}
}

// ctx ends the wait of one caller, not the dial the others wait for.
func TestCallerGivesUp(t *testing.T) {
	release := make(chan struct{})
	p := newPool(1, 1, 16, time.Minute, func(ctx, _ context.Context) (session, error) {
		select {
		case <-release:
			return newFakeSession(1), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	impatient, patient := make(chan error, 1), make(chan error, 1)
	go func() { _, err := p.OpenStream(ctx); impatient <- err }()
	go func() { _, err := p.OpenStream(context.Background()); patient <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-impatient; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that gave up: %v", err)
	}
	close(release)
	if err := <-patient; err != nil {
		t.Errorf("the other caller: %v", err)
	}
}

// If a dial fails, whoever waited for it uses the room that an existing session
// has by then, and only without any gets the failure. (PH-043)
func TestFailedDialUsesFreedRoom(t *testing.T) {
	fail := make(chan struct{})
	full := newFakeSession(1)
	full.limit = 1
	var dials atomic.Int64
	p := newPool(1, 2, 16, time.Minute, func(_, _ context.Context) (session, error) {
		if dials.Add(1) == 1 {
			return full, nil
		}
		<-fail
		return nil, errors.New("down")
	})
	defer p.Close()
	held, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 2)
	for range 2 {
		go func() {
			st, err := p.OpenStream(context.Background())
			if err == nil {
				st.Close()
			}
			got <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)
	held.Close()
	close(fail)
	for range 2 {
		if err := <-got; err != nil {
			t.Errorf("got %v although the session had room", err)
		}
	}
	if n := dials.Load(); n != 2 {
		t.Errorf("%d dials, want 2", n)
	}
}

// Without a connection nothing wakes the program; with one, it is looked after.
func TestNoTimerWithoutConnection(t *testing.T) {
	p := newPool(1, 1, 16, time.Minute, func(_, _ context.Context) (session, error) { return newFakeSession(1), nil })
	defer p.Close()
	timer := func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.timer != nil }
	if timer() {
		t.Error("a timer before the first connection")
	}
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !timer() {
		t.Error("no timer with a connection")
	}
	st.Close()
	p.reset()
	p.check()
	if timer() {
		t.Error("a timer after the last connection has ended")
	}
}

// With a negative IdleTimeout a connection is made without any request.
func TestAlwaysOn(t *testing.T) {
	var dials atomic.Int64
	p := newPool(1, 1, 16, 0, func(_, _ context.Context) (session, error) { dials.Add(1); return newFakeSession(1), nil })
	p.check()
	p.mu.Lock()
	a := p.attempt
	p.mu.Unlock()
	if a != nil {
		<-a.done
	}
	p.Close()
	if n := dials.Load(); n != 1 {
		t.Errorf("%d dials, want 1", n)
	}
}
