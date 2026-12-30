package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/transport"
)

// smuxOn returns a session on conn.
func smuxOn(t *testing.T, conn net.Conn) *smuxSession {
	t.Helper()
	s := &smuxSession{conn: conn, remote: conn.RemoteAddr()}
	if err := s.start(conn, transport.ClientReceiveBuffer); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// countConn counts what is written to it, and can keep it.
type countConn struct {
	net.Conn
	writes, bytes atomic.Int64
	lost          atomic.Bool // what is written disappears
}

func (c *countConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	c.bytes.Add(int64(len(b)))
	if c.lost.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func tcpPair(t *testing.T) (a, b net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if a, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if b, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// While nothing is carried nothing is sent, in either direction, and after a long
// silence the server is asked once, with something that is sent anyway.
func TestSilenceCostsNothing(t *testing.T) {
	a, b := tcpPair(t)
	near, far := &countConn{Conn: a}, &countConn{Conn: b}
	s := smuxOn(t, near)
	s.quiet = 100 * time.Millisecond
	peer, err := transport.AcceptMuxSession(far)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s.Reserve(true)
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	other, err := peer.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	echo := func(text string) {
		t.Helper()
		if _, err := st.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(text))
		if _, err := io.ReadFull(other, b); err != nil || string(b) != text {
			t.Fatalf("%q %v", b, err)
		}
	}
	other.Write([]byte("x")) // heard
	io.ReadFull(st, make([]byte, 1))
	before := near.writes.Load()
	echo("one")
	beforeFar := far.writes.Load()
	if n := near.writes.Load() - before; n != 1 {
		t.Errorf("%d frames for one write while the server is known to be there", n)
	}
	time.Sleep(s.quiet + 20*time.Millisecond)
	reads, _ := s.pulse.Reads()
	echo("two")
	if n := near.writes.Load() - before; n != 3 {
		t.Errorf("%d frames, want two with data and a question", n)
	}
	for i := 0; ; i++ {
		if now, _ := s.pulse.Reads(); now > reads {
			break
		} else if i == 100 {
			t.Fatal("no answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := far.writes.Load() - beforeFar; n != 1 {
		t.Errorf("the server has sent %d frames, want one answer", n)
	}
	if n := near.writes.Load() - before; n != 3 {
		t.Errorf("the answer was answered: %d frames", n)
	}
}

// A server that sends a keep-alive of its own and expects some, as Phantom's did
// up to 3.3, gets one for each, and only from then on.
func TestAnswersUnasked(t *testing.T) {
	a, b := tcpPair(t)
	near := &countConn{Conn: a}
	smuxOn(t, near)
	cfg := transport.MuxConfig(2)
	cfg.KeepAliveInterval, cfg.KeepAliveTimeout = 30*time.Millisecond, 100*time.Millisecond
	peer, err := smux.Server(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	time.Sleep(500 * time.Millisecond)
	if peer.IsClosed() {
		t.Error("the server has given the client up")
	}
	if n := near.writes.Load(); n < 5 || n > 20 {
		t.Errorf("%d answers to about 16 frames", n)
	}
}

// A connection that has been silent for long is asked before it gets a stream. One
// that answers is used; one that does not is replaced soon, and the streams on it
// are ended once it is certain.
func TestDoubt(t *testing.T) {
	a, b := tcpPair(t)
	near := &countConn{Conn: a}
	s := smuxOn(t, near)
	s.doubt = 50 * time.Millisecond
	peer, err := transport.AcceptMuxSession(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	next := newFakeSession(1)
	p := newPool(1, 1, 16, time.Minute, func(_, _ context.Context) (session, error) { return next, nil })
	defer p.Close()
	p.sessions = []session{s}
	open := func() time.Duration {
		t.Helper()
		begin := time.Now()
		if _, err := p.OpenStream(context.Background()); err != nil {
			t.Fatal(err)
		}
		return time.Since(begin)
	}
	time.Sleep(2 * s.doubt)
	if d := open(); s.NumStreams() != 1 || d > time.Second {
		t.Errorf("a connection that answers was not used, or late: %v", d)
	}
	near.lost.Store(true)
	time.Sleep(2 * s.doubt)
	if d := open(); next.NumStreams() != 1 || d > 2*s.wait {
		t.Errorf("a dead connection was used, or replaced late: %v", d)
	}
	if open(); next.NumStreams() != 2 {
		t.Error("the dead connection was tried again")
	}
	if !s.Healthy() || s.NumStreams() != 1 {
		t.Error("the streams on it were given up too soon")
	}
	before, _ := s.pulse.Reads()
	s.judge(before)
	if s.Healthy() {
		t.Error("the connection was not given up")
	}
}

// ctx ends the wait for a sign of life too, without a verdict.
func TestDoubtInterrupted(t *testing.T) {
	a, _ := tcpPair(t)
	s := smuxOn(t, a)
	s.doubt = 0
	time.Sleep(20 * time.Millisecond) // smux reads
	s.Reserve(true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := s.OpenStream(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
	if n := s.NumStreams(); n != 0 {
		t.Errorf("%d streams", n)
	}
}

// While smux reads nothing because its buffer is full, the silence is its own.
func TestFullBufferIsNoSilence(t *testing.T) {
	a, b := tcpPair(t)
	s := &smuxSession{conn: a, remote: a.RemoteAddr()}
	if err := s.start(a, 2<<20); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peer, err := transport.AcceptMuxSession(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for range 10 {
		s.Reserve(true)
		if _, err := s.OpenStream(context.Background()); err != nil {
			t.Fatal(err)
		}
		st, err := peer.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		go st.Write(make([]byte, 4<<20)) // not read here
	}
	for i := 0; ; i++ {
		if _, reading := s.pulse.Reads(); !reading {
			break
		} else if i == 200 {
			t.Fatal("the buffer does not fill up")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.doubt, s.wait = 50*time.Millisecond, 50*time.Millisecond
	time.Sleep(2 * s.doubt)
	before, _ := s.pulse.Reads()
	s.judge(before)
	if !s.Healthy() || !s.answers(context.Background()) {
		t.Error("the connection was given up")
	}
}

// move changes what currentRoute returns for the rest of the test.
func move(t *testing.T, to *route) {
	old := currentRoute
	currentRoute = func() route { return *to }
	t.Cleanup(func() { currentRoute = old })
}

func TestNetworkChanged(t *testing.T) {
	home := route{v4: netip.MustParseAddr("127.0.0.1")} // still exists afterwards
	away := route{v4: netip.MustParseAddr("192.0.2.7")} // does not
	last := route{v4: netip.MustParseAddr("192.0.2.8")}
	now := home
	move(t, &now)
	server := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 443}
	var made []*fakeSession
	var hangs atomic.Bool
	p := newPool(1, 1, 16, time.Minute, func(ctx, _ context.Context) (session, error) {
		if hangs.Load() {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		s := newFakeSession(len(made))
		s.remote = server
		made = append(made, s)
		return s, nil
	})
	defer p.Close()
	open := func() stream {
		t.Helper()
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	ended := func(s *fakeSession) bool {
		for range 150 {
			if s.closed.Load() {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}

	first := open()
	p.moved()
	open().Close()
	if len(made) != 1 {
		t.Fatal("the connection was replaced although nothing has changed")
	}

	// The old address still exists: what is under way goes on.
	now = away
	p.moved()
	open()
	if len(made) != 2 {
		t.Fatal("the connection from the old network was used")
	}
	time.Sleep(100 * time.Millisecond)
	if made[0].closed.Load() {
		t.Error("it was closed with a stream on it")
	}
	first.Close()
	if !ended(made[0]) {
		t.Error("it was not closed after its last stream")
	}

	// The old address is gone.
	now = last
	p.moved()
	if !ended(made[1]) {
		t.Error("a connection from an address that is gone was kept")
	}

	// A dial that began in the old network is given up, and whoever waits for it
	// gets a stream all the same.
	hangs.Store(true)
	got := make(chan error, 1)
	go func() { _, err := p.OpenStream(context.Background()); got <- err }()
	for {
		p.mu.Lock()
		dialling := p.attempt != nil
		p.mu.Unlock()
		if dialling {
			break
		}
		time.Sleep(time.Millisecond)
	}
	p.mu.Lock()
	now = home
	p.mu.Unlock()
	hangs.Store(false)
	p.moved()
	select {
	case err := <-got:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request still waits for the old network")
	}

	// No network at the moment.
	c := newClient(t, Config{Server: "127.0.0.1:1", Password: "pw"})
	s := newFakeSession(9)
	s.remote = server
	addSession(c, s)
	c.pool.routes[s] = home
	now = route{}
	c.NetworkChanged()
	if len(c.pool.sessions) != 1 {
		t.Error("a connection was dropped although there is no other network")
	}
}

func TestCurrentRoute(t *testing.T) {
	if r := currentRoute(); r.v4.IsValid() && !ours(r.v4) || ours(netip.MustParseAddr("192.0.2.7")) {
		t.Errorf("%v", r)
	}
}

func TestSleepIsNoticed(t *testing.T) {
	var s sleep
	if s.longer(time.Second) || s.longer(time.Second) {
		t.Error("noticed one that was not")
	}
	s.at = s.at.Add(-time.Minute) // both clocks
	if s.longer(time.Second) {
		t.Error("time that passes is not sleep")
	}
}

// Lookup is asked for the server's addresses, and they are tried in turn, without
// waiting long for one that does not answer.
func TestLookup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	good := netip.MustParseAddr("127.0.0.1")
	refuses, silent := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("240.0.0.1")
	for name, addrs := range map[string][]netip.Addr{
		"first":   {good, refuses},
		"refused": {refuses, good},
		"silent":  {silent, good},
		"none":    {},
		"all bad": {refuses},
	} {
		var asked string
		c := newClient(t, Config{Server: "server.example:" + port, Password: "pw",
			Lookup: func(_ context.Context, host string) ([]netip.Addr, error) { asked = host; return addrs, nil }})
		begin := time.Now()
		conn, err := c.dialTCP(context.Background())
		if ok := name != "none" && name != "all bad"; (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			conn.Close()
		}
		if name == "refused" && time.Since(begin) > attemptDelay/2 {
			t.Error("waited although the first address had refused")
		}
		if d := time.Since(begin); d > time.Second || asked != "server.example" {
			t.Errorf("%s: %v, asked for %q", name, d, asked)
		}
	}
}

// What the system said about the route before a reset is not held against a
// connection made after it. (PH-065)
func TestNetworkChangedBesideReset(t *testing.T) {
	now := route{v4: netip.MustParseAddr("127.0.0.1")}
	move(t, &now)
	p := newPool(1, 1, 16, time.Minute, func(context.Context, context.Context) (session, error) {
		s := newFakeSession(1)
		s.remote = &net.TCPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 443}
		return s, nil
	})
	c := &Client{pool: p}
	defer c.Close()
	opened := make(chan error, 1)
	var asked atomic.Bool
	look := currentRoute
	currentRoute = func() route {
		if asked.Swap(true) {
			return look()
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.Reset()
			_, err := p.OpenStream(context.Background())
			opened <- err
		}()
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond): // it waits for this to end
		}
		return route{v4: netip.MustParseAddr("192.0.2.7")}
	}
	c.NetworkChanged()
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	if s := c.Status(); s.Connections != 1 || s.Streams != 1 {
		t.Errorf("the new connection was given up: %+v", s)
	}
}

// A network that dies in the middle of an upload takes nothing any more, not even
// the question whether the server is there. The connection is given up all the
// same. (PH-068)
func TestStuckUploadIsGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe() // nobody reads
		defer b.Close()
		s := smuxOn(t, a)
		go s.keepAlive(s.quiet)
		time.Sleep(s.quiet + s.answer + time.Second)
		synctest.Wait()
		if s.Healthy() {
			t.Error("the connection still counts as good")
		}
	})
}
