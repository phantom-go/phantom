package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/relay"
	"github.com/phantom-go/phantom/internal/transport"
)

// within fails the test unless f returns in time.
func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s: not finished after %v", what, limit)
	}
}

// addSession puts s into the pool of c as if it had been dialled.
func addSession(c *Client, s session) {
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	c.pool.sessions = append(c.pool.sessions, s)
}

// operations are the ones that take a context.
var operations = map[string]func(context.Context, *Client) error{
	"Dial": func(ctx context.Context, c *Client) error {
		conn, err := c.Dial(ctx, "example.com:443")
		if err == nil {
			conn.Close()
		}
		return err
	},
	"ListenPacket": func(ctx context.Context, c *Client) error {
		p, err := c.ListenPacket(ctx)
		if err == nil {
			p.Close()
		}
		return err
	},
	"Ping": func(ctx context.Context, c *Client) error { _, err := c.Ping(ctx); return err },
}

// The streams of a failed connection may finish reading, but neither Close nor
// Reset waits for that or leaves the connection behind. (PH-048)
func TestCloseEndsDraining(t *testing.T) {
	for name, end := range map[string]func(*Client){"Close": func(c *Client) { c.Close() }, "Reset": (*Client).Reset} {
		cfg, _ := fakeServer(t, echoServer)
		c := newClient(t, cfg)
		conn, err := c.Dial(context.Background(), "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		c.pool.mu.Lock()
		s := c.pool.sessions[0].(*smuxSession)
		s.dead.Store(true)
		c.pool.pruneLocked()
		c.pool.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		if s.sess.IsClosed() {
			t.Fatalf("%s: a connection with a stream was closed without delay", name)
		}
		within(t, time.Second, name, func() { end(c) })
		if name == "Reset" { // does not wait
			within(t, time.Second, "closing after Reset", func() { <-s.sess.CloseChan() })
		} else if !s.sess.IsClosed() {
			t.Error("Close returned with the connection open")
		}
		conn.Close()
	}
}

// A context that has ended fails every operation, also with a connection to the
// server at hand. (PH-049)
func TestEndedContext(t *testing.T) {
	cfg, _ := fakeServer(t, echoServer)
	c := newClient(t, cfg)
	if _, err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, op := range operations {
		if err := op(ctx, c); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := c.Status().Streams; n != 0 {
		t.Errorf("%d streams left", n)
	}
}

// stuckSession opens streams, or not, but takes no data.
type stuckSession struct{ *fakeSession }

type stuckWrite struct {
	fakeStream
	once  sync.Once
	ended chan struct{}
}

func (s *stuckWrite) Write([]byte) (int, error) { <-s.ended; return 0, os.ErrDeadlineExceeded }
func (s *stuckWrite) SetWriteDeadline(time.Time) error {
	s.once.Do(func() { close(s.ended) })
	return nil
}

func (s stuckSession) OpenStream(context.Context) (stream, error) {
	return &stuckWrite{fakeStream: fakeStream{parent: s.fakeSession}, ended: make(chan struct{})}, nil
}

// ctx interrupts an operation wherever it is: while smux announces the stream to
// a server that takes nothing, and while the request is written. (PH-050)
func TestContextInterrupts(t *testing.T) {
	for name, op := range operations {
		for _, at := range []string{"open", "request"} {
			c := newClient(t, Config{Server: "127.0.0.1:1", Password: "pw"})
			var s session = stuckSession{newFakeSession(1)}
			if at == "open" {
				a, b := net.Pipe()
				defer b.Close()
				sess, err := smux.Client(a, transport.MuxConfig(transport.ClientMuxVersion))
				if err != nil {
					t.Fatal(err)
				}
				s = &smuxSession{sess: sess, conn: a, frames: a}
			}
			addSession(c, s)
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			within(t, time.Second, name+" during "+at, func() {
				if err := op(ctx, c); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s during %s: %v", name, at, err)
				}
			})
			cancel()
			within(t, time.Second, "Close", func() { c.Close() })
			for i := 0; s.NumStreams() != 0; i++ {
				if i == 100 {
					t.Fatalf("%s during %s: the stream still counts", name, at)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}

// slowOpen opens a stream when told to.
type slowOpen struct {
	*fakeSession
	opening, release chan struct{}
}

func (s slowOpen) OpenStream(ctx context.Context) (stream, error) {
	close(s.opening)
	<-s.release
	return s.fakeSession.OpenStream(ctx)
}

// Nobody gets a stream of a connection dropped by Reset, even if it was being
// opened at the time; it comes from the next connection. (PH-051)
func TestResetDuringOpen(t *testing.T) {
	old, next := slowOpen{newFakeSession(1), make(chan struct{}), make(chan struct{})}, newFakeSession(2)
	sessions := make(chan session, 2)
	sessions <- old
	sessions <- next
	p := newPool(1, 1, 16, time.Minute, func(context.Context) (session, error) { return <-sessions, nil })
	defer p.Close()
	got := make(chan stream, 1)
	go func() {
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Error(err)
		}
		got <- st
	}()
	<-old.opening
	p.reset()
	close(old.release)
	if st := <-got; st.(*fakeStream).parent != next {
		t.Error("got a stream of the old connection")
	}
	if n := old.NumStreams(); n != 0 {
		t.Errorf("%d streams left on the old connection", n)
	}
}

// The same for a stream that is being opened when the pool is closed.
func TestCloseDuringOpen(t *testing.T) {
	old := slowOpen{newFakeSession(1), make(chan struct{}), make(chan struct{})}
	p := newPool(1, 1, 16, time.Minute, func(context.Context) (session, error) { return old, nil })
	got := make(chan error, 1)
	go func() { _, err := p.OpenStream(context.Background()); got <- err }()
	<-old.opening
	p.Close()
	close(old.release)
	if err := <-got; !errors.Is(err, ErrClosed) {
		t.Errorf("got %v, want ErrClosed", err)
	}
}

// A refusal that arrives late does not hold up the connections made after Reset.
// (PH-052)
func TestLateRefusal(t *testing.T) {
	c := newClient(t, Config{Server: "127.0.0.1:1", Password: "pw"})
	before := c.pool.life
	c.noteRefused(before)
	if c.Status().LastError != ErrRefused {
		t.Error("a refusal is not noted")
	}
	c.Reset()
	c.noteRefused(before)
	if err := c.Status().LastError; err != nil {
		t.Errorf("after Reset: %v", err)
	}
	c.noteRefused(c.pool.life)
	if c.Status().LastError != ErrRefused {
		t.Error("a refusal after Reset is not noted")
	}
}

// A datagram larger than the buffer is cut off; the next one is not affected.
func TestReadFromShortBuffer(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	from, to := newPacketConn(a), newPacketConn(b)
	defer from.Close()
	go func() {
		from.WriteTo([]byte("0123456789"), "192.0.2.1", 53)
		from.WriteTo([]byte("next"), "192.0.2.2", 54)
	}()
	buf := make([]byte, 4)
	for _, want := range []string{"0123", "next"} {
		n, _, _, err := to.ReadFrom(buf)
		if err != nil || string(buf[:n]) != want {
			t.Errorf("got %q, %v; want %q", buf[:n], err, want)
		}
	}
	go from.WriteTo([]byte("x"), "192.0.2.1", 53)
	if n, host, port, err := to.ReadFrom(nil); n != 0 || host != "192.0.2.1" || port != 53 || err != nil {
		t.Errorf("without a buffer: %d %s:%d %v", n, host, port, err)
	}
}

// ownTimeouts reports timeouts with an error of its own, as the TCP stack of
// gVisor does.
type ownTimeouts struct{ net.Conn }

type ownTimeout struct{ error }

func (ownTimeout) Timeout() bool   { return true }
func (ownTimeout) Temporary() bool { return true }

func (c ownTimeouts) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = ownTimeout{errors.New("own timeout")}
	}
	return n, err
}

// An app that sends nothing at first is connected all the same, whatever its
// connection is.
func TestRelayQuietApp(t *testing.T) {
	cfg, _ := fakeServer(t, echoServer)
	c := newClient(t, cfg)
	app, local := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- c.Relay(context.Background(), ownTimeouts{local}, "example.com:22") }()
	time.Sleep(firstPayloadWait + 100*time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Relay has given up: %v", err)
	default:
	}
	if n := c.Status().Streams; n != 1 {
		t.Errorf("%d streams", n)
	}
	app.Close()
	c.Close()
	within(t, 3*time.Second, "Relay", func() { <-done })
}

// Whatever goes through a connection that takes nothing any more can be ended in
// a moment, also in the middle of a write. (PH-063)
func TestStuckConnection(t *testing.T) {
	cfg, _ := fakeServer(t, func(c net.Conn) {
		c.Read(make([]byte, 1000))
		time.Sleep(20 * time.Second)
	})
	c := newClient(t, cfg)
	const n = 30 // more than fits on the way
	var wrote, relayed sync.WaitGroup
	var conns, apps []net.Conn
	var socks []*PacketConn
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range n {
		conn, err := c.Dial(context.Background(), "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		p, err := c.ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		app, local := net.Pipe()
		defer app.Close()
		conns, socks, apps = append(conns, conn), append(socks, p), append(apps, app)
		relayed.Go(func() {
			if err := c.Relay(ctx, local, "example.com:443"); !errors.Is(err, context.Canceled) {
				t.Errorf("Relay: %v", err)
			}
		})
	}
	for i := 0; c.Status().Streams < 3*n; i++ {
		if i == 200 {
			t.Fatalf("%d streams", c.Status().Streams)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := range n {
		write := func(w io.Writer) {
			for err := error(nil); err == nil; {
				_, err = w.Write(make([]byte, 32<<10))
			}
		}
		go write(apps[i])
		wrote.Go(func() { write(conns[i]) })
		wrote.Go(func() {
			for socks[i].WriteTo(make([]byte, 1000), "192.0.2.1", 53) == nil {
			}
		})
	}
	time.Sleep(500 * time.Millisecond) // until all are waiting
	within(t, time.Second, "closing", func() {
		var all sync.WaitGroup
		for i := range n {
			all.Go(func() { conns[i].Close() })
			all.Go(func() { socks[i].Close() })
		}
		all.Wait()
		wrote.Wait()
	})
	within(t, time.Second, "Relay", func() { cancel(); relayed.Wait() })
	if n := c.Status().Streams; n != 0 {
		t.Errorf("%d streams left", n)
	}
}

// What the caller does with its memory after a write that timed out does not
// change what is sent. (PH-064)
func TestWriteKeepsNoMemory(t *testing.T) {
	near, far := net.Pipe()
	g := &gatedConn{Conn: near}
	sess, err := smux.Client(g, transport.MuxConfig(transport.ClientMuxVersion))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	peer, err := smux.Server(far, transport.MuxConfig(transport.ClientMuxVersion))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s := &smuxSession{sess: sess, conn: g, frames: g}
	s.Reserve(true)
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, err := peer.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	go other.Write([]byte("filler")) // the connection is busy
	time.Sleep(20 * time.Millisecond)
	st.SetWriteDeadline(time.Now())
	b := bytes.Repeat([]byte("A"), 1000)
	if _, err := st.Write(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Write: %v", err)
	}
	copy(b, bytes.Repeat([]byte("B"), len(b)))
	for range 20 { // so does everything else that uses the same buffers
		p := relay.GetBuffer()
		copy(*p, bytes.Repeat([]byte("B"), len(*p)))
	}
	g.mu.Unlock()
	got.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if data, _ := io.ReadAll(got); bytes.ContainsRune(data, 'B') {
		t.Errorf("%d bytes were sent that nobody has written", bytes.Count(data, []byte("B")))
	}
}

// gatedConn takes nothing while mu is held.
type gatedConn struct {
	net.Conn
	mu sync.Mutex
}

func (g *gatedConn) Write(b []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.Conn.Write(b)
}
