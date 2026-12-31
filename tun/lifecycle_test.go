package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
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

func packet() *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 40))})
}

// stuckDevice is an interface that at some point takes nothing any more: only
// closing it ends a write.
type stuckDevice struct {
	*wire
	stuck  atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (d *stuckDevice) Write(b []byte) (int, error) {
	if d.stuck.Load() {
		<-d.closed
		return 0, os.ErrClosed
	}
	return d.wire.Write(b)
}

func (d *stuckDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return d.wire.Close()
}

// Close does not need an interface that takes packets. (PH-056)
func TestCloseFullQueue(t *testing.T) {
	near, far := newWire()
	d := &stuckDevice{wire: near, closed: make(chan struct{})}
	tunnel, err := newTunnel(d, Config{}, &server{relay: echo})
	if err != nil {
		t.Fatal(err)
	}
	p := phoneOn(t, far, tunnel)
	for range 5 {
		p.mustDial(netip.MustParseAddrPort("8.8.8.8:80"))
	}
	d.stuck.Store(true)
	for full := false; !full; {
		select {
		case tunnel.link.queue <- packet():
		case <-time.After(100 * time.Millisecond):
			full = true
		}
	}
	within(t, 2*time.Second, "Close", func() { tunnel.Close() })
}

// After the end of the link nothing gets into its queue. (PH-061)
func TestQueueAfterClose(t *testing.T) {
	near, _ := newWire()
	l := newLink(near, 1500, false)
	var writers sync.WaitGroup
	for range 8 {
		writers.Go(func() {
			for {
				var pkts stack.PacketBufferList
				pkts.PushBack(packet())
				if _, err := l.WritePackets(pkts); err != nil {
					return
				}
			}
		})
	}
	time.Sleep(10 * time.Millisecond)
	l.close()
	writers.Wait()
	for range 100 {
		var pkts stack.PacketBufferList
		pkts.PushBack(packet())
		if n, err := l.WritePackets(pkts); n != 0 || err == nil {
			t.Fatal("a packet was accepted")
		}
	}
	if n := len(l.queue); n != 0 {
		t.Errorf("%d packets left", n)
	}
}

// slowDevice takes its time to close.
type slowDevice struct {
	*wire
	begun, finish chan struct{}
}

var errSlow = errors.New("closed slowly")

func (d *slowDevice) Close() error { d.wire.Close(); close(d.begun); <-d.finish; return errSlow }

// Whoever calls Close, it returns when everything has ended, with the same
// result. (PH-060)
func TestCloseTwice(t *testing.T) {
	near, _ := newWire()
	d := &slowDevice{near, make(chan struct{}), make(chan struct{})}
	tunnel, err := newTunnel(d, Config{}, &server{})
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 2)
	go func() { closed <- tunnel.Close() }()
	<-d.begun
	go func() { closed <- tunnel.Close() }()
	select {
	case <-closed:
		t.Error("Close returned before the end")
	case <-time.After(100 * time.Millisecond):
	}
	close(d.finish)
	for range 2 {
		if err := <-closed; err != errSlow {
			t.Errorf("Close: %v", err)
		}
	}
}

// Connections that were ended to make room do not pile up while the server does
// not answer: their relays are told, and until one has ended it counts. (PH-058)
func TestSlots(t *testing.T) {
	var relays, most atomic.Int64
	var slow atomic.Bool
	p := newPhone(t, Config{MaxTCP: 3}, &server{relayUntil: func(ctx context.Context) error {
		n := relays.Add(1)
		defer relays.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-ctx.Done()
		if slow.Load() {
			time.Sleep(100 * time.Millisecond)
		}
		return ctx.Err()
	}})
	to := netip.MustParseAddrPort("8.8.8.8:80")
	for i := range 40 {
		slow.Store(i%10 == 0)
		p.mustDial(to)
	}
	// Some may still be waiting for room. Each of them ends another connection, so
	// for a moment there can be fewer.
	full := false
	for end := time.Now().Add(5 * time.Second); !full && time.Now().Before(end); time.Sleep(time.Millisecond) {
		full = p.tun.Status().TCP == 3 && relays.Load() == 3
	}
	if n := most.Load(); n > 3 {
		t.Errorf("%d relays at once, MaxTCP is 3", n)
	}
	if !full {
		t.Errorf("status %+v, %d relays", p.tun.Status(), relays.Load())
	}
	within(t, 2*time.Second, "Close", func() { p.tun.Close() })
	if n := relays.Load(); n != 0 {
		t.Errorf("%d relays left after Close", n)
	}
}

// Every address is in the range for names, wherever the allocation starts.
// (PH-057)
func TestNamesRange(t *testing.T) {
	broadcast := netip.MustParseAddr("198.19.255.255")
	for _, start := range []uint32{firstName, lastName - 1, lastName} {
		n := newNames()
		if n.next < firstName || n.next > lastName {
			t.Errorf("starts at %d", n.next)
		}
		n.next = start
		for i := range 4 {
			a, ok := n.address(fmt.Sprintf("%d.example", i), time.Now())
			if !ok || !Prefix.Contains(a) || a == broadcast || a.As4()[3] < firstName && a.As4()[2] == 0 {
				t.Errorf("from %d: %v %v", start, a, ok)
			}
		}
	}
	if lastName != 1<<17-2 {
		t.Errorf("last offset %d", lastName)
	}
}

// No address gets another name while systems may still remember the old one, not
// even if that was given long ago and again just now; rather no new names are
// taken. (PH-059)
func TestNamesTTL(t *testing.T) {
	n := newNames()
	now := time.Now()
	n.next = firstName
	old, _ := n.address("old.example", now)
	n.next = firstName // as after a whole round
	now = now.Add(time.Hour)
	if a, _ := n.address("old.example", now); a != old {
		t.Fatalf("another address: %v", a)
	}
	taken := 1
	for i := range 3 * mostNames {
		a, ok := n.address(fmt.Sprintf("%d.example", i), now.Add(nameTTL*time.Second-time.Second))
		if a == old {
			t.Fatalf("the address goes to another name after %d", i)
		}
		if ok {
			taken++
		}
	}
	if taken != mostNames || n.recent.Len() != mostNames {
		t.Errorf("%d names taken, %d remembered, want %d", taken, n.recent.Len(), mostNames)
	}
	if name, ok := n.name(old); !ok || name != "old.example" {
		t.Errorf("the name is forgotten: %q %v", name, ok)
	}
	if _, ok := n.address("later.example", now.Add(3*nameTTL*time.Second)); !ok || n.recent.Len() != maxNames {
		t.Errorf("later: %v, %d names", ok, n.recent.Len())
	}
}

// A new Tunnel does not start with addresses that the last one has given.
func TestNamesAfterRestart(t *testing.T) {
	defer nextName.Store(0)
	given := map[netip.Addr]bool{}
	next := uint32(0)
	for i := range 20 {
		n := newNames()
		if next != 0 && n.next != next {
			t.Fatalf("starts at %d, not at %d", n.next, next)
		}
		for j := range 50 {
			a, _ := n.address(fmt.Sprintf("%d.%d.example", i, j), time.Now())
			if given[a] {
				t.Fatalf("%v is given again after %d restarts", a, i)
			}
			given[a] = true
		}
		next = n.next
	}
}

// lateSocket returns an answer only after it has been closed.
type lateSocket struct {
	closed chan struct{}
	once   sync.Once
	read   atomic.Bool
}

func (*lateSocket) WriteTo([]byte, string, uint16) error { return nil }
func (s *lateSocket) Close() error                       { s.once.Do(func() { close(s.closed) }); return nil }
func (s *lateSocket) ReadFrom(b []byte) (int, string, uint16, error) {
	<-s.closed
	if !s.read.CompareAndSwap(false, true) {
		return 0, "", 0, net.ErrClosed
	}
	return copy(b, "late"), "8.8.8.8", 9999, nil
}

type lateServer struct{ *server }

func (lateServer) ListenPacket(context.Context) (packetConn, error) {
	return &lateSocket{closed: make(chan struct{})}, nil
}

// What arrives for a socket that has made room for another is not delivered
// (PH-062), and it counts until it has ended.
func TestLateDatagram(t *testing.T) {
	near, far := newWire()
	tunnel, err := newTunnel(near, Config{MaxUDP: 1}, lateServer{&server{}})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	p := phoneOn(t, far, tunnel)
	first := p.socket(netip.MustParseAddrPort("8.8.8.8:9999"))
	first.Write([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	p.socket(netip.MustParseAddrPort("8.8.8.8:9999")).Write([]byte("x"))
	first.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := first.Read(make([]byte, 10)); err == nil {
		t.Errorf("%d bytes for a socket that has been given up", n)
	}
	if n := tunnel.Status().UDP; n != 1 {
		t.Errorf("%d sockets", n)
	}
}

// Nothing is left to happen after Close.
func TestWatchStops(t *testing.T) {
	near, far := newWire()
	tunnel, err := newTunnel(near, Config{}, &server{relay: echo})
	if err != nil {
		t.Fatal(err)
	}
	c := phoneOn(t, far, tunnel).mustDial(netip.MustParseAddrPort("8.8.8.8:80"))
	c.Write([]byte("x"))
	c.Read(make([]byte, 1))
	if !tunnel.watch.set.Load() {
		t.Fatal("the watch has not started")
	}
	tunnel.Close()
	if tunnel.watch.timer.Stop() {
		t.Error("the timer is still running")
	}
	tunnel.watch.set.Store(false)
	tunnel.watch.start(func() bool { return false })
	if tunnel.watch.set.Load() {
		t.Error("it starts again")
	}
}

// When MaxTCP is full and an evicted connection takes a while to finish
// closing, a single new connection must evict only one existing connection,
// not cascade evictions on every retry tick.
func TestTakeSlotEvictsOnlyOneSlowConn(t *testing.T) {
	var cancelled atomic.Int64
	p := newPhone(t, Config{MaxTCP: 5}, &server{relayUntil: func(ctx context.Context) error {
		<-ctx.Done()
		cancelled.Add(1)
		time.Sleep(450 * time.Millisecond)
		return ctx.Err()
	}})
	to := netip.MustParseAddrPort("8.8.8.8:80")
	for range 5 {
		p.mustDial(to)
	}
	time.Sleep(50 * time.Millisecond)
	p.mustDial(to)
	time.Sleep(600 * time.Millisecond)
	if got := cancelled.Load(); got != 1 {
		t.Fatalf("evicted %d connections for 1 new connection, want 1", got)
	}
}

// Nor does Close wait for paused connections that are being ended just then: the
// packets that say so find no room. (PH-069)
func TestCloseWhilePausedEnd(t *testing.T) {
	near, far := newWire()
	d := &stuckDevice{wire: near, closed: make(chan struct{})}
	tunnel, err := newTunnel(d, Config{MaxPaused: 1}, &server{relay: func(c net.Conn, _ string) error {
		_, err := c.Write(make([]byte, 4<<20))
		return err
	}})
	if err != nil {
		t.Fatal(err)
	}
	p := phoneOn(t, far, tunnel)
	for range 4 {
		p.mustDial(netip.MustParseAddrPort("8.8.8.8:80")) // reads nothing
	}
	for paused := 0; paused < 4; time.Sleep(time.Millisecond) {
		paused = 0
		tunnel.mu.Lock()
		for c := range tunnel.conns {
			if c.since.Load() != 0 {
				paused++
			}
		}
		tunnel.mu.Unlock()
	}
	d.stuck.Store(true)
	for full := false; !full; {
		select {
		case tunnel.link.queue <- packet():
		case <-time.After(100 * time.Millisecond):
			full = true
		}
	}
	tunnel.mu.Lock() // as if they had been paused for long, and the watch looks now
	for c := range tunnel.conns {
		c.since.Add(-int64(pausedAfter))
	}
	tunnel.mu.Unlock()
	tunnel.watch.mu.Lock()
	tunnel.watch.timer.Reset(0)
	tunnel.watch.mu.Unlock()
	for ending := false; !ending; time.Sleep(time.Millisecond) {
		tunnel.mu.Lock()
		for c := range tunnel.conns {
			ending = ending || c.ended
		}
		tunnel.mu.Unlock()
	}
	time.Sleep(20 * time.Millisecond)
	within(t, 2*time.Second, "Close", func() { tunnel.Close() })
}

// A name whose address is in use is not forgotten, however many new ones come.
// (PH-070)
func TestNameInUseStays(t *testing.T) {
	n := newNames()
	now := time.Now()
	a, _ := n.address("chat.example.com", now)
	for second := range 3 * nameTTL {
		if name, ok := n.name(a); !ok || name != "chat.example.com" {
			t.Fatalf("after %d s it is %q", second, name)
		}
		for i := range maxNames/nameTTL + 5 {
			n.address(fmt.Sprintf("n%d.s%d.example.com", i, second), now)
		}
		now = now.Add(time.Second)
	}
	if k := n.recent.Len(); k > mostNames || len(n.byName) != k || len(n.byAddr) != k {
		t.Errorf("%d names, %d and %d entries", k, len(n.byName), len(n.byAddr))
	}
}
