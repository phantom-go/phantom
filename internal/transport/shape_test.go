package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// recConn records every Write as one "record" and can be made to block.
type recConn struct {
	net.Conn // nil; only the methods below are used
	mu       sync.Mutex
	writes   [][]byte
	block    chan struct{}
	fail     error
	closed   chan struct{}
	once     sync.Once
}

func newRecConn() *recConn { return &recConn{closed: make(chan struct{})} }

func (r *recConn) Write(b []byte) (int, error) {
	if r.block != nil {
		select {
		case <-r.block:
		case <-r.closed:
			return 0, net.ErrClosed
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return 0, r.fail
	}
	r.writes = append(r.writes, append([]byte(nil), b...))
	return len(b), nil
}

func (r *recConn) SetWriteDeadline(time.Time) error { return nil }

func (r *recConn) Close() error { r.once.Do(func() { close(r.closed) }); return nil }

func (r *recConn) snapshot() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.writes...)
}

// The tests never rely on scheduling: a conn whose writes must not be
// flushed by the timer gets a delay of an hour, and a flush that must
// happen is waited for.
const never = time.Hour

func waitWrites(t *testing.T, r *recConn, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := r.snapshot()
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCoalesceMergesSmallWrites(t *testing.T) {
	r := newRecConn()
	c := newCoalesceConn(r, never)
	c.Write([]byte("session-header|"))
	c.Write([]byte("SYN|"))
	c.Write([]byte("request|data"))
	if got := r.snapshot(); len(got) != 0 {
		t.Fatalf("flushed before the delay: %q", got)
	}

	r2 := newRecConn()
	c2 := newCoalesceConn(r2, time.Millisecond)
	c2.Write([]byte("session-header|"))
	c2.Write([]byte("SYN|"))
	c2.Write([]byte("request|data"))
	got := waitWrites(t, r2, 1)
	var all []byte
	for _, b := range got {
		all = append(all, b...)
	}
	if string(all) != "session-header|SYN|request|data" {
		t.Fatalf("not flushed after the delay: %q", got)
	}
}

func TestCoalesceBulkBypassAndThreshold(t *testing.T) {
	r := newRecConn()
	c := newCoalesceConn(r, never)
	big := bytes.Repeat([]byte{7}, coalesceMax)
	c.Write(big) // empty buffer + large write: straight through
	if got := r.snapshot(); len(got) != 1 || len(got[0]) != coalesceMax {
		t.Fatalf("bulk write not passed through at once: %d writes", len(got))
	}
	small := make([]byte, 1000)
	for i := 0; i < 17; i++ { // crosses coalesceMax: one full record at once
		c.Write(small)
	}
	if got := r.snapshot(); len(got) != 2 || len(got[1]) != coalesceMax {
		t.Fatalf("threshold flush: %d writes", len(got))
	}
	c.Close() // the remainder (17000 - coalesceMax) is still buffered: dropped

	// Buffered data + a large write: the buffer is topped up to one full
	// record, the rest goes out directly, in order.
	r2 := newRecConn()
	c2 := newCoalesceConn(r2, never)
	head, bulk := []byte("smux-frame-header"), make([]byte, 40000)
	for i := range bulk {
		bulk[i] = byte(i)
	}
	c2.Write(head)
	c2.Write(bulk)
	got := r2.snapshot()
	if len(got) != 2 || len(got[0]) != coalesceMax || len(got[1]) != len(head)+len(bulk)-coalesceMax {
		t.Fatalf("top-up: %d writes", len(got))
	}
	if !bytes.Equal(append(append([]byte{}, got[0]...), got[1]...), append(append([]byte{}, head...), bulk...)) {
		t.Fatal("bytes reordered")
	}
}

// A window update goes out at once, with whatever is buffered.
func TestCoalesceWindowUpdateNotDelayed(t *testing.T) {
	r := newRecConn()
	c := newCoalesceConn(r, never)
	c.Write([]byte("frame"))
	c.Write([]byte{2, 4, 8, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 16, 0})
	if got := r.snapshot(); len(got) != 1 || len(got[0]) != 21 {
		t.Fatalf("window update held back: %q", got)
	}
	c.Write([]byte{2, 2, 8, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 16, 0}) // a PSH of the same size waits
	if got := r.snapshot(); len(got) != 1 {
		t.Fatalf("data frame not coalesced: %d writes", len(got))
	}
}

func TestCoalesceOrderUnderConcurrency(t *testing.T) {
	r := newRecConn()
	c := NewCoalesceConn(r)
	var wg sync.WaitGroup
	const writers, per = 8, 300
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				c.Write([]byte{byte(w), byte(i), byte(i >> 8)})
				if i%50 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}(w)
	}
	wg.Wait()
	var all []byte
	deadline := time.Now().Add(5 * time.Second)
	for len(all) != writers*per*3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		all = all[:0]
		for _, b := range r.snapshot() {
			all = append(all, b...)
		}
	}
	if len(all) != writers*per*3 {
		t.Fatalf("lost bytes: %d", len(all))
	}
	// each writer's own writes stay in order
	next := make([]int, writers)
	for i := 0; i < len(all); i += 3 {
		w, n := int(all[i]), int(all[i+1])|int(all[i+2])<<8
		if n != next[w] {
			t.Fatalf("writer %d: got %d want %d", w, n, next[w])
		}
		next[w]++
	}
}

func TestCoalesceErrorAndCloseUnblocks(t *testing.T) {
	r := newRecConn()
	r.fail = errors.New("broken pipe")
	c := newCoalesceConn(r, time.Millisecond)
	c.Write([]byte("x"))
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		err := c.err
		c.mu.Unlock()
		if err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("flush error not recorded")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := c.Write([]byte("y")); err == nil {
		t.Fatal("write error not reported")
	}

	// A flush stuck on a dead peer must not hang Close.
	r2 := newRecConn()
	r2.block = make(chan struct{})
	c2 := NewCoalesceConn(r2)
	go c2.Write(bytes.Repeat([]byte{1}, coalesceMax)) // blocks in the underlying Write
	time.Sleep(10 * time.Millisecond)
	done := make(chan struct{})
	go func() { c2.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung behind a blocked write")
	}
	if _, err := c2.Write([]byte("z")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

// --- stream shaping ---

func shapePipe() (*ShapeConn, *ShapeConn, net.Conn, net.Conn) {
	a, b := net.Pipe()
	return NewShapeConn(a, true), NewShapeConn(b, false), a, b
}

func TestShapeRoundTrip(t *testing.T) {
	for trial := 0; trial < 50; trial++ {
		cl, sv, _, _ := shapePipe()
		var want bytes.Buffer
		var chunks [][]byte
		for i := 0; i < 8; i++ {
			n := rand.IntN(4000)
			if i == 1 {
				n = 70000 // larger than one shaped frame
			}
			b := make([]byte, n)
			for j := range b {
				b[j] = byte(rand.Uint32())
			}
			chunks = append(chunks, b)
			want.Write(b)
		}
		go func() {
			for _, b := range chunks {
				cl.Write(b)
			}
			cl.Close()
		}()
		var got bytes.Buffer
		buf := make([]byte, 1+rand.IntN(5000)) // odd read sizes
		for {
			n, err := sv.Read(buf)
			got.Write(buf[:n])
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatalf("trial %d: %d bytes, want %d", trial, got.Len(), want.Len())
		}
	}
}

// wireOf returns what one side puts on the wire for the given writes.
func wireOf(t *testing.T, client bool, writes ...[]byte) [][]byte {
	r := newRecConn()
	c := NewShapeConn(r, client)
	for _, w := range writes {
		c.Write(w)
	}
	return r.snapshot()
}

func TestShapePaddingPolicy(t *testing.T) {
	ch := make([]byte, 1800) // an inner ClientHello
	for i := 0; i < 200; i++ {
		srv := wireOf(t, false, make([]byte, 3000), make([]byte, 900), make([]byte, 500), []byte("raw"))
		if l := len(srv[0]); l < 8000 || l > 64000+4 {
			t.Fatalf("server's first answer not shaped like a response: %d bytes", l)
		}
		if l := len(srv[1]); l < 904 || l > 904+1200 {
			t.Fatalf("server write 2: %d", l)
		}
		if string(srv[3]) != "raw" {
			t.Fatalf("writes after the shaped ones must be raw: %q", srv[3])
		}
		cli := wireOf(t, true, ch, make([]byte, 100))
		if l := len(cli[0]); l < 1804 || l > 1804+1200 {
			t.Fatalf("client first write: %d", l)
		}
		if l := len(cli[1]); l < 104 || l > 3200+4 {
			t.Fatalf("client second write: %d", l)
		}
		if binary.BigEndian.Uint16(cli[0][:2]) != 1800 {
			t.Fatal("bad length field")
		}
	}
}

func TestShapeEOFSemantics(t *testing.T) {
	c := NewShapeConn(rwNop{bytes.NewReader(nil)}, false)
	if _, err := c.Read(make([]byte, 10)); err != io.EOF {
		t.Fatalf("EOF at a frame boundary: %v", err)
	}
	for name, wire := range map[string][]byte{
		"truncated data":    {0, 10, 0, 0, 'a', 'b'},
		"truncated padding": {0, 2, 0, 9, 'a', 'b', 0, 0},
		"truncated header":  {0, 2, 0, 0, 'a', 'b', 0},
	} {
		b, err := io.ReadAll(NewShapeConn(rwNop{bytes.NewReader(wire)}, false))
		if string(b) != "ab" || err != io.ErrUnexpectedEOF {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
	if err := NewShapeConn(rwNop{}, true).CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite on a stream that cannot half-close: %v", err)
	}
}

func FuzzShapeReader(f *testing.F) {
	f.Add([]byte{0, 3, 0, 2, 'a', 'b', 'c', 0, 0, 'x', 'y'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, wire []byte) {
		c := NewShapeConn(rwNop{bytes.NewReader(wire)}, false)
		buf := make([]byte, 512)
		total := 0
		for i := 0; i < 10000; i++ {
			n, err := c.Read(buf)
			total += n
			if err != nil {
				break
			}
		}
		if total > len(wire) {
			t.Fatalf("read %d bytes from %d", total, len(wire))
		}
	})
}

type rwNop struct{ io.Reader }

func (rwNop) Write(b []byte) (int, error) { return len(b), nil }
func (rwNop) Close() error                { return nil }

// stutterReader interrupts its data with a timeout after every k bytes.
type stutterReader struct {
	rwNop
	data    []byte
	k, left int
}

func (s *stutterReader) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	if s.left == 0 {
		s.left = s.k
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(p[:min(len(p), s.left)], s.data)
	s.data = s.data[n:]
	s.left -= n
	return n, nil
}

// A read deadline that expires inside a frame (header, data or padding) must
// not lose the position in the stream.
func TestShapeReadResumesAfterTimeout(t *testing.T) {
	writes := [][]byte{[]byte("first"), []byte("second"), []byte("third"), []byte("raw bytes")}
	wire := bytes.Join(wireOf(t, true, writes...), nil)
	want := bytes.Join(writes, nil)
	for _, k := range []int{1, 3, 7, 100, 5000} {
		r := NewShapeConn(&stutterReader{data: wire, k: k}, false)
		var got []byte
		var err error
		buf := make([]byte, 64)
		for err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			var n int
			n, err = r.Read(buf)
			got = append(got, buf[:n]...)
		}
		if err != io.EOF || !bytes.Equal(got, want) {
			t.Errorf("timeout every %d bytes: got %q, %v", k, got, err)
		}
	}
}
