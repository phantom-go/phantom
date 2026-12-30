// Package relay implements the bidirectional byte pump shared by the server
// (tunnel <-> target) and the client (SOCKS conn <-> tunnel stream).
//
// Compared with two bare io.Copy calls it adds:
//
//   - Pooled 32 KiB buffers. io.Copy allocates a fresh 32 KiB buffer per call
//     whenever neither side implements ReaderFrom/WriterTo in a useful way
//     (true for every tunnel wrapper in this project), i.e. 64 KiB of garbage
//     per proxied connection. Under load that is the dominant allocation.
//   - A shared idle timeout. The previous server code set an ABSOLUTE 5-minute
//     deadline, which killed every long download / video stream / SSH session
//     at exactly 5 minutes even while data was flowing. Here activity in
//     either direction extends the deadlines of BOTH ends, so they only fire
//     after the whole connection has been silent for the idle window — which
//     also reaps half-dead peers that never send FIN.
//   - Correct teardown: a clean EOF half-closes the peer (CloseWrite) so the
//     opposite direction can drain; any hard error aborts both directions
//     immediately instead of leaving one goroutine parked until the timeout.
package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// BufferSize matches smux's maximum frame payload and two TLS records.
const BufferSize = 32 * 1024

// smallBufferSize is what every direction starts with. Most proxied
// connections spend most of their life idle (keep-alive HTTP, push channels,
// chat apps), and a 32 KiB buffer per direction held for the whole lifetime
// of each one dominated server memory. A direction is promoted to a full
// BufferSize buffer the first time a read fills the small one, i.e. as soon
// as it carries bulk data, so throughput is unaffected.
const smallBufferSize = 2 * 1024

// DefaultIdleTimeout is how long a relayed connection may be completely silent
// (no bytes in either direction) before it is torn down.
const DefaultIdleTimeout = 5 * time.Minute

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, BufferSize)
		return &b
	},
}

var smallPool = sync.Pool{
	New: func() any {
		b := make([]byte, smallBufferSize)
		return &b
	},
}

// GetBuffer borrows a BufferSize scratch buffer. Return it with PutBuffer.
func GetBuffer() *[]byte { return bufPool.Get().(*[]byte) }

// PutBuffer returns a buffer obtained from GetBuffer.
func PutBuffer(b *[]byte) { bufPool.Put(b) }

type deadliner interface{ SetDeadline(time.Time) error }
type readDeadliner interface{ SetReadDeadline(time.Time) error }
type writeDeadliner interface{ SetWriteDeadline(time.Time) error }
type closeWriter interface{ CloseWrite() error }

// pipeState is shared by the two directions of one pipe.
//
// The deadlines of both ends always lie at least idle ahead of the last
// activity in EITHER direction, so none fires on a connection in use. That
// matters because an expired deadline is not always a harmless interruption:
// it closes a WebSocket, and it ends an HTTP/2 stream even when nothing is
// being read or written. When each direction only extended its own deadlines,
// a transfer that was silent the other way for longer than idle was cut, or
// left the relay spinning on a reader that could only report a timeout.
type pipeState struct {
	idle    time.Duration
	ends    [2]io.ReadWriter
	start   time.Time    // base of the (monotonic) times below
	last    atomic.Int64 // last activity
	until   atomic.Int64 // current deadline of both ends
	stopped atomic.Bool  // set when the pipe is being torn down
}

// active records activity and moves the deadlines to 1.5 x idle from now once
// less than idle is left of them: at most one update per idle/2.
func (s *pipeState) active() {
	if s.idle <= 0 {
		return
	}
	now := time.Now()
	at := int64(now.Sub(s.start))
	s.last.Store(at)
	until := s.until.Load()
	if until-at >= int64(s.idle) {
		return
	}
	d := s.idle + s.idle/2
	if !s.until.CompareAndSwap(until, at+int64(d)) {
		return // the other direction is doing it
	}
	s.setDeadlines(now.Add(d))
	if s.stopped.Load() { // meanwhile: what stop has set must not be undone
		s.setDeadlines(now)
	}
}

func (s *pipeState) setDeadlines(t time.Time) {
	for _, e := range s.ends {
		if c, ok := e.(deadliner); ok {
			_ = c.SetDeadline(t)
		}
	}
}

// stop ends both directions, whatever they are waiting for.
func (s *pipeState) stop() {
	s.stopped.Store(true)
	s.setDeadlines(time.Now())
}

func (s *pipeState) idleFor() time.Duration {
	return time.Since(s.start) - time.Duration(s.last.Load())
}

// Pipe copies a->b and b->a concurrently until both directions finish or ctx
// ends, and returns the byte counts. idle <= 0 disables the idle timeout;
// otherwise a pipe silent in both directions ends after idle to 1.5 x idle. Pipe
// does not close a or b; the caller owns their lifetimes.
func Pipe(ctx context.Context, a, b io.ReadWriter, idle time.Duration) (aToB, bToA int64) {
	st := &pipeState{idle: idle, ends: [2]io.ReadWriter{a, b}, start: time.Now()}
	st.active()
	defer context.AfterFunc(ctx, st.stop)()

	done := make(chan int64, 1)
	go func() { done <- pump(b, a, st) }()
	bToA = pump(a, b, st)
	aToB = <-done
	return aToB, bToA
}

// pump copies src -> dst. On exit it signals the opposite direction.
func pump(dst io.Writer, src io.Reader, st *pipeState) int64 {
	small := smallPool.Get().(*[]byte)
	var big *[]byte
	buf := *small
	held := false // by a writer that failed
	defer func() {
		if held {
			return
		}
		if big != nil {
			PutBuffer(big)
		} else {
			smallPool.Put(small)
		}
	}()

	var total int64
	retried := false
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			retried = false
			st.active()
			if st.stopped.Load() {
				// The other direction aborted; active may just have
				// overwritten the deadline meant to stop us.
				break
			}
			nw, werr := writeFull(dst, buf[:n])
			total += int64(nw)
			if werr != nil {
				// A stream of smux may still read the buffer after a timeout.
				// In the pool it would go to another connection, maybe of
				// another user, whose data would then be sent on this one.
				held = true
				break
			}
			if big == nil && n == len(buf) {
				// Bulk transfer: switch to the full-size buffer.
				big = GetBuffer()
				buf = *big
				smallPool.Put(small)
			}
		}
		// A reader may return data together with an error: the data has been
		// delivered above, the error still counts.
		if rerr == nil {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			// Clean end of this direction: propagate a half-close so the peer
			// sees EOF and the opposite direction can drain naturally.
			if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
				return total
			}
			break
		}
		if isTimeout(rerr) && !retried && !st.stopped.Load() && st.idleFor() < st.idle {
			// The other direction became active just as the deadline fired.
			// Refresh deadlines explicitly before retrying so we cannot
			// race ahead of the other goroutine's SetDeadline call.
			st.setDeadlines(time.Now().Add(st.idle))
			retried = true
			continue
		}
		break
	}

	// Hard error, idle expiry, or no half-close support: stop both sides.
	abort(dst, src, st)
	return total
}

func abort(dst io.Writer, src io.Reader, st *pipeState) {
	st.stopped.Store(true)
	now := time.Now()
	if d, ok := dst.(readDeadliner); ok {
		_ = d.SetReadDeadline(now)
	}
	if d, ok := src.(writeDeadliner); ok {
		_ = d.SetWriteDeadline(now)
	}
}

func writeFull(w io.Writer, p []byte) (int, error) {
	total := 0
	for total < len(p) {
		n, err := w.Write(p[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
