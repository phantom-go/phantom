// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// ── Fakes ───────────────────────────────────────────────────────────────────

// fakeStream is a trivial io.ReadWriteCloser that reports its closure back to
// the parent session so live-stream accounting can be asserted.
type fakeStream struct {
	parent *fakeSession
	once   sync.Once
}

func (s *fakeStream) Read(p []byte) (int, error)       { return 0, io.EOF }
func (s *fakeStream) Write(p []byte) (int, error)      { return len(p), nil }
func (s *fakeStream) SetReadDeadline(time.Time) error  { return nil }
func (s *fakeStream) SetWriteDeadline(time.Time) error { return nil }
func (s *fakeStream) Close() error {
	s.once.Do(func() { s.parent.live.Add(-1) })
	return nil
}

// fakeSession is an in-process session. It needs no network, so the
// pool can be exercised under -race without real TLS/QUIC. healthy is toggled
// to simulate a dropped connection; openErr forces OpenStream failures.
type fakeSession struct {
	id      int
	live    atomic.Int64 // currently-open streams
	opened  atomic.Int64 // cumulative streams opened (for assertions)
	healthy atomic.Bool
	openErr atomic.Bool
	closed  atomic.Bool
	limit   int64 // streams, 0 = none
	silent  atomic.Bool
	remote  net.Addr
}

func newFakeSession(id int) *fakeSession {
	s := &fakeSession{id: id}
	s.healthy.Store(true)
	return s
}

func (s *fakeSession) OpenStream(context.Context) (stream, error) {
	if s.silent.Load() {
		s.live.Add(-1)
		return nil, errSilent
	}
	if s.openErr.Load() || !s.healthy.Load() {
		s.live.Add(-1)
		return nil, errors.New("fake session: open failed")
	}
	s.opened.Add(1)
	return &fakeStream{parent: s}, nil
}
func (s *fakeSession) Remote() net.Addr { return s.remote }
func (s *fakeSession) Healthy() bool    { return s.healthy.Load() && !s.closed.Load() }
func (s *fakeSession) NumStreams() int  { return int(s.live.Load()) }
func (s *fakeSession) Full() bool       { return s.limit > 0 && s.live.Load() >= s.limit }
func (s *fakeSession) Reserve(force bool) bool {
	if !force && s.Full() {
		return false
	}
	s.live.Add(1)
	return true
}
func (s *fakeSession) Close() error { s.closed.Store(true); return nil }

// dialerFactory returns a dial function that hands out fresh fakeSessions and records
// how many dials happened. An optional delay simulates a slow handshake so the
// "dial happens with the lock released" property can be probed.
func dialerFactory(delay time.Duration) (func(ctx, life context.Context) (session, error), *atomic.Int64, *[]*fakeSession, *sync.Mutex) {
	var dials atomic.Int64
	var mu sync.Mutex
	var created []*fakeSession
	fn := func(_, _ context.Context) (session, error) {
		n := int(dials.Add(1))
		if delay > 0 {
			time.Sleep(delay)
		}
		s := newFakeSession(n)
		mu.Lock()
		created = append(created, s)
		mu.Unlock()
		return s, nil
	}
	return fn, &dials, &created, &mu
}

// ── Tests ─────────────────────────────────────────────────────────────────

// TestPoolSingleSessionReuse: with maxSize=1 the pool must open exactly one
// session and reuse it for every stream — the original single-session
// behaviour, zero extra connections.
func TestPoolSingleSessionReuse(t *testing.T) {
	dial, dials, _, _ := dialerFactory(0)
	p := newPool(1, 1, 16, time.Minute, dial)
	defer p.Close()

	for i := 0; i < 50; i++ {
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		st.Close()
	}
	if got := dials.Load(); got != 1 {
		t.Errorf("expected exactly 1 dial for maxSize=1, got %d", got)
	}
}

// TestPoolNoGrowthBelowThreshold: with maxSize>1 but streams always closed
// promptly (load stays under threshold), the pool should still only ever need
// one session.
func TestPoolNoGrowthBelowThreshold(t *testing.T) {
	dial, dials, _, _ := dialerFactory(0)
	p := newPool(4, 4, 8, time.Minute, dial)
	defer p.Close()

	for i := 0; i < 100; i++ {
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		st.Close() // load returns to 0 between opens
	}
	if got := dials.Load(); got != 1 {
		t.Errorf("expected no growth under threshold, got %d dials", got)
	}
}

// TestPoolGrowsUnderLoad: holding many streams open simultaneously should push
// per-session load over the threshold and trigger growth, but never beyond
// maxSize.
func TestPoolGrowsUnderLoad(t *testing.T) {
	const maxSize, threshold = 3, 5
	dial, dials, _, _ := dialerFactory(0)
	p := newPool(maxSize, maxSize, threshold, time.Minute, dial)
	defer p.Close()

	var held []io.ReadWriteCloser
	for i := 0; i < threshold*maxSize+10; i++ {
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		held = append(held, st)      // keep open to build up load
		time.Sleep(time.Millisecond) // the pool grows in the background
	}
	got := dials.Load()
	if got < 2 {
		t.Errorf("expected pool to grow past 1 under sustained load, got %d dials", got)
	}
	if got > maxSize {
		t.Errorf("pool exceeded maxSize: %d dials > %d", got, maxSize)
	}
	for _, st := range held {
		st.Close()
	}
}

// TestPoolPrunesDeadSession: a session that goes unhealthy must be dropped and
// replaced on the next OpenStream rather than handed out.
func TestPoolPrunesDeadSession(t *testing.T) {
	dial, dials, created, mu := dialerFactory(0)
	p := newPool(2, 2, 16, time.Minute, dial)
	defer p.Close()

	// Force the first session to exist.
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("initial OpenStream: %v", err)
	}
	st.Close()
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dials.Load())
	}

	// Kill it.
	mu.Lock()
	(*created)[0].healthy.Store(false)
	mu.Unlock()

	// Next open must prune the dead one and dial a replacement.
	st2, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream after death: %v", err)
	}
	st2.Close()
	if dials.Load() != 2 {
		t.Errorf("expected a replacement dial, got %d total", dials.Load())
	}
}

// TestPoolConcurrentOpenClose hammers the pool from many goroutines. Run with
// -race to surface data races in pickLocked/pruneLocked/dialing handling.
func TestPoolConcurrentOpenClose(t *testing.T) {
	dial, _, _, _ := dialerFactory(0)
	p := newPool(4, 4, 8, time.Minute, dial)
	defer p.Close()

	const workers, perWorker = 32, 200
	var wg sync.WaitGroup
	wg.Add(workers)
	var failures atomic.Int64
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				st, err := p.OpenStream(context.Background())
				if err != nil {
					failures.Add(1)
					continue
				}
				// Hold briefly to create overlapping load.
				time.Sleep(time.Microsecond)
				st.Close()
			}
		}()
	}
	wg.Wait()
	if f := failures.Load(); f != 0 {
		t.Errorf("had %d OpenStream failures under concurrency (expected 0 with healthy fakes)", f)
	}
}

// TestPoolSlowDialDoesNotSerialize verifies the #5 fix: a slow handshake must
// not block other goroutines that could use an already-established session.
// Once one session exists, a flood of concurrent opens should be served by it
// quickly even while a second (slow) dial may be in flight.
func TestPoolSlowDialDoesNotSerialize(t *testing.T) {
	dial, _, _, _ := dialerFactory(100 * time.Millisecond)
	p := newPool(4, 4, 1, time.Minute, dial) // threshold=1 makes growth eager
	defer p.Close()

	// Prime one session (pays one slow dial).
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("prime: %v", err)
	}
	// keep it open so load>=threshold and growth is considered
	defer st.Close()

	// Now fire many opens concurrently. Even though a second dial may be
	// in flight (slow), the existing session should serve these without
	// every caller paying the 100ms.
	start := time.Now()
	var wg sync.WaitGroup
	const n = 50
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			s, err := p.OpenStream(context.Background())
			if err == nil {
				s.Close()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	// If opens were serialized behind dials, this would be many * 100ms.
	// Allow generous headroom for CI but catch gross serialization.
	if elapsed > 2*time.Second {
		t.Errorf("concurrent opens appear serialized behind slow dials: took %v", elapsed)
	}
}

// TestPoolCloseIsIdempotentEnough ensures Close tears down sessions and a
// subsequent OpenStream simply redials rather than panicking.
func TestPoolCloseReleasesSessions(t *testing.T) {
	dial, _, created, mu := dialerFactory(0)
	p := newPool(2, 2, 16, time.Minute, dial)

	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	st.Close()

	p.Close()

	mu.Lock()
	for _, s := range *created {
		if !s.closed.Load() {
			t.Errorf("session %d was not closed by pool.Close()", s.id)
		}
	}
	mu.Unlock()
}

// TestPoolColdStartDialsOnce: a burst of concurrent opens against an empty
// pool must trigger exactly one handshake, not one per caller.
func TestPoolColdStartDialsOnce(t *testing.T) {
	dial, dials, _, _ := dialerFactory(50 * time.Millisecond)
	p := newPool(1, 1, 16, time.Minute, dial)
	defer p.Close()

	var wg sync.WaitGroup
	const n = 64
	wg.Add(n)
	var failures atomic.Int64
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			st, err := p.OpenStream(context.Background())
			if err != nil {
				failures.Add(1)
				return
			}
			st.Close()
		}()
	}
	wg.Wait()
	if got := dials.Load(); got != 1 {
		t.Errorf("cold start: expected 1 dial, got %d", got)
	}
	if f := failures.Load(); f != 0 {
		t.Errorf("cold start: %d OpenStream failures", f)
	}
}

// Idle sessions are closed after idleTimeout and transparently re-dialled.
func TestPoolClosesIdleSessions(t *testing.T) {
	dial, dials, _, _ := dialerFactory(0)
	p := newPool(1, 1, 16, 50*time.Millisecond, dial)
	defer p.Close()
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	p.mu.Lock()
	p.closeIdleLocked(time.Now()) // first sighting: marks idle
	p.closeIdleLocked(time.Now().Add(time.Second))
	n := len(p.sessions)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("idle session not closed: %d left", n)
	}
	if st, err := p.OpenStream(context.Background()); err != nil {
		t.Fatalf("re-dial after idle close: %v", err)
	} else {
		st.Close()
	}
	if dials.Load() != 2 {
		t.Fatalf("expected a fresh dial after idle close, got %d dials", dials.Load())
	}
}

// A session that is carrying a stream is never closed as idle.
func TestPoolKeepsBusySessions(t *testing.T) {
	dial, _, _, _ := dialerFactory(0)
	p := newPool(1, 1, 16, time.Millisecond, dial)
	defer p.Close()
	st, _ := p.OpenStream(context.Background())
	defer st.Close()
	p.mu.Lock()
	p.closeIdleLocked(time.Now())
	p.closeIdleLocked(time.Now().Add(time.Hour))
	n := len(p.sessions)
	p.mu.Unlock()
	if n != 1 {
		t.Fatal("busy session was closed")
	}
}

// Streams that open and close between two maintenance checks are use too: the
// idle time counts from the last stream, not from the first quiet check.
func TestPoolShortStreamsKeepSessionAlive(t *testing.T) {
	const idle = 5 * time.Minute
	dial, dials, _, _ := dialerFactory(0)
	p := newPool(1, 1, 16, idle, dial)
	defer p.Close()
	check := func(at time.Time) int {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closeIdleLocked(at)
		return len(p.sessions)
	}
	now := time.Now()
	for i := 0; i < 40; i++ { // ten minutes of short streams
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		now = now.Add(15 * time.Second)
		check(now)
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("session in regular use was closed as idle: %d dials", n)
	}
	if check(now.Add(idle)) != 0 {
		t.Fatal("session not closed after a full idle period")
	}
}

// A session whose handshake finishes although Close has cancelled it does not
// outlive the pool, and a closed pool dials no more.
func TestPoolCloseDuringDial(t *testing.T) {
	started := make(chan struct{})
	sess := newFakeSession(1)
	var dials atomic.Int64
	p := newPool(1, 1, 16, time.Minute, func(ctx, _ context.Context) (session, error) {
		dials.Add(1)
		close(started)
		<-ctx.Done()
		return sess, nil
	})
	errs := make(chan error, 2)
	open := func() { _, err := p.OpenStream(context.Background()); errs <- err }
	go open()
	<-started
	go open() // waits for the dial in flight, or finds the pool closed
	p.Close()
	if !sess.closed.Load() {
		t.Error("session dialled during Close was left open")
	}
	for i := 0; i < 2; i++ {
		if err := <-errs; !errors.Is(err, ErrClosed) {
			t.Errorf("OpenStream: %v, want ErrClosed", err)
		}
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("%d dials, want 1", n)
	}
}

// A transport that limits the streams of a connection gets more connections
// when all are full, even at maxSize 1, and no session more streams than fit.
func TestPoolOpensMoreWhenFull(t *testing.T) {
	const limit, requests = 90, 500
	var mu sync.Mutex
	var created []*fakeSession
	p := newPool(1, 16, 16, time.Minute, func(_, _ context.Context) (session, error) {
		time.Sleep(20 * time.Millisecond)
		s := newFakeSession(0)
		s.limit = limit
		mu.Lock()
		created = append(created, s)
		mu.Unlock()
		return s, nil
	})
	defer p.Close()
	streams := make(chan io.Closer, requests)
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			st, err := p.OpenStream(context.Background())
			if err != nil {
				t.Error(err)
				return
			}
			streams <- st
		})
	}
	wg.Wait()
	close(streams)
	if want := (requests + limit - 1) / limit; len(created) != want {
		t.Errorf("%d sessions, want %d", len(created), want)
	}
	for i, s := range created {
		if n := s.live.Load(); n > limit {
			t.Errorf("session %d has %d streams, limit %d", i, n, limit)
		}
	}
	for st := range streams {
		st.Close()
	}

	// With room again, only the first session gets new streams, so that the
	// extra ones fall idle and are closed.
	before := created[0].opened.Load()
	for range 50 {
		st, err := p.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
	}
	if n := created[0].opened.Load() - before; n != 50 {
		t.Errorf("the first session got %d of 50 new streams", n)
	}
	p.idleTimeout = time.Minute
	p.mu.Lock()
	p.closeIdleLocked(time.Now())
	p.closeIdleLocked(time.Now().Add(2 * time.Minute))
	left := len(p.sessions)
	p.mu.Unlock()
	if left != 0 {
		t.Errorf("%d idle sessions left", left)
	}
}

// Even full sessions have an upper limit; beyond it a stream waits for a place.
func TestPoolExtraSessionLimit(t *testing.T) {
	const most = 5
	var dials atomic.Int64
	p := newPool(2, most, 16, time.Minute, func(_, _ context.Context) (session, error) {
		dials.Add(1)
		s := newFakeSession(0)
		s.limit = 1
		return s, nil
	})
	defer p.Close()
	for range 3 * most {
		if _, err := p.OpenStream(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := dials.Load(); n != most {
		t.Errorf("%d sessions, want %d", n, most)
	}
}

// A reservation ends with the stream, also with one that could not be opened.
func TestPoolReservationsEnd(t *testing.T) {
	s := newFakeSession(1)
	p := newPool(1, 1, 16, time.Minute, func(_, _ context.Context) (session, error) { return s, nil })
	defer p.Close()
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	s.openErr.Store(true)
	if _, err := p.OpenStream(context.Background()); err == nil {
		t.Fatal("opened a stream on a session that refuses")
	}
	if n := s.NumStreams(); n != 0 {
		t.Errorf("%d streams left", n)
	}
}

// A request that waits for a dial does not use what came of it if that is out of
// use again by the time the request goes on. (PH-066)
func TestPoolWaiterSkipsRetiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old, next := newFakeSession(1), newFakeSession(2)
		old.live.Store(1) // the stream of another request keeps it open
		p := newPool(1, 1, 8, time.Minute, func(context.Context, context.Context) (session, error) { return next, nil })
		defer p.Close()
		a := &dialAttempt{done: make(chan struct{})}
		p.attempt = a
		got := make(chan error, 1)
		go func() { _, err := p.OpenStream(context.Background()); got <- err }()
		synctest.Wait()
		p.mu.Lock()
		a.sess, p.attempt = old, nil
		p.sessions = append(p.sessions, old)
		p.replaceLocked(old, moveTime)
		close(a.done)
		p.mu.Unlock()
		if err := <-got; err != nil {
			t.Fatal(err)
		}
		if old.opened.Load() != 0 || next.opened.Load() != 1 {
			t.Errorf("%d streams on the old connection, %d on the new one", old.opened.Load(), next.opened.Load())
		}
	})
}

// Many requests at once do not dial a server that hangs up more often than one
// does. (PH-066)
func TestPoolManyRequestsFewDials(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int64
		p := newPool(1, 1, 16, time.Minute, func(context.Context, context.Context) (session, error) {
			dials.Add(1)
			time.Sleep(100 * time.Millisecond)
			s := newFakeSession(1)
			s.healthy.Store(false)
			return s, nil
		})
		defer p.Close()
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				if _, err := p.OpenStream(context.Background()); err == nil {
					t.Error("no error")
				}
			})
		}
		wg.Wait()
		if n := dials.Load(); n > maxOpenFailures {
			t.Errorf("%d connections, want at most %d", n, maxOpenFailures)
		}
	})
}
