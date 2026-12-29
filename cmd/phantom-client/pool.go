// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package main

import (
	"errors"
	"io"
	"sync"
	"time"
)

// errPoolUnavailable is returned when the pool has no healthy session and a
// fresh dial also failed.
var errPoolUnavailable = errors.New("session pool: no healthy session available")

// errPoolClosed is returned once Close has been called.
var errPoolClosed = errors.New("session pool: closed")

// pooledSession is the minimal behaviour the pool needs from an underlying
// transport session (smux over TLS/WS, or a QUIC connection). Both the
// smux-backed and QUIC-backed implementations live in main.go.
type pooledSession interface {
	// Reserve counts one more stream, before it is opened, so that callers who
	// arrive together do not all choose a session with room for one. It
	// reports false, and counts nothing, if the session is full; with force
	// it always succeeds.
	Reserve(force bool) bool
	// OpenStream opens a reserved stream as a duplex byte pipe. The
	// reservation ends when that fails or when the stream is closed.
	OpenStream() (io.ReadWriteCloser, error)
	// Healthy reports whether the session is still usable.
	Healthy() bool
	// NumStreams returns the number of open and reserved streams, used to
	// decide when on-demand growth is warranted.
	NumStreams() int
	// Full reports whether the session cannot carry another stream now.
	Full() bool
	// Close tears the session down.
	Close() error
}

// dialFn establishes one new underlying session. It is always called WITHOUT
// the pool lock held, so a slow TLS/QUIC handshake never blocks other
// goroutines acquiring an already-established session (this is the #5 fix).
type dialFn func() (pooledSession, error)

// sessionPool keeps up to maxSize underlying sessions to the server and hands
// out streams across them.
//
// Growth is on demand, never eager: the pool starts empty and opens its first
// session on the first request. A second (and further, up to maxSize) session
// is opened only when every existing healthy session is already carrying at
// least growthThreshold concurrent streams — so a pool configured with
// maxSize=4 still presents just one connection until real load justifies more,
// avoiding a burst of simultaneous handshakes at startup.
//
// When maxSize == 1 the pool degenerates to exactly the original
// single-session behaviour: one connection, reused, re-dialled on death.
//
// The exception is a transport that limits the streams of a connection (QUIC).
// When every session is full, one more is opened whatever maxSize says, up to
// maxExtraSessions: the alternative is that requests fail. The extra ones get
// new streams only while the others are full, so they soon fall idle.
type sessionPool struct {
	mu       sync.Mutex
	sessions []pooledSession
	rr       int // round-robin cursor
	closed   bool

	maxSize         int
	growthThreshold int
	dial            dialFn

	// dialing guards against multiple goroutines dialling concurrently when
	// they all observe "needs growth" at once. Only one new dial is in
	// flight at a time; others reuse whatever is currently available.
	dialing bool
	// attempt is the dial in flight. Callers that find the pool EMPTY wait
	// for it instead of starting their own. Previously "empty" bypassed the
	// dialing guard, so N concurrent requests at startup or after a
	// disconnect fired N simultaneous TLS handshakes (a loud fingerprint,
	// wasted RTTs) and appended all N sessions — ignoring maxSize entirely.
	attempt *dialAttempt

	// idleTimeout closes sessions that have carried no streams for this
	// long (0 = keep sessions forever and re-dial an empty pool, the
	// pre-2.0 always-on behaviour). idleSince records when each session
	// was first seen idle since its last use: handing out a stream clears
	// it, so streams that come and go between two checks count as use.
	idleTimeout time.Duration
	idleSince   map[pooledSession]time.Time
}

// withIdleTimeout enables closing idle sessions; it returns p for chaining.
func (p *sessionPool) withIdleTimeout(d time.Duration) *sessionPool {
	p.mu.Lock()
	p.idleTimeout = d
	p.mu.Unlock()
	return p
}

// dialAttempt is one dial, shared by everyone who waits for it. They share its
// failure as well: when each waiter dialled again in turn, a request to an
// unreachable server failed only after four timeouts, 40 s.
type dialAttempt struct {
	done chan struct{} // closed when the dial is over
	err  error         // valid once done is closed
}

// maxExtraSessions is how many sessions beyond maxSize full ones may cause.
const maxExtraSessions = 15

// newSessionPool builds a pool. maxSize < 1 is clamped to 1. growthThreshold
// is the per-session concurrent-stream count above which the pool will
// consider opening another session (ignored when maxSize == 1).
func newSessionPool(maxSize, growthThreshold int, dial dialFn) *sessionPool {
	if maxSize < 1 {
		maxSize = 1
	}
	if growthThreshold < 1 {
		growthThreshold = 1
	}
	return &sessionPool{
		maxSize:         maxSize,
		growthThreshold: growthThreshold,
		dial:            dial,
	}
}

// pruneLocked drops dead sessions. Caller holds p.mu.
func (p *sessionPool) pruneLocked() {
	live := p.sessions[:0]
	for _, s := range p.sessions {
		if s.Healthy() {
			live = append(live, s)
		} else {
			s.Close()
		}
	}
	p.sessions = live
	if len(p.sessions) == 0 {
		p.rr = 0
	} else if p.rr >= len(p.sessions) {
		p.rr = 0
	}
}

// pickLocked reserves a stream on the next session, or returns nil if the pool
// is empty: one of the first maxSize round-robin, an extra one if those are
// full. If all are full it takes one all the same, where the stream has to
// wait. Caller holds p.mu.
func (p *sessionPool) pickLocked() pooledSession {
	if len(p.sessions) == 0 {
		return nil
	}
	n := min(len(p.sessions), p.maxSize)
	at := p.rr % n
	found := false
	for i := range p.sessions {
		k := i
		if i < n {
			k = (p.rr + i) % n
		}
		if p.sessions[k].Reserve(false) {
			at, found = k, true
			break
		}
	}
	p.rr++
	s := p.sessions[at]
	if !found {
		s.Reserve(true)
	}
	delete(p.idleSince, s)
	return s
}

// allFullLocked reports whether no session can take a stream and another may
// be opened. Caller holds p.mu.
func (p *sessionPool) allFullLocked() bool {
	for _, s := range p.sessions {
		if !s.Full() {
			return false
		}
	}
	return len(p.sessions) < p.maxSize+maxExtraSessions
}

// minLoadLocked reports the smallest NumStreams across healthy sessions.
// Caller holds p.mu. Returns 0 when there are no sessions.
func (p *sessionPool) minLoadLocked() int {
	if len(p.sessions) == 0 {
		return 0
	}
	min := -1
	for _, s := range p.sessions {
		n := s.NumStreams()
		if min < 0 || n < min {
			min = n
		}
	}
	if min < 0 {
		return 0
	}
	return min
}

// OpenStream acquires a stream from the pool, dialling a new session if needed.
// The dial happens with the lock released.
func (p *sessionPool) OpenStream() (io.ReadWriteCloser, error) {
	var lastErr error
	for failures := 0; failures < 4; {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, errPoolClosed
		}
		p.pruneLocked()

		none := p.allFullLocked() // also if the pool is empty
		if none && p.dialing {
			// Someone is already establishing the session needed: wait
			// for it rather than piling on another handshake.
			a := p.attempt
			p.mu.Unlock()
			<-a.done
			if a.err != nil {
				return nil, a.err
			}
			continue
		}

		needDial := none ||
			(len(p.sessions) < p.maxSize &&
				p.minLoadLocked() >= p.growthThreshold &&
				!p.dialing)

		if !needDial {
			s := p.pickLocked()
			p.mu.Unlock()
			stream, err := s.OpenStream()
			if err != nil {
				lastErr = err
				failures++
				continue
			}
			return stream, nil
		}

		sess, err := p.dialLocked()
		if err != nil {
			lastErr = err
			// Dial failed. Fall back to any usable session.
			p.mu.Lock()
			p.pruneLocked()
			s := p.pickLocked()
			p.mu.Unlock()
			if s != nil {
				if stream, oerr := s.OpenStream(); oerr == nil {
					return stream, nil
				}
			}
			return nil, err
		}

		sess.Reserve(true)
		stream, oerr := sess.OpenStream()
		if oerr != nil {
			lastErr = oerr
			failures++
			continue
		}
		return stream, nil
	}

	p.mu.Lock()
	p.pruneLocked()
	s := p.pickLocked()
	p.mu.Unlock()
	if s != nil {
		return s.OpenStream()
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errPoolUnavailable
}

// dialLocked is entered with p.mu held and returns with it released. It marks
// a dial in flight, performs it unlocked, publishes the result, and wakes any
// waiters.
func (p *sessionPool) dialLocked() (pooledSession, error) {
	p.dialing = true
	a := &dialAttempt{done: make(chan struct{})}
	p.attempt = a
	p.mu.Unlock()

	sess, err := p.dial()

	p.mu.Lock()
	p.dialing = false
	p.attempt = nil
	if err == nil {
		switch {
		case p.closed: // Close ran while we were dialling
			err = errPoolClosed
		case len(p.sessions) >= p.maxSize+maxExtraSessions: // defensive
			err = errPoolUnavailable
		default:
			p.sessions = append(p.sessions, sess)
		}
		if err != nil {
			defer sess.Close()
			sess = nil
		}
	}
	p.mu.Unlock()
	a.err = err
	close(a.done)
	return sess, err
}

// keepAlive runs in the background, periodically pruning dead sessions and
// ensuring at least one session exists so the first request after an idle gap
// doesn't pay the full reconnect latency. It never grows the pool beyond one
// session on its own — growth past one is strictly load-driven via OpenStream.
func (p *sessionPool) keepAlive(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			p.mu.Lock()
			p.pruneLocked()
			if p.idleTimeout > 0 {
				p.closeIdleLocked(time.Now())
				p.mu.Unlock()
				continue
			}
			// Always-on mode: keep one session up even with no traffic.
			if len(p.sessions) == 0 && !p.dialing && !p.closed {
				_, _ = p.dialLocked()
			} else {
				p.mu.Unlock()
			}
		}
	}
}

// closeIdleLocked closes sessions that have had no streams for idleTimeout.
// A closed session is simply re-dialled by the next OpenStream. Caller holds
// p.mu.
func (p *sessionPool) closeIdleLocked(now time.Time) {
	if p.idleSince == nil {
		p.idleSince = make(map[pooledSession]time.Time)
	}
	keep := p.sessions[:0]
	for _, s := range p.sessions {
		if s.NumStreams() > 0 {
			delete(p.idleSince, s)
			keep = append(keep, s)
			continue
		}
		since, seen := p.idleSince[s]
		if !seen {
			p.idleSince[s] = now
			keep = append(keep, s)
			continue
		}
		if now.Sub(since) >= p.idleTimeout {
			delete(p.idleSince, s)
			s.Close()
			continue
		}
		keep = append(keep, s)
	}
	p.sessions = keep
	if p.rr >= len(p.sessions) {
		p.rr = 0
	}
	// Forget sessions that pruneLocked already removed.
	for s := range p.idleSince {
		found := false
		for _, live := range p.sessions {
			if live == s {
				found = true
				break
			}
		}
		if !found {
			delete(p.idleSince, s)
		}
	}
}

// Close tears down every session in the pool, including one still being
// dialled. The pool cannot be used afterwards.
func (p *sessionPool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, s := range p.sessions {
		s.Close()
	}
	p.sessions = nil
}
