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
	"slices"
	"sync"
	"time"
)

// stream is a stream on a session.
type stream interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// session is what the pool needs from a connection to the server: smux over
// TLS or WebSocket, or HTTP/3.
type session interface {
	// Reserve counts one more stream, before it is opened, so that callers who
	// arrive together do not all choose a session with room for one. It
	// reports false, and counts nothing, if the session is full; with force
	// it always succeeds. The pool calls it with its lock held.
	Reserve(force bool) bool
	// OpenStream opens a reserved stream; ctx interrupts it. The reservation
	// ends when that fails or when the stream is closed. It fails with
	// errSilent if the session may have died without anyone noticing.
	OpenStream(ctx context.Context) (stream, error)
	// Healthy reports whether the session is still usable.
	Healthy() bool
	// NumStreams returns the number of open and reserved streams.
	NumStreams() int
	// Full reports whether the session cannot carry another stream now.
	Full() bool
	// Remote returns the server's address.
	Remote() net.Addr
	// Close ends the session, whatever goes through it.
	Close() error
}

const (
	// drainTime is how long the streams of a failed connection may still
	// deliver what they received before it failed.
	drainTime = 5 * time.Second
	// checkInterval is how often idle and ended sessions are looked for.
	checkInterval = 15 * time.Second
	// maxOpenFailures is how many sessions may fail one request.
	maxOpenFailures = 4
	// moveTime is how long the streams of a connection from another network may
	// go on beside its successor.
	moveTime = 30 * time.Second
)

// pool keeps up to maxSize sessions and hands out streams on them.
//
// It grows on demand: the first session is opened by the first request, another
// one, up to size, when every session carries at least growthThreshold streams.
// With size 1 there is a single connection, which is replaced when it ends.
//
// More are opened, up to maxSize, only for a transport that limits what a
// connection carries (QUIC, in streams and in data not yet read), and only when
// every session is full: the alternative is that requests fail. These extra ones
// get new streams only while the others are full, so they soon fall idle.
type pool struct {
	// dial makes a session. ctx ends that; what happens to the session afterwards
	// matters as long as life lasts.
	dial            func(ctx, life context.Context) (session, error)
	size, maxSize   int
	growthThreshold int
	// idleTimeout closes sessions that have carried no streams for this long.
	// 0 keeps them for ever and one session up at all times.
	idleTimeout time.Duration

	work sync.WaitGroup // dials in flight and sessions being closed

	mu     sync.Mutex
	closed bool
	// life lasts until the next reset or Close, which end it with the lock
	// held. Everything belongs to the life in which it began: a dial, a session
	// or a stream that is ready only after its end is of no use to anyone.
	life     context.Context
	endLife  context.CancelFunc
	sessions []session
	rr       int // round-robin cursor
	attempt  *dialAttempt
	timer    *time.Timer // runs check; nil while there is nothing to check
	// idleSince records when each session was first seen idle since its last
	// use: handing out a stream clears it, so streams that come and go between
	// two checks count as use.
	idleSince map[session]time.Time
	routes    map[session]route // from where each was made
	connects  uint64
	lastErr   error // of the last dial
}

// dialAttempt is one dial, shared by everyone who waits for it: N requests at
// startup cause one handshake, not N, and share its failure. (When each waiter
// dialled again in turn, a request to an unreachable server failed only after
// four timeouts.)
type dialAttempt struct {
	done   chan struct{} // closed when the dial is over; then sess and err are valid
	sess   session
	err    error
	cancel context.CancelFunc
	from   route // where the device was when it began
}

func newPool(size, maxSize, growthThreshold int, idleTimeout time.Duration, dial func(ctx, life context.Context) (session, error)) *pool {
	p := &pool{
		dial:            dial,
		size:            size,
		maxSize:         maxSize,
		growthThreshold: growthThreshold,
		idleTimeout:     idleTimeout,
		idleSince:       make(map[session]time.Time),
		routes:          make(map[session]route),
	}
	p.life, p.endLife = context.WithCancel(context.Background())
	p.mu.Lock()
	p.scheduleLocked()
	p.mu.Unlock()
	return p
}

// OpenStream opens a stream on one of the sessions, connecting to the server if
// necessary. ctx ends that for the caller, but not the connection attempt, which
// others may be waiting for.
func (p *pool) OpenStream(ctx context.Context) (stream, error) {
	for failures := 0; ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, ErrClosed
		}
		life := p.life
		p.pruneLocked()
		var s session
		if !p.allFullLocked() {
			if len(p.sessions) < p.size && p.minLoadLocked() >= p.growthThreshold {
				p.dialLocked() // for later requests; this one need not wait
			}
			s = p.pickLocked()
			p.mu.Unlock()
		} else {
			a := p.dialLocked()
			p.mu.Unlock()
			select {
			case <-a.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			p.mu.Lock()
			switch {
			case life.Err() != nil: // a belongs to the past
			case a.err == errMoved:
			case a.err != nil:
				// The sessions that were full may have room by now, or make
				// some while the stream waits: only without any is the failed
				// dial the end of it.
				p.pruneLocked()
				if len(p.sessions) == 0 {
					p.mu.Unlock()
					return nil, a.err
				}
				s = p.pickLocked()
			case a.sess.Healthy() && !slices.Contains(p.sessions, a.sess):
				// Out of use already, because the device has moved. One that has
				// ended is used all the same, and so counts as a failure: nothing
				// else limits how often a server that hangs up is dialled.
			case a.sess.Reserve(false):
				s = a.sess
				delete(p.idleSince, s)
			}
			p.mu.Unlock()
			if s == nil {
				continue // others were quicker and have filled it, or see above
			}
		}
		st, err := s.OpenStream(ctx)
		switch {
		case life.Err() != nil:
			if err == nil {
				st.Close()
			}
		case err == nil:
			return st, nil
		case err == errSilent:
			p.replace(s)
		case errors.Is(err, ErrRefused):
			return nil, err
		default:
			if failures++; failures == maxOpenFailures || ctx.Err() != nil {
				return nil, err
			}
		}
	}
}

// during calls f unless life is over; reset and Close wait for f.
func (p *pool) during(life context.Context, f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if life.Err() == nil {
		f()
	}
}

// dialLocked returns the dial in flight, starting one if there is none. It
// runs without the lock, so that a slow handshake holds up nobody who can use
// a session that exists. Caller holds p.mu.
func (p *pool) dialLocked() *dialAttempt {
	if p.attempt != nil {
		return p.attempt
	}
	life := p.life
	ctx, cancel := context.WithCancel(life)
	a := &dialAttempt{done: make(chan struct{}), cancel: cancel, from: currentRoute()}
	p.attempt = a
	p.work.Go(func() {
		defer cancel()
		sess, err := p.dial(ctx, life)
		p.during(life, func() {
			if p.attempt != a {
				a.err = errMoved
				return
			}
			p.attempt = nil
			p.lastErr = err
			if a.err = err; err == nil {
				a.sess, sess = sess, nil
				p.sessions = append(p.sessions, a.sess)
				p.routes[a.sess] = a.from
				p.connects++
				p.scheduleLocked()
			}
		})
		close(a.done)
		if sess != nil { // too late
			sess.Close()
		}
	})
	return a
}

// errMoved is the end of a dial that the device has left behind in another
// network. Whoever waits for it starts again.
var errMoved = errors.New("the network has changed")

// moved gives up what was begun in another network than the one that now leads to
// the internet. It asks for that with the lock held: an answer from before a reset
// or a dial would be held against connections that are newer than it is.
func (p *pool) moved() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := currentRoute()
	if now == (route{}) {
		return // none at the moment, so there is nothing better
	}
	if a := p.attempt; a != nil && a.from != now {
		p.attempt = nil
		a.cancel()
	}
	for _, s := range slices.Clone(p.sessions) {
		remote := addrOf(s.Remote())
		from := p.routes[s].of(remote)
		if !from.IsValid() || from == now.of(remote) {
			continue
		}
		if ours(from) {
			p.replaceLocked(s, moveTime)
		} else {
			p.replaceLocked(s, 0)
		}
	}
}

// replace takes s, which may be dead, out of use. Its streams stay until they
// end, or until it is certain that s is no longer healthy.
func (p *pool) replace(s session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.replaceLocked(s, -1)
}

// replaceLocked has s get no new streams, and closes it when it has none any
// more, at the latest after limit if that is not negative. Caller holds p.mu.
func (p *pool) replaceLocked(s session, limit time.Duration) {
	i := slices.Index(p.sessions, s)
	if i < 0 {
		return // another request has done it, or the pool has been reset
	}
	p.sessions = slices.Delete(p.sessions, i, i+1)
	p.forgetLocked(s)
	life, end := p.life, time.Now().Add(limit)
	p.work.Go(func() {
		for s.NumStreams() > 0 && s.Healthy() && (limit < 0 || time.Now().Before(end)) {
			select {
			case <-time.After(time.Second):
			case <-life.Done():
				s.Close()
				return
			}
		}
		s.Close()
	})
}

// forgetLocked removes what is noted about s, which is no longer in the pool.
// Caller holds p.mu.
func (p *pool) forgetLocked(s session) {
	delete(p.idleSince, s)
	delete(p.routes, s)
}

// closeLater closes s without holding up the caller: saying goodbye to a server
// that has gone can take seconds. Caller holds p.mu.
func (p *pool) closeLater(s session) { p.work.Go(func() { s.Close() }) }

// pruneLocked drops ended sessions. Caller holds p.mu.
func (p *pool) pruneLocked() {
	live := p.sessions[:0]
	for _, s := range p.sessions {
		if s.Healthy() {
			live = append(live, s)
			continue
		}
		p.forgetLocked(s)
		if s.NumStreams() == 0 {
			p.closeLater(s)
			continue
		}
		life := p.life
		p.work.Go(func() {
			select {
			case <-time.After(drainTime):
			case <-life.Done():
			}
			s.Close()
		})
	}
	clear(p.sessions[len(live):])
	p.sessions = live
}

// pickLocked reserves a stream on the next session: one of the first size
// round-robin, an extra one if those are full. If all are full it takes one all
// the same, where the stream has to wait. There must be a session. Caller holds
// p.mu.
func (p *pool) pickLocked() session {
	n := min(len(p.sessions), p.size)
	at, found := p.rr%n, false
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
	p.rr = (p.rr + 1) % n
	if !found {
		// Distribute forced reservations across all live sessions instead of
		// piling everything onto sessions[0] when p.size == 1.
		best := 0
		bestLoad := p.sessions[0].NumStreams()
		for i := 1; i < len(p.sessions); i++ {
			if load := p.sessions[i].NumStreams(); load < bestLoad {
				best, bestLoad = i, load
			}
		}
		at = best
	}
	s := p.sessions[at]
	if !found {
		s.Reserve(true)
	}
	delete(p.idleSince, s)
	return s
}

// allFullLocked reports whether a stream needs a new session: there is none
// with room, and another may be opened. Caller holds p.mu.
func (p *pool) allFullLocked() bool {
	for _, s := range p.sessions {
		if !s.Full() {
			return false
		}
	}
	return len(p.sessions) < p.maxSize
}

// minLoadLocked returns the smallest number of streams on a session, 0 if there
// is none. Caller holds p.mu.
func (p *pool) minLoadLocked() int {
	least := 0
	for i, s := range p.sessions {
		if n := s.NumStreams(); i == 0 || n < least {
			least = n
		}
	}
	return least
}

// scheduleLocked has check run while there is something to check. Without a
// connection there is not, and nothing wakes the program, or the device it runs
// on. Caller holds p.mu.
func (p *pool) scheduleLocked() {
	if p.timer == nil && !p.closed && (len(p.sessions) > 0 || p.idleTimeout == 0) {
		p.timer = time.AfterFunc(checkInterval, p.check)
	}
}

func (p *pool) check() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.timer = nil
	if p.closed {
		return
	}
	p.pruneLocked()
	if p.idleTimeout > 0 {
		p.closeIdleLocked(time.Now())
	} else if len(p.sessions) == 0 {
		p.dialLocked()
	}
	p.scheduleLocked()
}

// closeIdleLocked closes sessions that have had no streams for idleTimeout.
// Caller holds p.mu.
func (p *pool) closeIdleLocked(now time.Time) {
	keep := p.sessions[:0]
	for _, s := range p.sessions {
		since, seen := p.idleSince[s]
		switch {
		case s.NumStreams() > 0:
			delete(p.idleSince, s)
		case !seen:
			p.idleSince[s] = now
		case now.Sub(since) >= p.idleTimeout:
			p.forgetLocked(s)
			p.closeLater(s)
			continue
		}
		keep = append(keep, s)
	}
	clear(p.sessions[len(keep):])
	p.sessions = keep
}

// reset ends every session and any dial in flight. Requests that wait for the
// dial or for a stream, and later ones, connect anew.
func (p *pool) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.endLocked()
	p.life, p.endLife = context.WithCancel(context.Background())
	p.lastErr = nil
}

// Close ends every session and any dial in flight, and waits until they have
// ended. The pool cannot be used afterwards.
func (p *pool) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.endLocked()
		if p.timer != nil {
			p.timer.Stop()
		}
	}
	p.mu.Unlock()
	p.work.Wait()
}

// endLocked ends the life of all there is. Caller holds p.mu.
func (p *pool) endLocked() {
	p.endLife()
	for _, s := range p.sessions {
		p.closeLater(s)
	}
	p.sessions, p.attempt = nil, nil
	clear(p.idleSince)
	clear(p.routes)
}
