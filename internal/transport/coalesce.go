// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package transport

import (
	"net"
	"sync"
	"time"
)

const (
	// coalesceDelay is how long small writes wait for company. Frames a
	// multiplexer writes back to back (a stream's SYN, its request, its
	// first data, window updates) arrive well within it.
	coalesceDelay = 300 * time.Microsecond
	// coalesceMax is one full TLS record: a buffer is flushed as soon as
	// it is full, and a write at least this large bypasses the buffer.
	coalesceMax = 16 << 10
	// coalesceKeep is the largest buffer kept between bursts, so idle
	// sessions hold little memory.
	coalesceKeep = 4 << 10
)

// CoalesceConn merges writes made in quick succession into one write to the
// underlying connection.
//
// An smux session writes every frame separately, and over TLS every write
// becomes its own record: a session start, a stream opening, a window update
// each showed up as a small record of a fixed size (25 or 33 bytes, or the
// 98-byte session start), an easy fingerprint. Coalesced, they leave in one
// record of varying size. Writes return once buffered. When buffered data
// and a new write together reach coalesceMax, the buffer is topped up to
// exactly coalesceMax (one full TLS record) and flushed synchronously, which
// preserves backpressure; the rest of a large write goes out directly, so
// bulk data is copied at most once per record and never waits. An smux
// window update is sent at once, with anything buffered: the peer may be
// waiting for it to send more, and on a fast, short path even a 300 µs
// delay cut a single stream's throughput by 13%. Buffered data that has not
// been flushed when Close is called is dropped (the connection is going
// away).
type CoalesceConn struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	timer  *time.Timer // reused; armed while buf holds data
	armed  bool
	delay  time.Duration
	err    error
	closed bool
}

// NewCoalesceConn wraps c.
func NewCoalesceConn(c net.Conn) *CoalesceConn { return newCoalesceConn(c, coalesceDelay) }

func newCoalesceConn(c net.Conn, delay time.Duration) *CoalesceConn {
	return &CoalesceConn{Conn: c, delay: delay}
}

func (c *CoalesceConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if c.closed {
		return 0, net.ErrClosed
	}
	n := len(b)
	written := 0
	if len(c.buf) > 0 && len(c.buf)+len(b) >= coalesceMax {
		k := coalesceMax - len(c.buf)
		c.buf = append(c.buf, b[:k]...)
		b = b[k:]
		c.disarmLocked()
		if !c.flushLocked(true) {
			return 0, c.err
		}
		written = k
	}
	if len(b) >= coalesceMax {
		// Bulk data: no copy, no delay.
		nw, err := c.Conn.Write(b)
		if err != nil {
			c.err = err
			return written + nw, err
		}
		return n, nil
	}
	if len(b) > 0 {
		c.buf = append(c.buf, b...)
		if isWindowUpdate(b) {
			c.disarmLocked()
			if !c.flushLocked(false) {
				return 0, c.err
			}
			return n, nil
		}
		c.armLocked()
	}
	return n, nil
}

// isWindowUpdate reports whether b is one smux version 2 UPD frame
// (header: version 2, command 4, length 8 little-endian; then 8 bytes),
// which smux writes on its own.
func isWindowUpdate(b []byte) bool {
	return len(b) == 16 && b[0] == 2 && b[1] == 4 && b[2] == 8 && b[3] == 0
}

func (c *CoalesceConn) armLocked() {
	if c.armed {
		return
	}
	c.armed = true
	if c.timer == nil {
		c.timer = time.AfterFunc(c.delay, c.flushTimer)
	} else {
		c.timer.Reset(c.delay)
	}
}

func (c *CoalesceConn) disarmLocked() {
	if c.armed {
		c.armed = false
		c.timer.Stop()
	}
}

// flushTimer runs when the delay has passed. A run that lost the race with
// a flush (the timer had already fired) finds the timer disarmed, or
// flushes newer data a little early: harmless either way.
func (c *CoalesceConn) flushTimer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.armed || c.closed {
		return
	}
	c.armed = false
	c.flushLocked(false)
}

// flushLocked writes the buffer out. keep retains a large buffer for the
// next record (bulk transfer); otherwise only a small one is kept, so idle
// sessions hold little memory.
func (c *CoalesceConn) flushLocked(keep bool) bool {
	if len(c.buf) > 0 && c.err == nil {
		if _, err := c.Conn.Write(c.buf); err != nil {
			c.err = err
		}
	}
	if keep || cap(c.buf) <= coalesceKeep {
		c.buf = c.buf[:0]
	} else {
		c.buf = nil
	}
	return c.err == nil
}

// Close aborts any blocked underlying write first (crypto/tls Close acquires
// its own write lock to send closeNotify, so SetWriteDeadline is needed to
// break a flush stuck on a dead TLS peer), closes the connection, and drops
// anything still buffered.
func (c *CoalesceConn) Close() error {
	_ = c.Conn.SetWriteDeadline(time.Unix(1, 0))
	err := c.Conn.Close()
	c.mu.Lock()
	c.closed = true
	c.disarmLocked()
	c.buf = nil
	c.mu.Unlock()
	return err
}
