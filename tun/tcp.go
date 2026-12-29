// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package tun

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// tcpBuffer is how much a connection holds in each direction between the app
	// and the tunnel, up to twice that if it helps. There is no delay on the way
	// that would need more; the buffer for the way to the server is the client's.
	tcpBuffer = 64 << 10
	// maxHandshakes is how many connections may be in the making. What comes
	// beyond is dropped, and the app's system tries again a second later.
	maxHandshakes = 256
	// timeWait and finWait are how long a connection is remembered after its end.
	// Nothing can be late on the way inside a device.
	timeWait = time.Second
	finWait  = 10 * time.Second
	// pausedAfter is how long an app must have taken nothing for its connection
	// to count as paused.
	pausedAfter = 5 * time.Second
)

// appConn is a connection of an app.
type appConn struct {
	*gonet.TCPConn
	t      *Tunnel
	ep     tcpip.Endpoint
	cancel context.CancelFunc // ends the relay
	ended  bool               // to make room for another one; with t.mu
	last   atomic.Int64       // time of the last read or write (UnixNano)
	// since is when the write in progress began, 0 if there is none: what is
	// written to an app that does not read waits.
	since atomic.Int64
}

func (c *appConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	c.last.Store(time.Now().UnixNano())
	return n, err
}

func (c *appConn) Write(b []byte) (int, error) {
	now := time.Now().UnixNano()
	c.last.Store(now)
	c.since.Store(now)
	c.t.watch.start(c.t.endPaused)
	n, err := c.TCPConn.Write(b)
	c.since.Store(0)
	return n, err
}

// abort ends the connection with a reset, which tells the app that it has failed.
// It may have to wait for the interface.
func (c *appConn) abort() {
	c.cancel()
	c.ep.Abort()
}

// acceptTCP handles the first packet of a connection, in a goroutine of its own.
func (t *Tunnel) acceptTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	port := id.LocalPort
	host, ok := t.target(addrOf(id.LocalAddress))
	if port == 53 {
		ok = true
	}
	if !ok || !t.begin() {
		r.Complete(true)
		return
	}
	defer t.work.Done()
	if !t.takeSlot() {
		r.Complete(true)
		return
	}
	defer func() { <-t.slots }()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	r.Complete(err != nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	c := &appConn{TCPConn: gonet.NewTCPConn(&wq, ep), t: t, ep: ep, cancel: cancel}
	c.last.Store(time.Now().UnixNano())
	t.mu.Lock()
	t.conns[c] = struct{}{}
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.conns, c)
		t.mu.Unlock()
		// A deadline that has not passed would keep a timer in memory until it
		// does.
		c.SetDeadline(time.Time{})
		c.Close()
	}()
	if port == 53 {
		t.names.serveTCP(c)
	} else if t.dialer.Relay(ctx, c, hostPort(host, port)) != nil {
		c.abort()
	}
}

// begin counts something that Close waits for; it fails after Close.
func (t *Tunnel) begin() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.work.Add(1)
	return true
}

// takeSlot waits for room for one more connection, for which it ends the one that
// has been silent for longest. It fails after Close.
func (t *Tunnel) takeSlot() bool {
	for ended := false; ; {
		select {
		case t.slots <- struct{}{}:
			return true
		default:
		}
		if !ended {
			ended = t.endOldest()
		}
		select {
		case t.slots <- struct{}{}:
			return true
		case <-t.ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond): // for one that can be ended
		}
	}
}

// endOldest ends the connection that has been silent for longest. It reports
// false if there is none, because all are only being made or are ending.
func (t *Tunnel) endOldest() bool {
	t.mu.Lock()
	var oldest *appConn
	for c := range t.conns {
		if !c.ended && (oldest == nil || c.last.Load() < oldest.last.Load()) {
			oldest = c
		}
	}
	if oldest != nil {
		oldest.ended = true
	}
	t.mu.Unlock()
	if oldest == nil {
		return false
	}
	oldest.abort()
	return true
}

// endPaused ends paused connections beyond MaxPaused, those paused first. It
// reports whether others may become paused without any new write.
func (t *Tunnel) endPaused() (again bool) {
	before := time.Now().Add(-pausedAfter).UnixNano()
	type pause struct {
		c     *appConn
		since int64
	}
	var paused []pause
	t.mu.Lock()
	for c := range t.conns {
		switch since := c.since.Load(); {
		case since == 0 || c.ended:
		case since > before:
			again = true
		default:
			paused = append(paused, pause{c, since})
		}
	}
	slices.SortFunc(paused, func(a, b pause) int { return cmp.Compare(a.since, b.since) })
	paused = paused[:max(len(paused)-t.cfg.MaxPaused, 0)]
	for _, p := range paused {
		p.c.ended = true
	}
	t.mu.Unlock()
	for _, p := range paused {
		p.c.abort()
	}
	return again
}

// watch calls a function pausedAfter after something has happened. Nothing wakes
// the device while nothing happens, whatever is paused.
type watch struct {
	set   atomic.Bool
	mu    sync.Mutex
	timer *time.Timer
	over  bool
}

func (w *watch) start(f func() (again bool)) {
	if w.set.Load() {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.over || !w.set.CompareAndSwap(false, true) {
		return
	}
	w.timer = time.AfterFunc(pausedAfter, func() {
		w.set.Store(false)
		if f() {
			w.start(f)
		}
	})
}

// stop keeps f from being called again, and from staying in memory.
func (w *watch) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.over = true
	if w.timer != nil {
		w.timer.Stop()
	}
}
