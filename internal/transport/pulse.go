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
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const smuxNOP = 3

// PulseConn lets the two ends of an smux session find out whether the other one
// is still there.
//
// smux's own way is that both send a frame without content (NOP) every 10 s, and
// give up a peer that has sent nothing for 30 s. That wakes the radio of a phone
// again and again, and a frame from the server wakes the whole device, just to
// say that all is well. Here the client alone decides when it wants to know: a NOP
// that comes unasked is answered with one, and the server never asks.
//
// Peers that send one every 10 s and expect the same get along with this: a
// server's are unasked and answered, and so are a client's.
type PulseConn struct {
	net.Conn // its Write must be safe for concurrent use, one frame per call
	version  byte

	unanswered atomic.Int32 // NOPs sent here that no NOP has come for
	reading    atomic.Bool
	reads      atomic.Uint64
	heard      atomic.Int64 // when something last came, by the wall clock (UnixNano)

	mu        sync.Mutex
	news      chan struct{} // closed with the next read, nil if nobody waits
	replyOnce sync.Once
	replyCh   chan struct{}
	closeOnce sync.Once
	done      chan struct{}

	// Of the frame that is being read. Only smux's one reader uses them.
	header [smuxHeader]byte
	have   int // bytes of header
	skip   int // bytes of its content still to come
}

// NewPulseConn wraps c for a session of the given smux version. smux must read
// from it and have no keep-alive of its own.
func NewPulseConn(c net.Conn, version byte) *PulseConn {
	p := &PulseConn{
		Conn:    c,
		version: version,
		replyCh: make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	p.heard.Store(time.Now().UnixNano())
	return p
}

func (p *PulseConn) Close() error {
	p.closeOnce.Do(func() { close(p.done) })
	return p.Conn.Close()
}

func (p *PulseConn) Read(b []byte) (int, error) {
	p.reading.Store(true)
	n, err := p.Conn.Read(b)
	p.reading.Store(false)
	if n > 0 {
		p.heard.Store(time.Now().UnixNano())
		p.reads.Add(1)
		p.mu.Lock()
		if p.news != nil {
			close(p.news)
			p.news = nil
		}
		p.mu.Unlock()
		p.follow(b[:n])
	}
	return n, err
}

// follow keeps track of where frames begin, and answers.
func (p *PulseConn) follow(b []byte) {
	for len(b) > 0 {
		if p.skip > 0 {
			k := min(p.skip, len(b))
			p.skip -= k
			b = b[k:]
			continue
		}
		k := copy(p.header[p.have:], b)
		p.have += k
		b = b[k:]
		if p.have < smuxHeader {
			return
		}
		p.have = 0
		p.skip = int(binary.LittleEndian.Uint16(p.header[2:]))
		if p.header[1] != smuxNOP {
			continue
		}
		consumed := false
		for cur := p.unanswered.Load(); cur > 0; cur = p.unanswered.Load() {
			if p.unanswered.CompareAndSwap(cur, cur-1) {
				consumed = true
				break
			}
		}
		if consumed {
			continue
		}
		// One dedicated responder goroutine (started lazily) avoids per-frame
		// goroutine bursts under a NOP flood while never blocking the reader.
		p.replyOnce.Do(func() {
			go func() {
				for {
					select {
					case <-p.replyCh:
						_, _ = p.Conn.Write(p.nop())
					case <-p.done:
						return
					}
				}
			}()
		})
		select {
		case p.replyCh <- struct{}{}:
		default:
		}
	}
}

func (p *PulseConn) nop() []byte {
	return []byte{0: p.version, 1: smuxNOP, smuxHeader - 1: 0}
}

// Ask asks the peer for an answer. What is written at the same time leaves in the
// same TLS record.
func (p *PulseConn) Ask() error {
	p.unanswered.Add(1)
	_, err := p.Conn.Write(p.nop())
	if err != nil {
		for cur := p.unanswered.Load(); cur > 0; cur = p.unanswered.Load() {
			if p.unanswered.CompareAndSwap(cur, cur-1) {
				break
			}
		}
	}
	return err
}

// Silence returns for how long nothing has come, including the time for which the
// device was asleep. While smux reads nothing, because its buffer is full, that
// says nothing about the peer, and Silence returns 0.
func (p *PulseConn) Silence() time.Duration {
	if !p.reading.Load() {
		return 0
	}
	return max(time.Duration(time.Now().UnixNano()-p.heard.Load()), 0)
}

// Reads returns how many times something has come, and whether anything can come
// now.
func (p *PulseConn) Reads() (n uint64, reading bool) { return p.reads.Load(), p.reading.Load() }

// News returns a channel that is closed when something comes the next time.
func (p *PulseConn) News() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.news == nil {
		p.news = make(chan struct{})
	}
	return p.news
}

// ListenTCP is net.Listen without TCP's keep-alive, which Go would otherwise have
// the system send after every 15 s of silence: it would wake phones as well, and
// web servers do not send any.
func ListenTCP(addr string) (net.Listener, error) {
	return (&net.ListenConfig{KeepAlive: -1}).Listen(context.Background(), "tcp", addr)
}
