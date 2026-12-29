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
	"bytes"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/phantom-go/phantom/internal/transport"
)

const (
	// stallTime is how long after its last read an app is taken to have left a
	// stream alone.
	stallTime = time.Second
	// maxAhead is about how much of a stream is read before the app asks for it.
	maxAhead = 64 << 10
)

// h3Stream is a stream on a quicSession. It keeps account of the reservation,
// which ends once, on Close, and reads ahead of the app, for two reasons.
//
// Deadlines: the http3 package does not survive one that passes. Before the
// server's answer it gives up the stream; inside the header of a frame it loses
// its place, and data with it. An app may go on after a timeout, so the deadline
// must not reach the stream below: a goroutine reads that, and only the app's
// wait for it ends. If direct is set, a timeout is the end of the stream anyway,
// and the app reads from below by itself once the server has answered.
//
// Unread data: what an app leaves counts towards the flow control window of the
// whole QUIC connection, which in quic-go starts at 1.5 times a stream's, so two
// paused downloads can stop everything else. (A larger window would show in the
// handshake, where every value is quic-go's default so that Phantom does not
// stand out.) But an app that reads nothing may just have nothing to read.
// Therefore a stream is read ahead from stallTime after the app's last read on.
// Mostly nothing comes, or a little, which then no longer occupies the window. If
// maxAhead bytes come, the stream counts as stalled, and the connection as full,
// until the app reads again.
type h3Stream struct {
	*transport.H3ClientStream
	sess *quicSession
	once sync.Once

	mu       sync.Mutex
	came     sync.Cond    // with mu: what a Read that waits for readAhead looks at
	direct   bool         // see above
	helping  bool         // readAhead is at work; no deadline is set below then
	ahead    bytes.Buffer // what it has read and the app has not
	err      error        // the end of the stream below, after that
	deadline time.Time    // for the app's reads
	reading  bool         // the app is in Read
	alone    bool         // the app has not read for stallTime
	stalled  bool
	closed   bool
	timer    *time.Timer // calls leftAlone
}

func newH3Stream(st *transport.H3ClientStream, sess *quicSession) *h3Stream {
	s := &h3Stream{H3ClientStream: st, sess: sess}
	s.came.L = &s.mu
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer = time.AfterFunc(stallTime, s.leftAlone)
	s.helpLocked()
	return s
}

// readDirectly says that no read deadline of st passes, or that it ends st.
func readDirectly(st stream) {
	if s, ok := st.(*h3Stream); ok {
		s.mu.Lock()
		s.direct = true
		s.mu.Unlock()
	}
}

// Read is for one goroutine at a time.
func (s *h3Stream) Read(b []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer.Stop()
	s.reading, s.alone = true, false
	for s.ahead.Len() == 0 && s.err == nil && !s.closed && !s.late() && (s.helping || !s.direct) {
		s.helpLocked()
		if s.deadline.IsZero() {
			s.came.Wait()
			continue
		}
		t := time.AfterFunc(time.Until(s.deadline), s.wake)
		s.came.Wait()
		t.Stop()
	}
	switch {
	case s.closed:
		err = net.ErrClosed
	case s.late():
		err = os.ErrDeadlineExceeded
	case s.ahead.Len() > 0:
		n, _ = s.ahead.Read(b)
		s.setStalled(false)
		if s.direct && s.ahead.Len() == 0 {
			s.ahead = bytes.Buffer{} // no longer needed, mostly
		} else if !s.direct && s.ahead.Len() < maxAhead/2 {
			s.helpLocked()
		}
	case s.err != nil:
		err = s.err
	default:
		s.mu.Unlock()
		n, err = s.read(b)
		s.mu.Lock()
		s.err = err // also a timeout: nobody may read below after it
	}
	s.reading = false
	if !s.closed {
		s.timer.Reset(stallTime)
	}
	return n, err
}

// late reports whether the app's deadline has passed. Caller holds s.mu.
func (s *h3Stream) late() bool { return !s.deadline.IsZero() && !time.Now().Before(s.deadline) }

func (s *h3Stream) wake() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.came.Broadcast()
}

func (s *h3Stream) read(b []byte) (int, error) {
	n, err := s.H3ClientStream.Read(b)
	if errors.Is(err, transport.ErrStreamRejected) {
		s.sess.client.noteRefused(s.sess.life)
		err = ErrRefused
	}
	return n, err
}

// leftAlone runs stallTime after the app's last read.
func (s *h3Stream) leftAlone() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reading || s.closed {
		return
	}
	s.alone = true
	s.setStalled(s.ahead.Len() >= maxAhead)
	s.helpLocked()
}

// helpLocked starts readAhead if there is something to do for it. Caller holds
// s.mu.
func (s *h3Stream) helpLocked() {
	if s.helping || s.closed || s.err != nil || s.ahead.Len() >= maxAhead {
		return
	}
	s.helping = true
	if s.direct {
		_ = s.H3ClientStream.SetReadDeadline(time.Time{})
	}
	go s.readAhead()
}

// readAhead reads until maxAhead bytes are ahead or the app can go on alone.
func (s *h3Stream) readAhead() {
	b := make([]byte, 4<<10)
	for more := true; more; {
		n, err := s.read(b)
		s.mu.Lock()
		s.err = err
		if !s.closed {
			s.ahead.Write(b[:n])
		}
		more = err == nil && !s.closed && s.ahead.Len() < maxAhead && !(s.direct && s.reading)
		if !more {
			s.helping = false
			if s.direct {
				_ = s.H3ClientStream.SetReadDeadline(s.deadline)
			}
			s.setStalled(s.alone && !s.closed && s.ahead.Len() >= maxAhead)
		}
		s.came.Broadcast()
		s.mu.Unlock()
	}
}

// setStalled is called with s.mu held.
func (s *h3Stream) setStalled(v bool) {
	if v != s.stalled {
		s.stalled = v
		if v {
			s.sess.stalled.Add(1)
		} else {
			s.sess.stalled.Add(-1)
		}
	}
}

func (s *h3Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = t
	if s.direct && !s.helping {
		return s.H3ClientStream.SetReadDeadline(t)
	}
	s.came.Broadcast()
	return nil
}

func (s *h3Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *h3Stream) Close() error {
	s.once.Do(func() {
		s.sess.streams.Add(-1)
		s.mu.Lock()
		s.closed = true
		s.timer.Stop()
		s.setStalled(false)
		s.ahead = bytes.Buffer{}
		s.came.Broadcast()
		s.mu.Unlock()
	})
	return s.H3ClientStream.Close()
}
