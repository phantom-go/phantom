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
	"encoding/binary"
	"net"
	"sync/atomic"
)

// MuxPadConn carries an smux session and can add padding to it.
//
// Trojan clients that multiplex with smux (trojan-go, sing-box, mihomo) know
// nothing of stream shaping, but every smux implementation silently drops
// data for a stream that does not exist: a stream can be closed while data
// for it is under way. Padding is therefore sent as data for stream 0, a
// number neither side ever uses.
type MuxPadConn struct {
	net.Conn
	version byte
	pending atomic.Int64
}

// NewMuxPadConn wraps c for a session of the given smux version.
func NewMuxPadConn(c net.Conn, version byte) *MuxPadConn {
	return &MuxPadConn{Conn: c, version: version}
}

const (
	smuxPSH    = 2
	smuxHeader = 8 // version | command | length (2, LE) | stream (4, LE)
)

var zeroPadding [maxShapeChunk]byte

// pad sends n bytes of padding together with the session's next frame.
func (c *MuxPadConn) pad(n int) {
	if n > 0 {
		c.pending.Add(int64(n))
	}
}

// Write receives exactly one frame per call: smux writes them one by one from
// a single goroutine.
func (c *MuxPadConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil || c.pending.Load() == 0 {
		return n, err
	}
	for pad := c.pending.Swap(0); pad > 0; {
		k := min(pad, maxShapeChunk)
		h := [smuxHeader]byte{0: c.version, 1: smuxPSH}
		binary.LittleEndian.PutUint16(h[2:], uint16(k))
		if _, err := c.Conn.Write(h[:]); err != nil {
			return n, err
		}
		if _, err := c.Conn.Write(zeroPadding[:k]); err != nil {
			return n, err
		}
		pad -= k
	}
	return n, nil
}

// PadStream wraps st, a stream of the session on c, so that its first writes
// are padded like the server's side of a shaped stream (ShapeConn).
func (c *MuxPadConn) PadStream(st net.Conn) net.Conn { return &padStream{Conn: st, sess: c} }

type padStream struct {
	net.Conn
	sess   *MuxPadConn
	writes int
}

func (s *padStream) Write(b []byte) (int, error) {
	if s.writes < ShapedWrites && len(b) > 0 {
		s.sess.pad(ServerPadding(s.writes, len(b)))
		s.writes++
	}
	return s.Conn.Write(b)
}

func (s *padStream) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errCloseWriteUnsupported
}
