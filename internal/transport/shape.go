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
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// ShapedWrites is the number of writes in each direction of a stream that
// are shaped (protocol 0.4, "Stream shaping").
const ShapedWrites = 3

const maxShapeChunk = 65535

// ShapeConn shapes the start of a proxied TCP stream.
//
// A website's TLS handshake, carried inside the tunnel, has tell-tale sizes:
// a ~1.8 KB ClientHello, a few-KB server flight one round trip later, a
// small Finished — visible from outside as burst sizes even though
// encrypted ("TLS in TLS", the basis of published proxy detectors). The
// first ShapedWrites writes in each direction are therefore framed as
//
//	LEN (2) | PADLEN (2) | data (LEN) | zero padding (PADLEN)
//
// and padded so that the exchange looks like an ordinary request and
// response: the server's first answer is padded to the size of a typical
// web response, the client's follow-ups to the size of typical requests.
// After that the stream carries raw bytes. Receivers accept any padding.
type ShapeConn struct {
	rwc    io.ReadWriteCloser
	client bool

	wmu      sync.Mutex
	writes   int
	writeErr error // a failed frame cannot be restarted on this stream

	// Read progress, complete enough to resume after any error: a read
	// deadline can expire anywhere inside a frame and the relay may go on.
	reads   int
	hdr     [4]byte
	hdrLen  int // header bytes received of the next frame
	dataLen int // data left in the current frame
	padLen  int // padding left in the current frame
}

// NewShapeConn shapes rwc; client selects the client's padding policy.
func NewShapeConn(rwc io.ReadWriteCloser, client bool) *ShapeConn {
	return &ShapeConn{rwc: rwc, client: client}
}

func logUniform(lo, hi float64) int {
	return int(math.Exp(math.Log(lo) + rand.Float64()*(math.Log(hi)-math.Log(lo))))
}

// padding returns the padding for write i (0-based) carrying n bytes.
func (c *ShapeConn) padding(i, n int) int {
	switch {
	case !c.client:
		return ServerPadding(i, n)
	case i == 0: // the request that opens the stream
		return rand.IntN(1201)
	default: // what follows: sized like ordinary requests
		return max(logUniform(350, 3200)-n, 0)
	}
}

// ServerPadding returns the padding for the server's write i (0-based) of a
// stream, carrying n bytes.
func ServerPadding(i, n int) int {
	if i == 0 { // the first answer: sized like a web response
		return max(responseSize()-n, 0)
	}
	return rand.IntN(1201)
}

func responseSize() int { return logUniform(8000, 64000) }

func (c *ShapeConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	written := 0
	for len(b) > 0 && c.writes < ShapedWrites {
		chunk := b[:min(len(b), maxShapeChunk)]
		pad := c.padding(c.writes, len(chunk))
		frame := make([]byte, 4+len(chunk)+pad)
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(chunk)))
		binary.BigEndian.PutUint16(frame[2:4], uint16(pad))
		copy(frame[4:], chunk)
		n, err := c.rwc.Write(frame)
		if n != len(frame) && err == nil {
			err = io.ErrShortWrite
		}
		if err != nil {
			c.writeErr = err
			return written, err
		}
		c.writes++
		written += len(chunk)
		b = b[len(chunk):]
	}
	if len(b) == 0 {
		return written, nil
	}
	n, err := c.rwc.Write(b)
	return written + n, err
}

// Read is not safe for concurrent use (a relay has one reader per side).
func (c *ShapeConn) Read(p []byte) (int, error) {
	for {
		if c.dataLen > 0 {
			if len(p) > c.dataLen {
				p = p[:c.dataLen]
			}
			n, err := c.rwc.Read(p)
			c.dataLen -= n
			if err == io.EOF && (c.dataLen > 0 || c.padLen > 0) {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
		if err := c.SkipPadding(); err != nil {
			return 0, err
		}
		if c.reads >= ShapedWrites {
			return c.rwc.Read(p)
		}
		n, err := io.ReadFull(c.rwc, c.hdr[c.hdrLen:])
		c.hdrLen += n
		if c.hdrLen < len(c.hdr) {
			if err == io.EOF && c.hdrLen > 0 {
				err = io.ErrUnexpectedEOF
			}
			return 0, err // io.EOF only at a frame boundary
		}
		c.hdrLen = 0
		c.reads++
		c.dataLen = int(binary.BigEndian.Uint16(c.hdr[0:2]))
		c.padLen = int(binary.BigEndian.Uint16(c.hdr[2:4]))
	}
}

// AtPadding reports whether padding comes next.
func (c *ShapeConn) AtPadding() bool { return c.dataLen == 0 && c.padLen > 0 }

// SkipPadding reads and discards the padding that comes next, if any. Read does
// so by itself. Like Read, it is not safe for concurrent use.
func (c *ShapeConn) SkipPadding() error {
	if !c.AtPadding() {
		return nil
	}
	n, err := io.CopyN(io.Discard, c.rwc, int64(c.padLen))
	c.padLen -= int(n)
	if c.padLen == 0 {
		return nil
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func (c *ShapeConn) Close() error { return c.rwc.Close() }

// CloseWrite half-closes the stream if the underlying stream can.
func (c *ShapeConn) CloseWrite() error {
	if cw, ok := c.rwc.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *ShapeConn) LocalAddr() net.Addr {
	if a, ok := c.rwc.(interface{ LocalAddr() net.Addr }); ok {
		return a.LocalAddr()
	}
	return nil
}

func (c *ShapeConn) RemoteAddr() net.Addr {
	if a, ok := c.rwc.(interface{ RemoteAddr() net.Addr }); ok {
		return a.RemoteAddr()
	}
	return nil
}

func (c *ShapeConn) SetDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}

func (c *ShapeConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (c *ShapeConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}
