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

// Server side of the sing-mux multiplexing protocol used by sing-box and
// mihomo ("multiplex" / "smux" options) for trojan:// connections.
//
// A client opens a multiplexed connection with a Trojan CONNECT request to
// the pseudo-destination sp.mux.sing-box.arpa:444, followed by:
//
//	version (1) | protocol (1) [| padding enabled (1) [| padding length (2) | padding]]
//
// version 1 carries the padding fields; protocol 0 = smux (v1 framing,
// keep-alive disabled), 1 = yamux (not supported: it would need another
// dependency), 2 = h2mux (HTTP/2 with prior knowledge, one CONNECT request
// per stream). With padding, the first 16 writes in each direction are
// framed as data length (2) | padding length (2) | data | padding.
//
// Every stream starts with flags (2: 1 = UDP, 2 = per-packet addresses) and
// a SOCKS address; the server answers with status 0 before its first data,
// or status 1 + uvarint length + message on failure. This all runs only after
// the Trojan password was verified.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/transport"
)

const (
	singMuxDomain    = "sp.mux.sing-box.arpa"
	singBrutalDomain = "_BrutalBwExchange"

	singProtoSmux  = 0
	singProtoYamux = 1
	singProtoH2    = 2

	singFlagUDP  = 1
	singFlagAddr = 2

	singStatusOK    = 0
	singStatusError = 1

	singPaddedWrites = 16

	// singSessionIdle closes a multiplexed connection that has carried no
	// stream for this long (the client simply opens a new one later); the
	// same idle limit phantom-client applies to its own sessions.
	singSessionIdle = 5 * time.Minute
)

// serveSingMux serves one sing-mux connection.
func serveSingMux(conn net.Conn, u *user) {
	conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	proto, padding, err := readSingMuxRequest(conn)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		log.Debug("sing-mux request", "err", err, "user", u.tag)
		return
	}
	if padding {
		conn = &singPaddingConn{Conn: conn}
	}
	switch proto {
	case singProtoSmux:
		cfg := transport.MuxConfig(1)
		cfg.KeepAliveDisabled = true // sing-mux clients send no keep-alives
		pc := transport.NewMuxPadConn(transport.NewCoalesceConn(conn), 1)
		sess, err := smux.Server(pc, cfg)
		if err != nil {
			return
		}
		defer sess.Close()
		go closeIdleSmux(sess, singSessionIdle, nil)
		serveSmuxStreams(sess, u, func(st *smux.Stream, u *user, release func()) {
			handleSingStream(&trojanMuxStream{st}, u, release, pc.PadStream)
		})
	case singProtoH2:
		// Like smux, HTTP/2 writes small control frames of fixed sizes.
		serveSingH2(transport.NewCoalesceConn(conn), u)
	case singProtoYamux:
		warnClientMux("sing-box/mihomo multiplex with yamux (use smux or h2mux)")
	default:
		log.Debug("sing-mux: unknown protocol", "protocol", proto, "user", u.tag)
	}
}

func readSingMuxRequest(r io.Reader) (proto byte, padding bool, err error) {
	var b [2]byte
	if _, err = io.ReadFull(r, b[:]); err != nil {
		return 0, false, err
	}
	version, proto := b[0], b[1]
	switch version {
	case 0:
		return proto, false, nil
	case 1:
		if _, err = io.ReadFull(r, b[:1]); err != nil {
			return 0, false, err
		}
		if b[0] == 0 {
			return proto, false, nil
		}
		if _, err = io.ReadFull(r, b[:2]); err != nil {
			return 0, false, err
		}
		_, err = io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint16(b[:])))
		return proto, true, err
	default:
		return 0, false, errors.New("sing-mux: unsupported version")
	}
}

// closeIdleSmux closes sess once it has had no stream for idle, and if silence is
// given, has heard nothing from its client either.
func closeIdleSmux(sess *smux.Session, idle time.Duration, silence func() time.Duration) {
	t := time.NewTicker(idle / 5)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-sess.CloseChan():
			return
		case now := <-t.C:
			if sess.NumStreams() > 0 {
				last = now
			} else if now.Sub(last) >= idle && (silence == nil || silence() >= idle) {
				sess.Close()
				return
			}
		}
	}
}

// serveSingH2 serves h2mux: HTTP/2 with prior knowledge, one request per
// stream (the client sends CONNECT; any method is accepted, as sing-box
// does). It uses the standard library's HTTP/2 server.
func serveSingH2(conn net.Conn, u *user) {
	ln := newOneConnListener(conn)
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true) // prior knowledge only: no HTTP/1
	local, remote := conn.LocalAddr(), conn.RemoteAddr()
	srv := &http.Server{
		Protocols:      &protocols,
		IdleTimeout:    singSessionIdle,
		MaxHeaderBytes: 16 << 10,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          1024,
			MaxReceiveBufferPerConnection: 4 << 20, // as the smux session buffer
			MaxReceiveBufferPerStream:     1 << 20,
		},
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				ln.Close()
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if u.revoked() {
				conn.Close()
				return
			}
			st := &h2StreamConn{body: r.Body, w: w, rc: http.NewResponseController(w), local: local, remote: remote}
			t := time.AfterFunc(h2HeaderDelay, st.sendHeader)
			defer t.Stop()
			handleSingStream(st, u, func() {}, st.padFirst)
		}),
	}
	_ = srv.Serve(ln)
	// Serve returns when the connection has closed (ConnState), or right
	// away if it never started; make sure it is gone either way.
	conn.Close()
}

// oneConnListener hands out a single connection, then blocks until closed.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
	shut sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.shut.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// handleSingStream serves one sing-mux stream. A TCP stream goes through
// shape after its request, as in handleStream.
func handleSingStream(st net.Conn, u *user, release func(), shape func(net.Conn) net.Conn) {
	defer st.Close()
	var once sync.Once
	done := func() { once.Do(release) }
	defer done()

	st.SetReadDeadline(time.Now().Add(handshakeTimeout))
	var fb [2]byte
	if _, err := io.ReadFull(st, fb[:]); err != nil {
		return
	}
	addr, err := protocol.ReadAddress(st)
	if err != nil {
		return
	}
	flags := binary.BigEndian.Uint16(fb[:])

	if flags&singFlagUDP != 0 {
		done()
		st.SetReadDeadline(time.Time{})
		if u.udpSem != nil && !tryAcquire(u.udpSem) {
			writeSingError(st, "udp relay limit reached")
			return
		}
		if u.udpSem != nil {
			defer func() { <-u.udpSem }()
		}
		var codec udpCodec = &singUDP{dest: addr}
		if flags&singFlagAddr != 0 {
			codec = &singAddrUDP{}
		} else if _, err := safeResolveUDPContext(context.Background(), addr.String(), allowPrivateTargets); err != nil {
			writeSingError(st, "connection failed")
			return
		}
		if _, err := st.Write([]byte{singStatusOK}); err != nil {
			return
		}
		log.Debug("udp relay (sing-mux)", "user", u.tag)
		handleUDPRelay(st, u.stats, codec)
		return
	}

	st = shape(st)
	switch {
	case addr.Host == singBrutalDomain:
		// Keep handshakeTimeout active across the 8-byte read so an idle
		// peer cannot pin a goroutine and session forever.
		_, err := io.ReadFull(st, make([]byte, 8))
		done()
		if err != nil {
			return
		}
		st.SetReadDeadline(time.Time{})
		writeSingBrutalRefusal(st)
		return
	case clientMuxKind(&protocol.Request{Address: addr}) != "":
		done()
		st.SetReadDeadline(time.Time{})
		writeSingError(st, "nested multiplexing is not supported")
		return
	}
	done()
	st.SetReadDeadline(time.Time{})

	remote, err := dialTarget(addr.String(), u)
	if err != nil {
		writeSingError(st, "connection failed")
		return
	}
	defer remote.Close()
	sc := &singServerConn{Conn: st}
	relayTo(sc, remote, u)
	sc.ensureStatus()
}

func writeSingError(w io.Writer, msg string) {
	b := []byte{singStatusError}
	b = binary.AppendUvarint(b, uint64(len(msg)))
	w.Write(append(b, msg...))
}

func writeSingBrutalRefusal(w io.Writer) {
	const msg = "brutal is not enabled by the server"
	b := []byte{singStatusOK, 0} // stream status, then ok=false
	b = binary.AppendUvarint(b, uint64(len(msg)))
	w.Write(append(b, msg...))
}

// singServerConn sends the success status byte together with the first
// data written to the client (as sing-box does), or on its own at the end
// if no data was ever written.
type singServerConn struct {
	net.Conn
	mu    sync.Mutex
	wrote bool
}

func (c *singServerConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if !c.wrote {
		c.wrote = true
		buf := make([]byte, 1+len(b))
		copy(buf[1:], b) // buf[0] = singStatusOK
		_, err := c.Conn.Write(buf)
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return len(b), nil
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *singServerConn) ensureStatus() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.wrote {
		c.wrote = true
		c.Conn.Write([]byte{singStatusOK})
	}
}

// CloseWrite half-closes the stream (smux), sending the status first.
func (c *singServerConn) CloseWrite() error {
	c.ensureStatus()
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close not supported")
}

// singUDP frames datagrams to one fixed destination: LEN (2) | PAYLOAD.
type singUDP struct {
	dest protocol.Address
	wbuf []byte
}

func (c *singUDP) read(r *bufio.Reader, buf []byte) (protocol.Address, []byte, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return protocol.Address{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n > len(buf) {
		return protocol.Address{}, nil, errors.New("sing-mux: udp packet too large")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return protocol.Address{}, nil, err
	}
	return c.dest, buf[:n], nil
}

func (c *singUDP) write(w io.Writer, _ protocol.Address, payload []byte) error {
	c.wbuf = binary.BigEndian.AppendUint16(c.wbuf[:0], uint16(len(payload)))
	c.wbuf = append(c.wbuf, payload...)
	_, err := w.Write(c.wbuf)
	return err
}

// singAddrUDP frames datagrams with their address: ADDR | LEN (2) | PAYLOAD.
type singAddrUDP struct{ wbuf []byte }

func (c *singAddrUDP) read(r *bufio.Reader, buf []byte) (protocol.Address, []byte, error) {
	addr, err := protocol.ReadAddress(r)
	if err != nil {
		return protocol.Address{}, nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return protocol.Address{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n > len(buf) {
		return protocol.Address{}, nil, errors.New("sing-mux: udp packet too large")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return protocol.Address{}, nil, err
	}
	return addr, buf[:n], nil
}

func (c *singAddrUDP) write(w io.Writer, src protocol.Address, payload []byte) error {
	a, err := protocol.ResolveAddress(src.Host, src.Port)
	if err != nil {
		return err
	}
	if c.wbuf, err = protocol.AppendAddress(c.wbuf[:0], a); err != nil {
		return err
	}
	c.wbuf = binary.BigEndian.AppendUint16(c.wbuf, uint16(len(payload)))
	c.wbuf = append(c.wbuf, payload...)
	_, err = w.Write(c.wbuf)
	return err
}

// singPaddingConn implements sing-mux padding: the first singPaddedWrites
// writes in each direction are framed as LEN (2) | PADLEN (2) | data | pad.
type singPaddingConn struct {
	net.Conn

	// read side (one reader at a time)
	readFrames    int
	readRemaining int
	padRemaining  int
	hdr           [4]byte
	hdrLen        int

	wmu         sync.Mutex
	writeFrames int
	writeErr    error
}

func (c *singPaddingConn) Read(p []byte) (int, error) {
	for {
		if c.readRemaining > 0 {
			if len(p) > c.readRemaining {
				p = p[:c.readRemaining]
			}
			n, err := c.Conn.Read(p)
			c.readRemaining -= n
			return n, err
		}
		if c.padRemaining > 0 {
			n, err := io.CopyN(io.Discard, c.Conn, int64(c.padRemaining))
			c.padRemaining -= int(n)
			if err != nil {
				return 0, err
			}
		}
		if c.readFrames >= singPaddedWrites {
			return c.Conn.Read(p)
		}
		for c.hdrLen < len(c.hdr) {
			n, err := c.Conn.Read(c.hdr[c.hdrLen:])
			c.hdrLen += n
			if err != nil {
				if err == io.EOF && c.hdrLen > 0 {
					err = io.ErrUnexpectedEOF
				}
				return 0, err
			}
		}
		c.hdrLen = 0
		c.readFrames++
		c.readRemaining = int(binary.BigEndian.Uint16(c.hdr[:2]))
		c.padRemaining = int(binary.BigEndian.Uint16(c.hdr[2:]))
	}
}

func (c *singPaddingConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	written := 0
	for len(p) > 0 && c.writeFrames < singPaddedWrites {
		chunk := p
		if len(chunk) > 65535 {
			chunk = chunk[:65535]
		}
		pad := 256 + int(randUint32()%512)
		buf := make([]byte, 4+len(chunk)+pad) // padding bytes are zero; TLS encrypts them
		binary.BigEndian.PutUint16(buf[:2], uint16(len(chunk)))
		binary.BigEndian.PutUint16(buf[2:4], uint16(pad))
		copy(buf[4:], chunk)
		if _, err := c.Conn.Write(buf); err != nil {
			c.writeErr = err
			return written, err
		}
		c.writeFrames++
		written += len(chunk)
		p = p[len(chunk):]
	}
	if len(p) == 0 {
		return written, nil
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		c.writeErr = err
	}
	return written + n, err
}

var padSeed atomic.Uint32

// randUint32 is a cheap, non-cryptographic generator for padding lengths
// (the lengths travel inside TLS; they only need to vary).
func randUint32() uint32 {
	x := padSeed.Add(0x9e3779b9)
	x ^= x >> 16
	x *= 0x85ebca6b
	x ^= x >> 13
	return x
}

// h2HeaderDelay is how long the response header of an h2mux stream waits for
// the first data. (sing-box and mihomo give up on a stream whose response
// has not started after a few seconds.)
const h2HeaderDelay = time.Second

// h2StreamConn adapts one HTTP/2 request/response pair to net.Conn.
//
// The response header leaves together with the first data. For a TCP stream
// (padFirst) it carries a padding field that makes the two as large as a
// typical web response, so neither a small header of its own nor the size of
// the website's first answer shows. Clients ignore fields they do not know.
type h2StreamConn struct {
	body          io.ReadCloser
	w             http.ResponseWriter
	rc            *http.ResponseController
	local, remote net.Addr
	wmu           sync.Mutex
	started       bool // the response header has been written
	padded        bool
	closed        atomic.Bool
}

func (c *h2StreamConn) Read(b []byte) (int, error) { return c.body.Read(b) }

func (c *h2StreamConn) padFirst(net.Conn) net.Conn {
	c.wmu.Lock()
	c.padded = true
	c.wmu.Unlock()
	return c
}

// startLocked writes the response header, to go out with the next flush.
func (c *h2StreamConn) startLocked(n int) {
	if c.started {
		return
	}
	c.started = true
	if c.padded {
		// 'X' has an 8-bit Huffman code, so HPACK does not shrink it.
		c.w.Header().Set("Padding", strings.Repeat("X", transport.ServerPadding(0, n)))
	}
	c.w.WriteHeader(http.StatusOK)
}

func (c *h2StreamConn) sendHeader() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if !c.started && !c.closed.Load() {
		c.startLocked(0)
		_ = c.rc.Flush()
	}
}

func (c *h2StreamConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.startLocked(len(b))
	n, err := c.w.Write(b)
	if err == nil {
		err = c.rc.Flush()
	}
	return n, err
}

func (c *h2StreamConn) Close() error {
	c.wmu.Lock()
	c.closed.Store(true)
	c.wmu.Unlock()
	return c.body.Close()
}

func (c *h2StreamConn) LocalAddr() net.Addr  { return c.local }
func (c *h2StreamConn) RemoteAddr() net.Addr { return c.remote }
func (c *h2StreamConn) SetDeadline(t time.Time) error {
	c.rc.SetReadDeadline(t)
	return c.rc.SetWriteDeadline(t)
}
func (c *h2StreamConn) SetReadDeadline(t time.Time) error  { return c.rc.SetReadDeadline(t) }
func (c *h2StreamConn) SetWriteDeadline(t time.Time) error { return c.rc.SetWriteDeadline(t) }
