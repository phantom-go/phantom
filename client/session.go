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
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/relay"
	"github.com/phantom-go/phantom/internal/transport"
)

const (
	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
)

// connect establishes one session with the server. The pool calls it.
func (c *Client) connect(life context.Context) (session, error) {
	if c.refusedRecently() {
		return nil, ErrRefused
	}
	if c.cfg.Transport == "quic" {
		return c.connectQUIC(life)
	}
	return c.connectSmux(life)
}

// dialUTLS establishes a TLS connection that imitates a browser's. alpn, when
// non-nil, replaces the imitated browser's ALPN list (WebSocket uses
// ["http/1.1"], exactly what a browser offers for a WebSocket connection).
func (c *Client) dialUTLS(ctx context.Context, alpn []string) (net.Conn, error) {
	// HelloRandomized occasionally generates a ClientHello that uTLS itself
	// cannot complete ("CurvePreferences includes unsupported curve"). A fresh
	// randomisation almost always succeeds, so retry a few times.
	attempts := 1
	if c.cfg.Fingerprint == "HelloRandomized" {
		attempts = 4
	}
	for i := 1; ; i++ {
		conn, err := c.dialUTLSOnce(ctx, alpn)
		var ne net.Error
		if err == nil || i == attempts || errors.Is(err, ErrPinMismatch) || errors.As(err, &ne) || ctx.Err() != nil {
			return conn, err
		}
	}
}

var fingerprints = map[string]utls.ClientHelloID{
	"HelloChrome_Auto":  utls.HelloChrome_Auto,
	"HelloFirefox_Auto": utls.HelloFirefox_Auto,
	"HelloEdge_Auto":    utls.HelloEdge_Auto,
	"HelloRandomized":   utls.HelloRandomized,
}

func (c *Client) dialUTLSOnce(ctx context.Context, alpn []string) (net.Conn, error) {
	tcpConn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", c.cfg.Server)
	if err != nil {
		return nil, err
	}
	return c.handshakeUTLS(ctx, tcpConn, alpn)
}

func (c *Client) handshakeUTLS(ctx context.Context, tcpConn net.Conn, alpn []string) (net.Conn, error) {
	cfg := &utls.Config{
		// Go splits the first 128 KB into ~1.2 KB records; browsers do not.
		DynamicRecordSizingDisabled: true,
		ServerName:                  c.host,
		InsecureSkipVerify:          c.cfg.SkipVerify,
		VerifyPeerCertificate:       pinVerifier(c.pin),
	}
	id := fingerprints[c.cfg.Fingerprint]
	conn := utls.UClient(tcpConn, cfg, id)
	if len(alpn) > 0 {
		spec, err := utls.UTLSIdToSpec(id)
		if err != nil {
			tcpConn.Close()
			return nil, fmt.Errorf("convert WebSocket fingerprint %q: %w", c.cfg.Fingerprint, err)
		}
		for _, ext := range spec.Extensions {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = alpn
			}
		}
		conn = utls.UClient(tcpConn, cfg, utls.HelloCustom)
		if err := conn.ApplyPreset(&spec); err != nil {
			tcpConn.Close()
			return nil, err
		}
	}
	// Bound the handshake: a server, or something on the way, may accept the
	// connection and never answer.
	if err := tcpConn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		tcpConn.Close()
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		tcpConn.Close()
		return nil, err
	}
	if err := tcpConn.SetDeadline(time.Time{}); err != nil {
		tcpConn.Close()
		return nil, err
	}
	return conn, nil
}

// pinVerifier returns a VerifyPeerCertificate hook that accepts only a leaf
// whose SHA-256 equals pin. It runs even when InsecureSkipVerify is set, which
// is exactly what makes pinning useful for self-signed certificates.
func pinVerifier(pin []byte) func([][]byte, [][]*x509.Certificate) error {
	if len(pin) == 0 {
		return nil
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrPinMismatch
		}
		sum := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			return ErrPinMismatch
		}
		return nil
	}
}

// smuxSession is an smux session over TLS or WebSocket.
type smuxSession struct {
	sess *smux.Session
	// underlying transport conn, closed alongside the session.
	conn    net.Conn
	frames  io.Writer // where sess writes its frames
	streams atomic.Int64
	// dead is set as soon as the connection fails. smux itself only closes a
	// session whose connection has ended when the next keep-alive timeout
	// expires; until then, for up to a minute after the server restarted, it
	// looked healthy and every request failed.
	dead atomic.Bool
}

func (s *smuxSession) Reserve(bool) bool {
	s.streams.Add(1)
	return true
}

// OpenStream leaves smux behind when ctx ends: it waits up to 30 s for a
// connection that takes nothing, and cannot be interrupted.
func (s *smuxSession) OpenStream(ctx context.Context) (stream, error) {
	type result struct {
		st  stream
		err error
	}
	opened := make(chan result, 1)
	go func() {
		st, err := s.sess.OpenStream()
		if err != nil {
			s.dead.Store(true)
			s.streams.Add(-1)
			opened <- result{err: err}
			return
		}
		opened <- result{st: newCountedSmuxStream(transport.NewMuxStream(st, s.frames), s)}
	}()
	select {
	case r := <-opened:
		return r.st, r.err
	case <-ctx.Done():
		go func() {
			if r := <-opened; r.err == nil {
				r.st.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (s *smuxSession) Healthy() bool   { return !s.dead.Load() && !s.sess.IsClosed() }
func (s *smuxSession) NumStreams() int { return int(s.streams.Load()) }
func (s *smuxSession) Full() bool      { return false }

func (s *smuxSession) Close() error {
	s.sess.Close()
	return s.conn.Close()
}

// stuckWait is how long after its deadline a write, and how long at most Close,
// waits for a connection that takes nothing. Nobody who ends something expects to
// wait until the connection is given up.
const stuckWait = 100 * time.Millisecond

// countedSmuxStream ends its reservation once, on Close, and does not let a
// connection that takes nothing hold up whoever wants to end something.
//
// smux does: while it waits for the connection it heeds neither a deadline that
// is set meanwhile nor the end of the stream. Moreover, after a timeout it may
// still read the data later, when the caller has long used the memory for
// something else, even for another connection. What it gets here is therefore a
// copy, in a goroutine that is left behind if necessary.
type countedSmuxStream struct {
	*transport.MuxStream
	parent *smuxSession
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time     // for writes
	moved    chan struct{} // tells a write that deadline has changed
	stuck    bool          // a write was left behind, so there can be no other
}

func newCountedSmuxStream(st *transport.MuxStream, parent *smuxSession) *countedSmuxStream {
	return &countedSmuxStream{MuxStream: st, parent: parent, moved: make(chan struct{}, 1)}
}

func (c *countedSmuxStream) Write(b []byte) (n int, err error) {
	for len(b) > 0 && err == nil {
		p := relay.GetBuffer()
		data := (*p)[:copy(*p, b)]
		var k int
		k, err = c.await(func() (int, error) {
			k, err := c.MuxStream.Write(data)
			if err == nil { // otherwise smux may still read it
				relay.PutBuffer(p)
			}
			return k, err
		})
		n += k
		b = b[len(data):]
	}
	return n, err
}

func (c *countedSmuxStream) CloseWrite() error {
	_, err := c.await(func() (int, error) { return 0, c.MuxStream.CloseWrite() })
	return err
}

// await returns the result of write, or gives it up stuckWait after the deadline,
// which smux heeds itself in most cases.
func (c *countedSmuxStream) await(write func() (int, error)) (int, error) {
	type result struct {
		n   int
		err error
	}
	c.mu.Lock()
	stuck := c.stuck
	c.mu.Unlock()
	if stuck {
		return 0, os.ErrDeadlineExceeded
	}
	done := make(chan result, 1)
	go func() {
		n, err := write()
		done <- result{n, err}
	}()
	for {
		c.mu.Lock()
		deadline := c.deadline
		c.mu.Unlock()
		var late <-chan time.Time
		if !deadline.IsZero() {
			late = time.After(time.Until(deadline) + stuckWait)
		}
		select {
		case r := <-done:
			return r.n, r.err
		case <-c.moved:
		case <-late:
			c.mu.Lock()
			c.stuck = true
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *countedSmuxStream) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	select {
	case c.moved <- struct{}{}:
	default:
	}
	return c.MuxStream.SetWriteDeadline(t)
}

func (c *countedSmuxStream) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *countedSmuxStream) Close() error {
	c.once.Do(func() { c.parent.streams.Add(-1) })
	done := make(chan error, 1)
	go func() { done <- c.MuxStream.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(stuckWait):
		return nil
	}
}

func (c *Client) connectSmux(life context.Context) (session, error) {
	// 1. TLS with a browser's fingerprint.
	var alpn []string
	if c.cfg.Transport == "ws" {
		alpn = []string{"http/1.1"}
	}
	conn, err := c.dialUTLS(life, alpn)
	if err != nil {
		return nil, err
	}

	// 2. WebSocket on top, if chosen.
	if c.cfg.Transport == "ws" {
		ctx, cancel := context.WithTimeout(life, handshakeTimeout)
		ws, err := transport.DialWS(ctx, conn, c.cfg.Server, c.cfg.WSPath)
		cancel()
		if err != nil {
			conn.Close()
			return nil, err
		}
		conn = ws
	}

	// 3. Authenticate the session, then multiplex. Writes are coalesced, so the
	//    session header, a stream's opening frames and its first data leave
	//    together instead of as a series of small TLS records of fixed size.
	s := &smuxSession{conn: conn}
	frames := &headerConn{Conn: transport.NewCoalesceConn(conn), header: buildSessionHeader(c.hash)}
	frames.onEnd = func(err error) {
		s.dead.Store(true)
		if errors.Is(err, ErrRefused) {
			c.noteRefused(life)
		}
	}
	s.frames = frames
	s.sess, err = transport.NewMuxSession(frames, c.cfg.ReceiveBuffer)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

// buildSessionHeader opens a multiplexed session (protocol 0.4): the
// password hash with CmdMux. The address is a placeholder the server
// ignores; a random one of random length keeps the session's first record
// from having a fixed size. Every stream then carries only a stream request.
func buildSessionHeader(hash string) []byte {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	host := make([]byte, 8+rand.IntN(240))
	for i := range host {
		host[i] = alphabet[rand.IntN(len(alphabet))]
	}
	b, err := protocol.AppendHeader(nil, &protocol.Header{
		PasswordHash: hash,
		Request: protocol.Request{Command: protocol.CmdMux,
			Address: protocol.Address{Type: protocol.AtypDomain, Host: string(host)}},
	})
	if err != nil {
		panic(err) // valid by construction
	}
	return b
}

// headerConn prepends header to the first Write and watches the first Read:
// an smux session starts with its version, a website's answer does not.
type headerConn struct {
	net.Conn
	mu     sync.Mutex
	header []byte
	sent   atomic.Bool

	answered bool        // used only by the session's one reader
	onEnd    func(error) // called with the first read error, if set
}

func (c *headerConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	switch {
	case !c.answered && n > 0 && b[0] != transport.ClientMuxVersion:
		n, err = 0, ErrRefused
	case !c.answered && n == 0 && err == io.EOF:
		err = ErrNoAnswer
	case err == io.EOF:
		// To a stream, io.EOF means that its peer has finished.
		err = io.ErrUnexpectedEOF
	}
	c.answered = c.answered || n > 0
	if err != nil && c.onEnd != nil {
		c.onEnd(err)
		c.onEnd = nil
	}
	return n, err
}

func (c *headerConn) Write(b []byte) (int, error) {
	if c.sent.Load() {
		return c.Conn.Write(b)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sent.Load() {
		return c.Conn.Write(b)
	}
	buf := make([]byte, 0, len(c.header)+len(b))
	buf = append(append(buf, c.header...), b...)
	n, err := c.Conn.Write(buf)
	c.sent.Store(true)
	return max(n-len(c.header), 0), err
}

// quicSession is one HTTP/3 connection to the server; every proxied
// connection is an authenticated CONNECT stream on it.
type quicSession struct {
	client  *Client
	life    context.Context // of the pool, in which the connection was made
	conn    *quic.Conn
	h3      *transport.H3ClientConn
	streams atomic.Int64
	stalled atomic.Int64 // streams whose app has stopped reading (see h3Stream)
}

// maxQUICStreams is how many streams a connection gets before another one is
// opened. The server allows 100 at a time, like most HTTP/3 servers, and lets
// go of a closed one only a round trip later: hence the margin.
const maxQUICStreams = 90

func (s *quicSession) Reserve(force bool) bool {
	if !force && s.Full() {
		return false
	}
	s.streams.Add(1)
	return true
}

func (s *quicSession) OpenStream(ctx context.Context) (stream, error) {
	if s.client.refusedRecently() {
		s.streams.Add(-1)
		return nil, ErrRefused
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	st, err := s.h3.OpenStream(ctx)
	if err != nil {
		s.streams.Add(-1)
		return nil, err
	}
	return newH3Stream(st, s), nil
}

func (s *quicSession) Healthy() bool   { return s.conn.Context().Err() == nil }
func (s *quicSession) NumStreams() int { return int(s.streams.Load()) }
func (s *quicSession) Full() bool      { return s.streams.Load() >= maxQUICStreams || s.stalled.Load() > 0 }
func (s *quicSession) Close() error    { return s.conn.CloseWithError(0, "") }

func (c *Client) connectQUIC(life context.Context) (session, error) {
	cfg := &tls.Config{
		InsecureSkipVerify:    c.cfg.SkipVerify,
		VerifyPeerCertificate: pinVerifier(c.pin),
	}
	// Send SNI for host names like any HTTP/3 client (IPs never carry SNI).
	if net.ParseIP(c.host) == nil {
		cfg.ServerName = c.host
	}
	qc, err := transport.DialQUIC(life, c.cfg.Server, cfg, c.cfg.ReceiveBuffer)
	if err != nil {
		return nil, err
	}
	return &quicSession{client: c, life: life, conn: qc, h3: transport.NewH3ClientConn(qc, c.cfg.Server, c.hash)}, nil
}
