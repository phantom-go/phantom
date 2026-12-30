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
	"net/netip"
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
func (c *Client) connect(ctx, life context.Context) (session, error) {
	if c.refusedRecently() {
		return nil, ErrRefused
	}
	if c.cfg.Transport == "quic" {
		return c.connectQUIC(ctx, life)
	}
	return c.connectSmux(ctx, life)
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
		var certInvalid x509.CertificateInvalidError
		var unknownAuth x509.UnknownAuthorityError
		var hostErr x509.HostnameError
		var sysRoots x509.SystemRootsError
		if err == nil || i == attempts || errors.Is(err, ErrPinMismatch) || errors.As(err, &ne) ||
			errors.As(err, &certInvalid) || errors.As(err, &unknownAuth) ||
			errors.As(err, &hostErr) || errors.As(err, &sysRoots) || ctx.Err() != nil {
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
	tcpConn, err := c.dialTCP(ctx)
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
	remote  net.Addr
	pulse   *transport.PulseConn // what sess reads from and writes its frames to
	streams atomic.Int64
	// dead is set as soon as the connection fails, or the server gives no sign of
	// life. smux itself does not close a session whose connection has ended.
	dead atomic.Bool

	patience
	// asked is one more than the number of reads when the server was last asked
	// for a sign of life. While nothing has been read since, it owes one.
	asked   atomic.Uint64
	probing atomic.Bool // someone who waits to open a stream is asking just now
}

// patience says what silence of the server means.
type patience struct {
	// quiet is how long it may have been silent for something to be sent to it
	// without asking for a sign of life.
	quiet time.Duration
	// answer is how long it may take to give one. A long queue of uploads can be
	// ahead of the question.
	answer time.Duration
	// doubt is how long it may have been silent for a new stream not to wait for a
	// sign of life, and wait how long that waits before a new connection is tried:
	// that is what a phone needs that has just been woken up.
	doubt, wait time.Duration
}

var usualPatience = patience{10 * time.Second, 20 * time.Second, 30 * time.Second, 1500 * time.Millisecond}

// errSilent means that a session may have died unnoticed.
var errSilent = errors.New("the server has not answered")

// frameConn is where an smux session writes its frames. With something sent after
// a long silence goes the question whether the server is still there: only then
// does it matter, and the radio is on anyway.
type frameConn struct {
	*transport.PulseConn
	s *smuxSession
}

func (c frameConn) Write(b []byte) (int, error) {
	n, err := c.PulseConn.Write(b)
	if err == nil && c.Silence() >= c.s.quiet {
		c.s.ask()
	}
	return n, err
}

// ask asks the server for a sign of life, unless it already owes one, and ends the
// session if there is none. Whatever comes from it is one.
func (s *smuxSession) ask() (asked bool) {
	before, _ := s.pulse.Reads()
	last := s.asked.Load()
	if last == before+1 || !s.asked.CompareAndSwap(last, before+1) {
		return false
	}
	// A connection that takes nothing holds up the question too, for as long as TCP
	// keeps trying. So the time runs from now on, and anew once the question has left.
	judge := time.AfterFunc(s.answer, func() { s.judge(before) })
	_ = s.pulse.Ask() // a connection that fails ends by itself
	judge.Reset(s.answer)
	return true
}

func (s *smuxSession) judge(before uint64) {
	switch reads, reading := s.pulse.Reads(); {
	case reads != before, s.sess.IsClosed():
	case !reading: // the buffer is full, so that the answer cannot be read
		time.AfterFunc(s.answer, func() { s.judge(before) })
	default:
		s.dead.Store(true)
		s.Close()
	}
}

// keepAlive has the server give a sign of life whenever it has been silent for
// every, so that nothing on the way forgets the connection.
func (s *smuxSession) keepAlive(every time.Duration) {
	for wait := every; ; {
		select {
		case <-time.After(wait):
		case <-s.sess.CloseChan():
			return
		}
		if wait = every - s.pulse.Silence(); wait <= 0 {
			s.ask()
			wait = every
		}
	}
}

// answers reports whether the server is there: at once if it has been heard
// lately, and otherwise once it has answered.
func (s *smuxSession) answers(ctx context.Context) bool {
	if s.pulse.Silence() < s.doubt {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	news := s.pulse.News()
	// Re-check after registering News() to close the check-then-register race
	// when a concurrent probe's reply lands between Silence() and News().
	if s.pulse.Silence() < s.doubt {
		return true
	}
	// Where an upload is stuck the question is too, and whoever asks must not wait
	// for that. One is enough for all.
	if s.probing.CompareAndSwap(false, true) {
		go func() {
			defer s.probing.Store(false)
			if !s.ask() {
				_ = s.pulse.Ask() // the device may have slept since it was asked
			}
		}()
	}
	select {
	case <-news:
		return true
	case <-s.sess.CloseChan():
		return false
	case <-ctx.Done():
		return false
	}
}

func (s *smuxSession) Reserve(bool) bool {
	s.streams.Add(1)
	return true
}

// OpenStream leaves smux behind when ctx ends: it waits up to 30 s for a
// connection that takes nothing, and cannot be interrupted.
func (s *smuxSession) OpenStream(ctx context.Context) (stream, error) {
	if !s.answers(ctx) {
		s.streams.Add(-1)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errSilent
	}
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
		opened <- result{st: newCountedSmuxStream(transport.NewMuxStream(st, s.pulse), s)}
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

func (s *smuxSession) Remote() net.Addr { return s.remote }
func (s *smuxSession) Healthy() bool    { return !s.dead.Load() && !s.sess.IsClosed() }
func (s *smuxSession) NumStreams() int  { return int(s.streams.Load()) }
func (s *smuxSession) Full() bool       { return false }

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

func (c *Client) connectSmux(ctx, life context.Context) (session, error) {
	// 1. TLS with a browser's fingerprint.
	var alpn []string
	if c.cfg.Transport == "ws" {
		alpn = []string{"http/1.1"}
	}
	conn, err := c.dialUTLS(ctx, alpn)
	if err != nil {
		return nil, err
	}

	remote := conn.RemoteAddr()

	// 2. WebSocket on top, if chosen.
	if c.cfg.Transport == "ws" {
		ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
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
	s := &smuxSession{conn: conn, remote: remote}
	frames := &headerConn{Conn: transport.NewCoalesceConn(conn), header: buildSessionHeader(c.hash)}
	frames.onEnd = func(err error) {
		s.dead.Store(true)
		if errors.Is(err, ErrRefused) {
			c.noteRefused(life)
		}
	}
	if err := s.start(frames, c.cfg.ReceiveBuffer); err != nil {
		conn.Close()
		return nil, err
	}
	if c.cfg.KeepAlive > 0 {
		go s.keepAlive(c.cfg.KeepAlive)
	}
	return s, nil
}

// start begins the smux session on frames, to which its Write sends one frame per
// call.
func (s *smuxSession) start(frames net.Conn, buffer int) (err error) {
	s.patience = usualPatience
	s.pulse = transport.NewPulseConn(frames, transport.ClientMuxVersion)
	s.sess, err = transport.NewMuxSession(frameConn{s.pulse, s}, buffer)
	return err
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
	slept   sleep
}

// sleepLimit is how long the device may have been asleep at a time for a QUIC
// connection to be used afterwards. The server gives it up after 30 s of silence
// without a word, and the keep-alive comes every 15 s.
const sleepLimit = 10 * time.Second

// sleep notices that the device has been asleep: the wall clock goes on then, and
// the one behind timers does not.
type sleep struct {
	mu   sync.Mutex
	at   time.Time
	over bool
}

// longer reports whether the device has at some time been asleep for longer than
// limit between two calls.
func (s *sleep) longer(limit time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.at.IsZero() && now.Round(0).Sub(s.at.Round(0))-now.Sub(s.at) > limit {
		s.over = true
	}
	s.at = now
	return s.over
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
	if s.slept.longer(sleepLimit) {
		s.streams.Add(-1)
		return nil, errSilent
	}
	openCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	st, err := s.h3.OpenStream(openCtx)
	if err != nil {
		s.streams.Add(-1)
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return nil, errSilent
		}
		return nil, err
	}
	return newH3Stream(st, s), nil
}

func (s *quicSession) Remote() net.Addr { return s.conn.RemoteAddr() }
func (s *quicSession) Healthy() bool    { return s.conn.Context().Err() == nil }
func (s *quicSession) NumStreams() int  { return int(s.streams.Load()) }
func (s *quicSession) Full() bool       { return s.streams.Load() >= maxQUICStreams || s.stalled.Load() > 0 }
func (s *quicSession) Close() error     { return s.conn.CloseWithError(0, "") }

func (c *Client) connectQUIC(ctx, life context.Context) (session, error) {
	cfg := &tls.Config{
		ServerName:            c.host,
		InsecureSkipVerify:    c.cfg.SkipVerify,
		VerifyPeerCertificate: pinVerifier(c.pin),
	}
	qc, err := c.dialQUIC(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s := &quicSession{client: c, life: life, conn: qc, h3: transport.NewH3ClientConn(qc, c.cfg.Server, c.hash)}
	s.slept.longer(sleepLimit) // from now on
	return s, nil
}

func (c *Client) dialQUIC(ctx context.Context, cfg *tls.Config) (*quic.Conn, error) {
	if c.cfg.Lookup == nil {
		return transport.DialQUIC(ctx, c.cfg.Server, cfg, c.cfg.ReceiveBuffer)
	}
	// As with TCP, for the lookup and all addresses together.
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addrs, port, err := c.lookup(ctx)
	if err != nil {
		return nil, err
	}
	targets := make([]string, len(addrs))
	for i, a := range addrs {
		targets[i] = netip.AddrPortFrom(a, port).String()
	}
	return transport.DialQUICAddrs(ctx, targets, cfg, c.cfg.ReceiveBuffer)
}
