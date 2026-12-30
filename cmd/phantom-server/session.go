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

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/auth"
	"github.com/phantom-go/phantom/internal/metrics"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/relay"
	"github.com/phantom-go/phantom/internal/transport"
)

// handleSession serves one TLS (or WebSocket) connection.
//
// Every connection must start with a header carrying a valid password hash;
// anything else is replayed to the fallback website. Nothing — not even a
// multiplexed session — exists before the password has been checked. (Up to
// v2.0.x a phantom-client session was an smux session that authenticated
// per stream, so anyone could open one: a prober could tell the server
// apart from a web server with one smux frame, and one address could hold
// unlimited sessions open.)
func handleSession(conn net.Conn, authenticator auth.Authenticator, limiter *auth.RateLimiter, m *metrics.Metrics) {
	defer conn.Close()

	start := time.Now()
	remoteAddr := conn.RemoteAddr()

	// Unauthenticated phase: bounded per source AND globally BEFORE TLS
	// handshake or ban check, so a banned IP cannot bypass concurrency limits
	// to flood handshakes or fallback dials.
	releaseSource, ok := pendingBySource.Acquire(remoteAddr)
	if !ok {
		return
	}
	if !tryAcquire(pendingSem) {
		releaseSource()
		return // overloaded with unauthenticated connections: shed load
	}
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			<-pendingSem
			releaseSource()
		})
	}
	defer release()

	// 1. TLS handshake, bounded by handshakeTimeout. Abort on error instead
	//    of dialing fallback for a broken TLS connection.
	alpn, err := completeHandshake(conn)
	if err != nil {
		return
	}

	if limiter.IsBanned(remoteAddr) {
		log.Debug("banned IP attempted connection, falling back", "addr", remoteAddr)
		transport.ClearSecret(conn)
		release()
		if !transport.IsWSConn(conn) {
			doFallback(conn, remoteAddr, alpn)
		}
		return
	}

	// 2. The first byte. A silent peer is closed probeIdleTimeout after
	//    accept — exactly when nginx's client_header_timeout would close it.
	rconn := transport.NewRewindConn(conn)
	rconn.SetDeadline(start.Add(probeIdleTimeout))
	var first [1]byte
	if _, err := io.ReadFull(rconn, first[:]); err != nil {
		return
	}

	// 3. The rest of the header, bounded tightly after the first byte arrives
	//    (real clients emit the entire header in one write; a tighter ceiling
	//    minimizes timing distortion on crafted lowercase-hex HTTP probes).
	rconn.SetDeadline(time.Now().Add(min(handshakeTimeout, 1500*time.Millisecond)))
	header, err := protocol.ParseHeader(io.MultiReader(bytes.NewReader(first[:]), rconn))
	if err != nil || !authenticator.Verify(header.PasswordHash) {
		if err == nil {
			limiter.RecordFailure(remoteAddr) // well-formed, wrong password
		}
		transport.ClearSecret(rconn)
		rconn.Rewind()
		rconn.SetDeadline(time.Time{})
		release()
		// Never tunnel raw HTTP/1.1 fallback inside an upgraded WebSocket.
		if !transport.IsWSConn(rconn) {
			doFallback(rconn, remoteAddr, alpn)
		}
		return
	}
	limiter.RecordSuccess(remoteAddr)
	rconn.Commit()
	rconn.SetDeadline(time.Time{})
	release()

	serveAuthenticated(rconn, header, m, authenticator)
}

// user is the authenticated identity of a session or stream.
type user struct {
	stats  *metrics.UserStats
	hash   string
	auth   auth.Authenticator
	udpSem chan struct{}
	tag    string // first 8 hex digits of the password hash, for logs
}

func newUser(hash string, m *metrics.Metrics, authenticator auth.Authenticator) *user {
	return &user{
		stats:  m.GetOrCreate(hash),
		hash:   hash,
		auth:   authenticator,
		udpSem: make(chan struct{}, maxUDPPerSession),
		tag:    hash[:8],
	}
}

func (u *user) revoked() bool {
	return u.auth != nil && !u.auth.Verify(u.hash)
}

// serveAuthenticated serves a connection whose header carried a valid
// password: a multiplexed session (phantom-client, trojan-go mux,
// sing-box/mihomo multiplex) or a single Trojan request.
func serveAuthenticated(conn net.Conn, h *protocol.Header, m *metrics.Metrics, authenticator auth.Authenticator) {
	u := newUser(h.PasswordHash, m, authenticator)
	req := &h.Request
	switch {
	case req.Command == protocol.CmdMux ||
		(req.Command == protocol.CmdConnect && req.Address.Host == protocol.MuxAddress.Host):
		transport.ClearSecret(conn)
		serveMuxSession(conn, u)
	case req.Command == protocol.CmdConnect && req.Address.Host == singMuxDomain:
		transport.ClearSecret(conn)
		noteTrojanClient()
		serveSingMux(conn, u)
	default:
		noteTrojanClient()
		if req.Command == protocol.CmdConnect {
			transport.PadRecords(conn)
		} else {
			transport.ClearSecret(conn)
		}
		dispatch(conn, req, u)
	}
}

// noteTrojanClient logs, once per run, that trojan:// compatibility is in use.
func noteTrojanClient() {
	trojanSeen.Do(func() {
		log.Info("a client connected in trojan:// compatibility mode. " + trojanNotice)
	})
}

// peekedConn replays bytes already read from Conn before reading on.
type peekedConn struct {
	net.Conn
	r io.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// serveMuxSession runs an smux session on an authenticated connection.
// The smux version is announced by the first frame: 2 (phantom-client) or
// 1 (trojan-go and compatible clients).
func serveMuxSession(conn net.Conn, u *user) {
	conn.SetReadDeadline(time.Now().Add(probeIdleTimeout))
	var v [1]byte
	if _, err := io.ReadFull(conn, v[:]); err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	// Version 2 is phantom-client, whose streams are shaped; version 1 is a
	// trojan-go-compatible client, which the server can only send padding to.
	shaped := v[0] == 2
	if !shaped {
		noteTrojanClient()
	}
	cc := transport.NewCoalesceConn(conn)
	var base net.Conn = cc
	var pc *transport.MuxPadConn
	if !shaped {
		pc = transport.NewMuxPadConn(cc, v[0])
		base = pc
	}
	sess, pulse, err := transport.AcceptMuxSessionVersion(&peekedConn{Conn: base, r: io.MultiReader(bytes.NewReader(v[:]), conn)}, v[0])
	if err != nil {
		log.Debug("not an smux session", "user", u.tag, "err", err)
		return
	}
	defer sess.Close()
	if pulse != nil {
		// Its client says when it leaves, unless it has vanished.
		go closeIdleSmux(sess, muxIdleTimeout, pulse.Silence)
	}
	serveSmuxStreams(sess, u, func(st *smux.Stream, u *user, release func()) {
		if shaped {
			handleStream(transport.NewMuxStream(st, cc), u, release, shapeStream)
		} else {
			handleStream(&trojanMuxStream{st}, u, release, pc.PadStream)
		}
	})
}

// trojanMuxStream is an smux stream of a Trojan client.
//
// The smux libraries of these clients (trojan-go, sing-box, mihomo) have no
// half-close: the end of the stream means that the client has closed it and
// drops whatever else is sent. Without flow control in smux version 1 nothing
// would stop the server from sending it, so a cancelled download went on to
// its end. Reading past the end is therefore an error, which ends the relay
// in both directions, and not io.EOF, which would end only one.
type trojanMuxStream struct{ *smux.Stream }

var errStreamClosed = errors.New("stream closed by the client")

func (s *trojanMuxStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err == io.EOF {
		err = errStreamClosed
	}
	return n, err
}

// shapeStream is the server's end of a shaped stream (protocol 0.4).
func shapeStream(st net.Conn) net.Conn { return transport.NewShapeConn(st, false) }

// serveSmuxStreams runs handle for every stream of sess, bounding both
// concurrent pending stream-request parses and total active streams per
// session, and closing the session immediately if the user was revoked via
// SIGHUP.
func serveSmuxStreams(sess *smux.Session, u *user, handle func(*smux.Stream, *user, func())) {
	pending := make(chan struct{}, maxPendingPerSession)
	active := make(chan struct{}, maxActiveStreamsPerSession)
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if u.revoked() {
			st.Close()
			sess.Close()
			return
		}
		select {
		case active <- struct{}{}:
		case <-sess.CloseChan():
			st.Close()
			return
		}
		select {
		case pending <- struct{}{}:
		case <-sess.CloseChan():
			<-active
			st.Close()
			return
		}
		go func(st *smux.Stream) {
			defer func() { <-active }()
			handle(st, u, func() { <-pending })
		}(st)
	}
}

// handleStream serves one stream of an authenticated session (smux stream
// or HTTP/3 CONNECT stream): a stream request, then payload. The payload of a
// TCP stream goes through shape, which hides the sizes of what it carries.
func handleStream(st net.Conn, u *user, release func(), shape func(net.Conn) net.Conn) {
	defer st.Close()
	var once sync.Once
	done := func() { once.Do(release) }
	defer done()

	st.SetReadDeadline(time.Now().Add(handshakeTimeout))
	req, err := protocol.ParseRequest(st)
	done()
	if err != nil {
		return // empty or malformed stream: the session is authenticated, just close it
	}
	st.SetReadDeadline(time.Time{})
	if req.Command == protocol.CmdConnect {
		st = shape(st)
	}
	dispatch(st, req, u)
}

// dispatch carries out one request: a TCP relay or a UDP association.
func dispatch(conn net.Conn, req *protocol.Request, u *user) {
	switch req.Command {
	case protocol.CmdUDP:
		if u.udpSem != nil && !tryAcquire(u.udpSem) {
			log.Debug("udp relay limit reached for session", "user", u.tag)
			return
		}
		if u.udpSem != nil {
			defer func() { <-u.udpSem }()
		}
		log.Debug("udp relay", "user", u.tag)
		handleUDPRelay(conn, u.stats, trojanUDP{})
	case protocol.CmdConnect:
		if kind := clientMuxKind(req); kind != "" {
			warnClientMux(kind)
			return
		}
		remote, err := dialTarget(req.Address.String(), u)
		if err != nil {
			return
		}
		defer remote.Close()
		relayTo(conn, remote, u)
	default:
		log.Debug("unsupported command", "cmd", req.Command, "user", u.tag)
	}
}

// dialTarget connects to a relay target through the SSRF guard.
func dialTarget(target string, u *user) (net.Conn, error) {
	log.Debug("relay", "target", target, "user", u.tag)
	remote, err := safeDialTCP(target, allowPrivateTargets, 10*time.Second)
	if err != nil {
		log.Debug("blocked or failed relay target", "err", err, "user", u.tag)
	}
	return remote, err
}

// relayTo pipes conn <-> remote and accounts the traffic to u.
func relayTo(conn, remote net.Conn, u *user) {
	sent, recv := relay.Pipe(context.Background(), conn, remote, relayIdleTimeout)
	u.stats.Sent.Add(uint64(sent))
	u.stats.Received.Add(uint64(recv))
}

// clientMuxKind recognises multiplexing requests that cannot be served
// here: Xray's Mux.Cool, and any multiplexing request nested inside a
// session. Without this they failed with an obscure DNS error for the
// pseudo-destination.
func clientMuxKind(req *protocol.Request) string {
	switch req.Address.Host {
	case "v1.mux.cool":
		return "Xray mux (Mux.Cool)"
	case singMuxDomain:
		return "sing-box/mihomo multiplex inside a session"
	case protocol.MuxAddress.Host:
		return "mux inside a session"
	}
	return ""
}

var (
	muxWarnMu   sync.Mutex
	muxWarnLast = map[string]time.Time{}
)

// warnClientMux logs (at most every 10 minutes per kind) how to fix a client
// whose multiplexing scheme is not supported.
func warnClientMux(kind string) {
	muxWarnMu.Lock()
	defer muxWarnMu.Unlock()
	if t, ok := muxWarnLast[kind]; ok && time.Since(t) < 10*time.Minute {
		return
	}
	muxWarnLast[kind] = time.Now()
	log.Warn("a client uses a multiplexing scheme this server does not support; turn mux off in the client "+
		"or use sing-box/mihomo multiplex (smux or h2mux)", "kind", kind)
}
