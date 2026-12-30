// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

// Package client connects to a Phantom server and carries TCP connections and
// UDP datagrams through it. phantom-client is built on it, and so can other
// programs be:
//
//	cfg, err := client.ParseLink(link)
//	if err != nil {
//		return err
//	}
//	c, err := client.New(*cfg)
//	if err != nil {
//		return err
//	}
//	defer c.Close()
//	conn, err := c.Dial(ctx, "example.com:443")
//	if err != nil {
//		return err
//	}
//	defer conn.Close()
//
// The context given to Dial, ListenPacket or Ping ends the operation, at
// whatever point it is, for this caller only: a connection to the server that is
// being made is finished for the others. Once a connection has been returned, the
// context has no effect on it; it lasts until Close.
//
// Names are looked up by the server. The API may still change between versions.
package client

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phantom-go/phantom/internal/config"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/relay"
	"github.com/phantom-go/phantom/internal/transport"
)

// Config says how to reach a server. Server and Password are required.
type Config struct {
	Server   string // host:port
	Password string

	Transport string // "tcp" (default), "ws" (WebSocket) or "quic"
	WSPath    string // the server's ws_path, for "ws"

	// SkipVerify accepts a certificate that no CA has signed. It requires
	// PinnedCertSHA256: without either, anyone on the way could pretend to be
	// the server.
	SkipVerify bool
	// PinnedCertSHA256 is the only certificate accepted, as the hex SHA-256 of
	// its DER encoding; colons are optional.
	PinnedCertSHA256 string

	// Fingerprint is the browser whose TLS ClientHello is imitated:
	// "HelloChrome_Auto" (default) or "HelloRandomized". The profiles
	// "HelloFirefox_Auto" and "HelloEdge_Auto" are outdated.
	Fingerprint string

	// Connections is how many connections to the server are opened under load,
	// by default 1; another one when each carries at least StreamsPerConnection
	// (default 16) streams.
	Connections          int
	StreamsPerConnection int
	// MaxConnections is how many there are at the very most, by default 15 more
	// than Connections. QUIC needs the others when a connection is full: it
	// carries 90 streams, and none beside one that has much to read and is not
	// read. Without another connection new streams have to wait then.
	MaxConnections int
	// IdleTimeout closes a connection that has carried nothing for this long,
	// by default 5 minutes. A negative one keeps a connection open always.
	IdleTimeout time.Duration
	// KeepAlive is how long the server may be silent before it is asked for a sign
	// of life, by default 10 s, so that nothing on the way forgets the connection.
	// Every time that wakes the radio of a phone. A negative one asks only when it
	// matters, with something that is sent after a silence. A connection that has
	// died is noticed then too, and NATs keep one for minutes, but not every proxy
	// in front of a server with WebSocket does. QUIC has its own, every 15 s.
	KeepAlive time.Duration

	// ReceiveBuffer is how many bytes that have not been read one connection to
	// the server may hold, by default 64 MiB, over QUIC 32 MiB. While it is full,
	// everything on that connection waits. The memory is used only then, so a
	// smaller one, of at least 2 MiB, is for devices that have little.
	ReceiveBuffer int

	// Lookup finds the addresses of the server's host, which may be one already,
	// in the order in which they are to be tried. By default the system does.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	// Logger receives problems, at most one message of a kind in 10 s. The
	// default is none. Targets are logged at debug level only.
	Logger *slog.Logger
}

// ParseLink reads a phantom:// link. Its errors do not quote the link, which
// contains the password.
func ParseLink(link string) (*Config, error) {
	c, err := config.ParseLink(link)
	if err != nil {
		return nil, err
	}
	return &Config{
		Server:           c.ServerAddr,
		Password:         c.Password,
		Transport:        c.Transport,
		WSPath:           c.WSPath,
		SkipVerify:       !c.VerifyEnabled(),
		PinnedCertSHA256: c.PinnedCertSHA256,
		Fingerprint:      c.TLSFingerprint,
	}, nil
}

var (
	// ErrRefused means that a website answered instead of a Phantom session:
	// that is how the server treats everyone without a valid password.
	ErrRefused = errors.New("the server did not accept the password, or it is not a Phantom server (after many failures it refuses an address for 5 minutes)")
	// ErrNoAnswer is less certain: the server may just have been stopped.
	ErrNoAnswer = errors.New("the server closed the connection without an answer; is the password right?")
	// ErrPinMismatch means that the server has another certificate than the
	// one pinned.
	ErrPinMismatch = errors.New("the server's certificate does not have the pinned fingerprint")
	// ErrClosed means that the Client has been closed.
	ErrClosed = errors.New("client closed")
)

// Client is a connection to a server, made when it is needed and shared by
// everything that goes through it. Its methods may be called concurrently.
type Client struct {
	cfg  Config
	host string // of cfg.Server
	hash string // of cfg.Password
	pin  []byte
	log  *slog.Logger
	pool *pool

	refusedAt               atomic.Int64 // UnixNano, 0 = never
	refusedLog, connectsLog throttle
}

// New checks cfg and returns a Client. It does not connect yet.
func New(cfg Config) (*Client, error) {
	host, port, err := net.SplitHostPort(cfg.Server)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
		return nil, fmt.Errorf("server %q is not host:port", cfg.Server)
	}
	if cfg.Password == "" {
		return nil, errors.New("the password is missing")
	}
	switch cfg.Transport {
	case "":
		cfg.Transport = "tcp"
	case "tcp", "quic":
	case "ws":
		if !strings.HasPrefix(cfg.WSPath, "/") {
			return nil, fmt.Errorf("WebSocket path %q does not start with /", cfg.WSPath)
		}
	default:
		return nil, fmt.Errorf("transport %q is not tcp, ws or quic", cfg.Transport)
	}
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = "HelloChrome_Auto"
	}
	if _, ok := fingerprints[cfg.Fingerprint]; !ok {
		return nil, fmt.Errorf("unknown fingerprint %q", cfg.Fingerprint)
	}
	if cfg.Connections == 0 {
		cfg.Connections = 1
	}
	if cfg.StreamsPerConnection == 0 {
		cfg.StreamsPerConnection = 16
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = cfg.Connections + 15
	}
	if cfg.Connections < 0 || cfg.StreamsPerConnection < 0 || cfg.MaxConnections < cfg.Connections {
		return nil, errors.New("Connections, StreamsPerConnection and MaxConnections cannot be negative, nor MaxConnections less than Connections")
	}
	if cfg.KeepAlive == 0 {
		cfg.KeepAlive = 10 * time.Second
	}
	if cfg.ReceiveBuffer == 0 {
		cfg.ReceiveBuffer = transport.ClientReceiveBuffer
		if cfg.Transport == "quic" {
			cfg.ReceiveBuffer = transport.QUICReceiveBuffer
		}
	}
	if cfg.ReceiveBuffer < 2<<20 {
		return nil, fmt.Errorf("a ReceiveBuffer of %d bytes is less than 2 MiB", cfg.ReceiveBuffer)
	}
	c := &Client{cfg: cfg, host: host, hash: protocol.HashPassword(cfg.Password), log: cfg.Logger}
	if cfg.PinnedCertSHA256 != "" {
		cleanPin := strings.NewReplacer(":", "", " ", "").Replace(cfg.PinnedCertSHA256)
		c.pin, err = hex.DecodeString(cleanPin)
		if err != nil || len(c.pin) != 32 {
			return nil, errors.New("the pinned certificate fingerprint is not a SHA-256 in hex")
		}
	} else if cfg.SkipVerify {
		return nil, errors.New("the server would not be verified: SkipVerify requires PinnedCertSHA256")
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	idle := cfg.IdleTimeout
	switch {
	case idle == 0:
		idle = 5 * time.Minute
	case idle < 0:
		idle = 0
	}
	c.pool = newPool(cfg.Connections, cfg.MaxConnections, cfg.StreamsPerConnection, idle, c.connect)
	return c, nil
}

// Close ends everything that goes through c, including an attempt to connect,
// and returns when no connection to the server is left. That can take a few
// seconds if the server no longer takes anything.
func (c *Client) Close() error {
	c.pool.Close()
	return nil
}

// Reset drops the connections to the server and everything that goes through
// them; the next request connects anew, and so does one that is waiting for a
// connection. NetworkChanged does so only where it is necessary.
func (c *Client) Reset() {
	c.pool.reset()
	c.refusedAt.Store(0) // after that, nothing from before can set it
}

// Status describes a Client at one moment.
type Status struct {
	Connections int    // to the server
	Streams     int    // connections and UDP associations going through them
	Connects    uint64 // connections made so far
	// LastError is why the last attempt to connect failed, nil if it did not.
	LastError error
}

// Status returns the current status.
func (c *Client) Status() Status {
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	st := Status{Connects: p.connects, LastError: p.lastErr}
	for _, s := range p.sessions {
		if s.Healthy() {
			st.Connections++
			st.Streams += s.NumStreams()
		}
	}
	if st.LastError == nil && c.refusedRecently() {
		st.LastError = ErrRefused
	}
	return st
}

// refusedPause is how long nothing is sent after the server has refused the
// password. It refuses an address after 20 failures within 5 minutes, which one
// web page could otherwise cause.
const refusedPause = 30 * time.Second

// noteRefused is told the life of the pool in which the refused connection was
// made: what came before a Reset says nothing about the connections after it.
func (c *Client) noteRefused(life context.Context) {
	shouldLog := false
	c.pool.during(life, func() {
		c.refusedAt.Store(time.Now().UnixNano())
		shouldLog = c.refusedLog.allow(time.Minute)
	})
	if shouldLog {
		c.log.Error(ErrRefused.Error())
	}
}

func (c *Client) refusedRecently() bool {
	at := c.refusedAt.Load()
	return at != 0 && time.Since(time.Unix(0, at)) < refusedPause
}

// throttle limits how often a message that every request can cause is logged.
type throttle struct{ last atomic.Int64 }

func (t *throttle) allow(every time.Duration) bool {
	now, last := time.Now().UnixNano(), t.last.Load()
	return (last == 0 || now-last >= int64(every)) && t.last.CompareAndSwap(last, now)
}

// open opens a stream and sends its request.
func (c *Client) open(ctx context.Context, command byte, target protocol.Address) (stream, error) {
	st, err := c.pool.OpenStream(ctx)
	if err != nil {
		if !errors.Is(err, ErrRefused) && !errors.Is(err, ErrClosed) && ctx.Err() == nil && c.connectsLog.allow(10*time.Second) {
			c.log.Error("cannot reach the server", "err", err)
		}
		return nil, err
	}
	if err := request(ctx, st, command, target); err != nil {
		return nil, err
	}
	return st, nil
}

// request sends the request of a new stream, and closes the stream if that fails
// or ctx ends before. The session is already authenticated: a stream carries only
// the command and the address.
func request(ctx context.Context, st stream, command byte, target protocol.Address) error {
	stop := context.AfterFunc(ctx, func() { _ = st.SetWriteDeadline(time.Unix(1, 0)) })
	err := protocol.WriteRequest(st, &protocol.Request{Command: command, Address: target})
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		st.Close()
	}
	return err
}

func parseTarget(target string) (protocol.Address, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return protocol.Address{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return protocol.Address{}, fmt.Errorf("port %q is not a number up to 65535", port)
	}
	return protocol.ResolveAddress(host, uint16(n))
}

// Dial connects to target, "host:port", through the server.
//
// It returns before the server has reached target, which saves a round trip. A
// nil error therefore says that the request is on its way, not that target
// answers: if the server cannot reach it, the connection ends, and the first Read
// returns io.EOF or another error. Ping tells whether the server can be used.
//
// The connections share one to the server, so close those no longer needed. One
// that has much to read and is not read holds up others for up to a second over
// QUIC; dozens of them do over TCP and WebSocket.
func (c *Client) Dial(ctx context.Context, target string) (net.Conn, error) {
	addr, err := parseTarget(target)
	if err != nil {
		return nil, err
	}
	st, err := c.open(ctx, protocol.CmdConnect, addr)
	if err != nil {
		return nil, err
	}
	c.log.Debug("relay", "target", target)
	return &conn{ShapeConn: transport.NewShapeConn(st, true), target: tunnelAddr{"tcp", target}}, nil
}

// conn is a TCP connection through the server.
type conn struct {
	*transport.ShapeConn
	target tunnelAddr

	rmu    sync.Mutex // held by reads
	mu     sync.Mutex // held by writes and closes, which streams do not allow at once
	closed bool
}

// Read reads the padding behind the data too, in the background: whoever has
// got the answer it waited for may not read on, and what is not read takes room
// that all connections share.
func (c *conn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	n, err := c.ShapeConn.Read(b)
	if err == nil && c.AtPadding() {
		go func() {
			c.rmu.Lock()
			defer c.rmu.Unlock()
			_ = c.SkipPadding() // Read continues where this ends
		}()
	}
	return n, err
}

func (c *conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.ShapeConn.Write(b)
}

func (c *conn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.ShapeConn.CloseWrite()
}

func (c *conn) Close() error {
	_ = c.SetWriteDeadline(time.Unix(1, 0)) // ends a write in progress
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.closed = true
	if err := c.ShapeConn.Close(); err != io.ErrClosedPipe { // both ends had finished
		return err
	}
	return nil
}

func (c *conn) LocalAddr() net.Addr  { return tunnelAddr{"tcp", "phantom"} }
func (c *conn) RemoteAddr() net.Addr { return c.target }

type tunnelAddr struct{ network, addr string }

func (a tunnelAddr) Network() string { return a.network }
func (a tunnelAddr) String() string  { return a.addr }

// firstPayloadWait is how long a new connection waits for the app's first
// bytes before the stream is opened without them (the value Xray uses).
const firstPayloadWait = 100 * time.Millisecond

// openTimeout is how long a relayed connection waits for its stream: enough to
// connect to the server once, over WebSocket too.
const openTimeout = 30 * time.Second

var firstPayloadPool = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// Relay carries local, a connection accepted from an app, to target
// ("host:port") and returns when it has ended, or when ctx ends, which ends it at
// whatever point it is. The caller closes local.
//
// It is to be preferred to copying to and from Dial. It waits briefly for the
// app's first bytes (normally a TLS ClientHello or an HTTP request) so that
// they leave together with the stream's opening frames, in one TLS record,
// rather than behind a small record of their own. Protocols in which the server
// speaks first (SSH, SMTP) go ahead after firstPayloadWait. An app that closes
// without having sent anything costs no stream at all.
func (c *Client) Relay(ctx context.Context, local net.Conn, target string) error {
	addr, err := parseTarget(target)
	if err != nil {
		return err
	}
	bp := firstPayloadPool.Get().(*[]byte)
	release := func() {
		if bp != nil {
			firstPayloadPool.Put(bp)
			bp = nil
		}
	}
	defer release()
	local.SetReadDeadline(time.Now().Add(firstPayloadWait))
	n, err := local.Read(*bp)
	local.SetReadDeadline(time.Time{})
	// Not every net.Conn reports a timeout as os.ErrDeadlineExceeded.
	var ne net.Error
	if n == 0 && err != nil && !(errors.As(err, &ne) && ne.Timeout()) {
		if err == io.EOF {
			return nil
		}
		return err
	}
	opening, cancel := context.WithTimeout(ctx, openTimeout)
	st, err := c.open(opening, protocol.CmdConnect, addr)
	cancel()
	if err != nil {
		return err
	}
	defer st.Close()
	readDirectly(st)
	c.log.Debug("relay", "target", target)
	// Stream shaping (protocol 0.4): the start of every TCP stream is padded
	// so the website's TLS handshake inside does not show its sizes.
	sc := transport.NewShapeConn(st, true)
	if n > 0 {
		_ = sc.SetWriteDeadline(time.Now().Add(openTimeout))
		stop := context.AfterFunc(ctx, func() { _ = sc.SetWriteDeadline(time.Unix(1, 0)) })
		_, err := sc.Write((*bp)[:n])
		stopped := stop()
		_ = sc.SetWriteDeadline(time.Time{})
		if err != nil {
			if !stopped && ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	release() // not held for the life of the connection
	relay.Pipe(ctx, local, sc, relay.DefaultIdleTimeout)
	return ctx.Err()
}

// MaxDatagram is the largest UDP payload that is carried.
const MaxDatagram = protocol.MaxUDPPayloadLength

// PacketConn is a UDP association: one UDP socket on the server, through which
// datagrams go to any number of targets. The server ends it when it has been
// silent for 5 minutes.
type PacketConn struct {
	st stream
	br *bufio.Reader

	mu     sync.Mutex // as in conn
	closed bool
}

// ListenPacket opens a UDP association.
func (c *Client) ListenPacket(ctx context.Context) (*PacketConn, error) {
	any, err := protocol.ResolveAddress("0.0.0.0", 0) // the server ignores it
	if err != nil {
		return nil, err
	}
	st, err := c.open(ctx, protocol.CmdUDP, any)
	if err != nil {
		return nil, err
	}
	return newPacketConn(st), nil
}

func newPacketConn(st stream) *PacketConn {
	readDirectly(st) // there are no deadlines
	return &PacketConn{st: st, br: bufio.NewReaderSize(st, 16<<10)}
}

// WriteTo sends b to host, an IP address or a name, and port. It may be called
// concurrently.
func (p *PacketConn) WriteTo(b []byte, host string, port uint16) error {
	if len(b) > MaxDatagram {
		return fmt.Errorf("datagram of %d bytes is larger than %d", len(b), MaxDatagram)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	return protocol.WriteUDPPacket(p.st, host, port, b)
}

// ReadFrom reads the next datagram into b and returns its length and where it is
// from. What does not fit into b is lost; MaxDatagram bytes hold any. It must not
// be called concurrently. Close ends it.
func (p *PacketConn) ReadFrom(b []byte) (n int, host string, port uint16, err error) {
	from, payload, err := protocol.ReadUDPPacketInto(p.br, b)
	return len(payload), from.Host, from.Port, err
}

// Close ends the association, and with it reads and writes in progress.
func (p *PacketConn) Close() error {
	_ = p.st.SetWriteDeadline(time.Unix(1, 0))
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	p.closed = true
	return p.st.Close()
}

// Ping makes sure that the server can be reached and accepts the password,
// connecting if necessary, and returns how long a round trip to it takes.
//
// The server never confirms the password by itself, so Ping asks for a
// connection to 0.0.0.0, an address the server refuses without contacting
// anyone. Only a server that has accepted the password answers at all.
func (c *Client) Ping(ctx context.Context) (time.Duration, error) {
	addr, err := protocol.ResolveAddress("0.0.0.0", 1)
	if err != nil {
		return 0, err
	}
	st, err := c.pool.OpenStream(ctx)
	if err != nil {
		return 0, err
	}
	begin := time.Now()
	if err := request(ctx, st, protocol.CmdConnect, addr); err != nil {
		return 0, err
	}
	defer st.Close()
	defer context.AfterFunc(ctx, func() { _ = st.SetReadDeadline(time.Unix(1, 0)) })()
	if _, err := st.Read(make([]byte, 1)); err != nil && err != io.EOF {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return 0, err
	}
	return time.Since(begin), nil
}
