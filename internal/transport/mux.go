package transport

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
)

// ClientMuxVersion is the smux protocol version phantom-client speaks.
const ClientMuxVersion = 2

// MuxConfig returns the smux configuration shared by client and server.
//
// version 1 is the original protocol (session-wide flow control only): a
// single slow consumer can fill the 4 MiB session buffer and stall every
// other stream on the connection (head-of-line blocking). version 2 adds
// per-stream flow control. The per-stream window is raised from smux's
// 64 KiB default to 1 MiB: with v2 a 64 KiB window caps one stream at
// 64 KiB per RTT (~320 KiB/s at 200 ms), which is far below what a
// typical long-haul link can carry.
func MuxConfig(version int) *smux.Config {
	cfg := smux.DefaultConfig()
	if version == 2 {
		cfg.Version = 2
	}
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxReceiveBuffer = 4 * 1024 * 1024
	cfg.MaxStreamBuffer = 1024 * 1024
	return cfg
}

// How much a session may hold of what its streams have not read yet. A stream
// whose reader has stopped (a paused video, an app the system has suspended)
// keeps up to MaxStreamBuffer here, and when the limit is reached nothing more
// is read from the connection: every other stream stops as well. With 4 MiB, 5 or 6
// paused downloads blocked everything. The memory is used only while there are
// such streams. The limit is local: the peer does not learn it.
const (
	ClientReceiveBuffer = 64 << 20
	ServerReceiveBuffer = 16 << 20 // stalled uploads are rare, and it is per user
)

// NewMuxSession initializes a client-side smux multiplexing session over a
// connection. It holds up to buffer bytes, normally ClientReceiveBuffer, that its
// streams have not read.
func NewMuxSession(conn net.Conn, buffer int) (*smux.Session, error) {
	cfg := MuxConfig(ClientMuxVersion)
	cfg.KeepAliveDisabled = true // see PulseConn
	cfg.MaxReceiveBuffer = buffer
	return smux.Client(conn, cfg)
}

// NewMuxSessionVersion is NewMuxSession with an explicit smux protocol version.
func NewMuxSessionVersion(conn net.Conn, version int) (*smux.Session, error) {
	return smux.Client(conn, MuxConfig(version))
}

// ErrUnknownMuxVersion is returned when the first byte is not a smux version.
var ErrUnknownMuxVersion = errors.New("transport: not a supported smux version")

// AcceptMuxSession initializes a server-side smux multiplexing session over a connection.
// It speaks the same version as NewMuxSession so the pair always matches.
func AcceptMuxSession(conn net.Conn) (*smux.Session, error) {
	sess, _, err := AcceptMuxSessionVersion(conn, ClientMuxVersion)
	return sess, err
}

// AcceptMuxSessionVersion starts a server-side session for the smux protocol
// version announced by the peer's first frame byte (1 or 2). Detecting it
// per connection keeps the server tolerant of v1 peers at no cost. The PulseConn
// is nil for version 1, whose peers expect smux's own keep-alive.
func AcceptMuxSessionVersion(conn net.Conn, firstByte byte) (*smux.Session, *PulseConn, error) {
	switch firstByte {
	case 1: // no limit per stream, so the session's is all there is
		sess, err := smux.Server(conn, MuxConfig(1))
		return sess, nil, err
	case 2:
		cfg := MuxConfig(2)
		cfg.KeepAliveDisabled = true
		cfg.MaxReceiveBuffer = ServerReceiveBuffer
		p := NewPulseConn(conn, 2)
		sess, err := smux.Server(p, cfg)
		return sess, p, err
	default:
		return nil, nil, ErrUnknownMuxVersion
	}
}

// MuxStream is a stream of an smux version 2 session that tells the peer when
// it is abandoned.
//
// smux ends a stream with one kind of frame, whether the sender is only done
// writing or has gone for good. A peer that keeps writing therefore cannot
// know that nobody reads any more: a cancelled download held its connection
// to the target, blocked on the full window, until the idle timeout.
//
// Closing a MuxStream before the peer's end of stream was read sends one more
// frame: a window update that claims more bytes than the peer can have sent.
// The peer's smux fails the stream's writes for it (ErrConsumed) and leaves
// the session alone.
//
// That is how smux 1.5.58 behaves, not something it promises. Before moving to
// another version, TestMuxStreamAbandoned and TestSharedSession (in
// cmd/phantom-server) must pass with it.
type MuxStream struct {
	*smux.Stream
	conn     io.Writer
	received atomic.Uint32
	ended    atomic.Bool // read up to the peer's end of stream
	once     sync.Once
}

// NewMuxStream wraps st. conn is the connection the session writes to; its
// Write must be safe for concurrent use, one frame per call.
func NewMuxStream(st *smux.Stream, conn io.Writer) *MuxStream {
	return &MuxStream{Stream: st, conn: conn}
}

func (s *MuxStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	s.received.Add(uint32(n))
	if err == io.EOF {
		s.ended.Store(true)
	}
	return n, deadlineError(err)
}

// Write may still read b after it has returned an error: smux leaves a frame that
// has timed out in its queue. b must not be used for anything else then.
func (s *MuxStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	return n, deadlineError(err)
}

// deadlineError replaces smux's own timeout error by the one that net.Conn
// promises.
func deadlineError(err error) error {
	if err == smux.ErrTimeout {
		return os.ErrDeadlineExceeded
	}
	return err
}

// Close closes the stream. The error includes a failure to tell the peer.
func (s *MuxStream) Close() error {
	err := s.Stream.Close()
	s.once.Do(func() {
		if s.ended.Load() {
			return
		}
		// Beyond anything the window (MaxStreamBuffer) allows, yet positive
		// in smux's 32-bit modular arithmetic.
		f := [16]byte{0: 2, 1: 4, 2: 8} // version, UPD, length
		binary.LittleEndian.PutUint32(f[4:], s.ID())
		binary.LittleEndian.PutUint32(f[8:], s.received.Load()+1<<30)
		if _, werr := s.conn.Write(f[:]); err == nil {
			err = werr
		}
	})
	return err
}
