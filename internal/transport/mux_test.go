package transport

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// With smux v1 a stream whose reader is stalled eventually exhausts the
// session-wide buffer and freezes every other stream (head-of-line
// blocking). v2 has per-stream windows, so other streams keep flowing.
func holBlocked(t *testing.T, version int) bool {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	go func() {
		s, _, err := AcceptMuxSessionVersion(srv, byte(version))
		if err != nil {
			return
		}
		defer s.Close()
		// stream 1: firehose; stream 2: echo
		st1, err := s.AcceptStream()
		if err != nil {
			return
		}
		go func() {
			buf := make([]byte, 32<<10)
			for {
				if _, err := st1.Write(buf); err != nil {
					return
				}
			}
		}()
		st2, err := s.AcceptStream()
		if err != nil {
			return
		}
		io.Copy(st2, st2)
	}()

	sess, err := NewMuxSessionVersion(cli, version)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	st1, _ := sess.OpenStream()
	st1.Write([]byte{0}) // open it; then never read
	time.Sleep(300 * time.Millisecond)

	st2, _ := sess.OpenStream()
	st2.SetDeadline(time.Now().Add(1 * time.Second))
	if _, err := st2.Write([]byte("ping")); err != nil {
		return true
	}
	buf := make([]byte, 4)
	_, err = io.ReadFull(st2, buf)
	return err != nil
}

func TestMuxV2AvoidsHeadOfLineBlocking(t *testing.T) {
	if holBlocked(t, 2) {
		t.Fatal("v2: a stalled stream blocked an unrelated stream")
	}
	t.Logf("v1 head-of-line blocked: %v (expected true; documents why v2 exists)", holBlocked(t, 1))
}

// NewMuxSession and AcceptMuxSession must always speak the same version.
func TestMuxHelpersAgree(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()
	go func() {
		s, err := AcceptMuxSession(srv)
		if err != nil {
			return
		}
		st, err := s.AcceptStream()
		if err != nil {
			return
		}
		io.Copy(st, st)
	}()
	sess, err := NewMuxSession(cli, ClientReceiveBuffer)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(2 * time.Second))
	st.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("helpers disagree on smux version: %v", err)
	}
}

// Closing a stream fails the peer's pending write if the peer was still
// sending, and does nothing to a stream that ended normally or to the session.
func TestMuxStreamAbandoned(t *testing.T) {
	a, b := net.Pipe()
	ca, cb := NewCoalesceConn(a), NewCoalesceConn(b)
	cli, err := NewMuxSession(ca, ClientReceiveBuffer)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := AcceptMuxSession(cb)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	open := func() (*MuxStream, *MuxStream) {
		t.Helper()
		c, err := cli.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("x"))
		s, err := srv.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		io.ReadFull(s, make([]byte, 1))
		return NewMuxStream(c, ca), NewMuxStream(s, cb)
	}

	c, s := open()
	failed := make(chan error, 1)
	go func() {
		_, err := s.Write(make([]byte, 8<<20)) // far beyond the window
		failed <- err
	}()
	if _, err := io.ReadFull(c, make([]byte, 100<<10)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case err := <-failed:
		if !errors.Is(err, smux.ErrConsumed) {
			t.Errorf("abandoned stream: %v, want ErrConsumed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("write to an abandoned stream still blocks")
	}
	s.Close()

	// The session goes on, and an ordinary end delivers everything.
	c, s = open()
	go func() { s.Write([]byte("all of it")); s.Close() }()
	if got, err := io.ReadAll(struct{ io.Reader }{c}); string(got) != "all of it" || err != nil {
		t.Fatalf("got %q, %v", got, err)
	}
	c.Close()
	if cli.IsClosed() || srv.IsClosed() {
		t.Fatal("session closed")
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// A failure to tell the peer is reported.
func TestMuxStreamCloseReportsFailure(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b)
	sess, err := NewMuxSession(a, ClientReceiveBuffer)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	want := errors.New("no way out")
	if err := NewMuxStream(st, failingWriter{want}).Close(); err != want {
		t.Fatalf("Close: %v, want %v", err, want)
	}
}
