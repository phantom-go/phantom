package client

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

type deadlineFailureConn struct {
	net.Conn
	failClear bool
	failure   error
	closed    bool
}

func (c *deadlineFailureConn) SetDeadline(d time.Time) error {
	if d.IsZero() == c.failClear {
		return c.failure
	}
	return c.Conn.SetDeadline(d)
}

func (c *deadlineFailureConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}

func TestHandshakeDeadlineFailure(t *testing.T) {
	cfg, _ := fakeServer(t, func(c net.Conn) { c.(*tls.Conn).Handshake() })
	client := newClient(t, cfg)
	for _, clearDeadline := range []bool{false, true} {
		raw, err := net.DialTimeout("tcp", cfg.Server, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		c := &deadlineFailureConn{Conn: raw, failClear: clearDeadline, failure: errors.New("deadline failed")}
		got, err := client.handshakeUTLS(t.Context(), c, nil)
		if got != nil || !errors.Is(err, c.failure) || !c.closed {
			t.Errorf("clear=%t: conn=%T, err=%v, closed=%t", clearDeadline, got, err, c.closed)
		}
	}
}
