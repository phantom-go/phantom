package protocol_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/transport"
)

// slowConn takes nothing while mu is held, like the connection to a client on a
// bad network.
type slowConn struct {
	net.Conn
	mu sync.Mutex
}

func (c *slowConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.Write(b)
}

// What is written to a stream that ends is not mixed with what is written to
// others afterwards, although smux sends the frame only later: another client may
// be on the other side. (PH-064)
func TestFailedWriteIsNotMixed(t *testing.T) {
	udp := func(w io.Writer, text string) error {
		return protocol.WriteUDPPacket(w, "192.0.2.1", 53, bytes.Repeat([]byte(text), 1000/len(text)))
	}
	request := func(w io.Writer, text string) error {
		return protocol.WriteRequest(w, &protocol.Request{Command: protocol.CmdConnect,
			Address: protocol.Address{Type: protocol.AtypDomain, Host: string(bytes.Repeat([]byte(text), 200/len(text))), Port: 1}})
	}
	header := func(w io.Writer, text string) error {
		return protocol.WriteHeader(w, &protocol.Header{PasswordHash: protocol.HashPassword("x"), Request: protocol.Request{Command: protocol.CmdConnect,
			Address: protocol.Address{Type: protocol.AtypDomain, Host: string(bytes.Repeat([]byte(text), 200/len(text))), Port: 1}}})
	}
	for name, write := range map[string]func(io.Writer, string) error{"UDP": udp, "request": request, "header": header} {
		timeouts := 0
		for range 10 {
			near, far := net.Pipe()
			slow := &slowConn{Conn: near}
			sess, err := smux.Server(slow, transport.MuxConfig(2))
			if err != nil {
				t.Fatal(err)
			}
			client, err := smux.Client(far, transport.MuxConfig(2))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			st, err := sess.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			stream := transport.NewMuxStream(st, slow)
			slow.mu.Lock()
			go stream.Write([]byte("-")) // keeps the connection busy
			time.Sleep(5 * time.Millisecond)
			stream.SetWriteDeadline(time.Now())
			if err := write(stream, "own"); errors.Is(err, os.ErrDeadlineExceeded) {
				timeouts++
			}
			for range 100 { // to other clients, meanwhile
				if err := write(io.Discard, "secret"); err != nil {
					t.Fatal(err)
				}
			}
			slow.mu.Unlock()
			got.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if data, _ := io.ReadAll(got); bytes.Contains(data, []byte("secret")) {
				t.Errorf("%s: a client received what was written to another", name)
			}
			client.Close()
			sess.Close()
		}
		if timeouts == 0 {
			t.Errorf("%s: no write has timed out", name)
		}
	}
}
