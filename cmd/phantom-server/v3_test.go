package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/protocol"
)

// v2.0.x: anyone could open an smux session without a password, so one smux
// frame told the server apart from a web server, and one address could hold
// unlimited sessions. Now everything before a valid header is the website.
func TestV3NoSessionWithoutPassword(t *testing.T) {
	h := startServer(t, 1000)
	for name, probe := range map[string][]byte{
		"smux v2 NOP":            {2, 3, 0, 0, 0, 0, 0, 0},
		"smux v1 SYN":            {1, 0, 0, 0, 1, 0, 0, 0},
		"random bytes from 0x02": append([]byte{2, 9}, bytes.Repeat([]byte{0xab}, 62)...),
	} {
		c, err := tls.Dial("tcp", h.addr, h.tlsCli)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c.Write(probe)
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 8)
		_, err = io.ReadFull(c, buf)
		c.Close()
		if err != nil || string(buf) != "FALLBACK" {
			t.Fatalf("%s: got %q %v, want the website", name, buf, err)
		}
		if d := time.Since(start); d > handshakeTimeout/2 {
			t.Fatalf("%s: website answered after %v", name, d)
		}
	}
}

func echoUDP(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			pc.WriteToUDP(b[:n], from)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

// trojan-go (and compatible clients) "mux": CMD 0x7f, smux v1, and
// CMD + address ("simplesocks") at the start of every stream.
func TestV3TrojanGoMux(t *testing.T) {
	h := startServer(t, 1000)
	udpPort := echoUDP(t)
	for _, cmd := range []byte{protocol.CmdMux, protocol.CmdConnect} { // trojan-go servers accept both
		c, err := tls.Dial("tcp", h.addr, h.tlsCli)
		if err != nil {
			t.Fatal(err)
		}
		hdr, _ := protocol.AppendHeader(nil, &protocol.Header{PasswordHash: protocol.HashPassword(testPassword),
			Request: protocol.Request{Command: cmd, Address: protocol.MuxAddress}})
		c.Write(hdr)
		sess, err := smux.Client(c, smux.DefaultConfig()) // version 1, as trojan-go
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				st, err := sess.OpenStream()
				if err != nil {
					t.Error(err)
					return
				}
				defer st.Close()
				st.SetDeadline(time.Now().Add(3 * time.Second))
				msg := fmt.Sprintf("tg-%d", i)
				st.Write(append(request("127.0.0.1", h.echoPort), msg...))
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(st, got); err != nil || string(got) != msg {
					t.Errorf("cmd %#x stream %d: %q %v", cmd, i, got, err)
				}
			}(i)
		}
		wg.Wait()

		// UDP inside the session: CMD 0x03, then Trojan-framed datagrams.
		st, _ := sess.OpenStream()
		st.SetDeadline(time.Now().Add(3 * time.Second))
		st.Write([]byte{protocol.CmdUDP, protocol.AtypIPv4, 0, 0, 0, 0, 0, 0})
		protocol.WriteUDPPacket(st, "127.0.0.1", udpPort, []byte("dns?"))
		pkt, err := protocol.ReadUDPPacket(st)
		if err != nil || string(pkt.Payload) != "dns?" || pkt.Address.Port != udpPort {
			t.Fatalf("cmd %#x udp: %v %v", cmd, pkt, err)
		}
		st.Close()
		sess.Close()
	}
}

// --- sing-mux (sing-box / mihomo multiplex) ---

func singDial(t *testing.T, h *harness, version, proto byte, padding bool) net.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", h.addr, h.tlsCli)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	req := header(testPassword, singMuxDomain, 444)
	req = append(req, version, proto)
	if version == 1 {
		if padding {
			req = append(req, 1, 0x01, 0x10) // padding on, 272 bytes of it
			req = append(req, make([]byte, 0x110)...)
		} else {
			req = append(req, 0)
		}
	}
	c.Write(req)
	if padding {
		return &singPaddingConn{Conn: c} // the framing is symmetric
	}
	return c
}

func singStreamRequest(flags uint16, host string, port uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, flags)
	addr, _ := protocol.ResolveAddress(host, port)
	b, _ = protocol.AppendAddress(b, addr)
	return b
}

// singRoundTrip runs TCP, UDP and UDP-with-addresses streams over open.
func singRoundTrip(t *testing.T, h *harness, open func() net.Conn) {
	t.Helper()
	udpPort := echoUDP(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := open()
			if st == nil {
				return
			}
			defer st.Close()
			st.SetDeadline(time.Now().Add(5 * time.Second))
			msg := fmt.Sprintf("sing-%d-%s", i, strings.Repeat("y", 3000))
			st.Write(append(singStreamRequest(0, "127.0.0.1", h.echoPort), msg...))
			got := make([]byte, 1+len(msg))
			if _, err := io.ReadFull(st, got); err != nil || got[0] != singStatusOK || string(got[1:]) != msg {
				t.Errorf("tcp stream %d: status %v %v", i, got[:1], err)
			}
		}(i)
	}
	wg.Wait()

	// UDP to a fixed destination: LEN | PAYLOAD.
	st := open()
	if st == nil {
		t.FailNow()
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	st.Write(append(singStreamRequest(singFlagUDP, "127.0.0.1", udpPort), 0, 4, 'p', 'i', 'n', 'g'))
	r := bufio.NewReader(st)
	if s, _ := r.ReadByte(); s != singStatusOK {
		t.Fatalf("udp status %d", s)
	}
	var c singUDP
	if _, p, err := c.read(r, make([]byte, 2048)); err != nil || string(p) != "ping" {
		t.Fatalf("udp: %q %v", p, err)
	}
	st.Close()

	// UDP with per-packet addresses: ADDR | LEN | PAYLOAD.
	st = open()
	if st == nil {
		t.FailNow()
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	st.Write(singStreamRequest(singFlagUDP|singFlagAddr, "0.0.0.0", 0))
	var ac singAddrUDP
	ac.write(st, protocol.Address{Type: protocol.AtypIPv4, Host: "127.0.0.1", Port: udpPort}, []byte("pong"))
	r = bufio.NewReader(st)
	if s, _ := r.ReadByte(); s != singStatusOK {
		t.Fatalf("udp-addr status %d", s)
	}
	if a, p, err := ac.read(r, make([]byte, 2048)); err != nil || string(p) != "pong" || a.Port != udpPort {
		t.Fatalf("udp-addr: %v %q %v", a, p, err)
	}
	st.Close()
}

func TestV3SingMuxSmux(t *testing.T) {
	h := startServer(t, 1000)
	for _, tc := range []struct {
		name    string
		version byte
		padding bool
	}{{"v0", 0, false}, {"v1", 1, false}, {"v1+padding", 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			conn := singDial(t, h, tc.version, singProtoSmux, tc.padding)
			cfg := smux.DefaultConfig()
			cfg.KeepAliveDisabled = true // as sing-mux
			sess, err := smux.Client(conn, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			singRoundTrip(t, h, func() net.Conn {
				st, err := sess.OpenStream()
				if err != nil {
					t.Error(err)
					return nil
				}
				return st
			})
		})
	}
}

// h2mux is sing-box's default multiplexing protocol.
func TestV3SingMuxH2(t *testing.T) {
	h := startServer(t, 1000)
	for _, padding := range []bool{false, true} {
		var version byte
		if padding {
			version = 1
		}
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		tr := &http.Transport{
			Protocols: &protocols,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return singDial(t, h, version, singProtoH2, padding), nil
			},
		}
		singRoundTrip(t, h, func() net.Conn {
			pr, pw := io.Pipe()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodConnect, "http://localhost", pr)
			// Like sing-mux: the stream can be written to at once, the
			// response is awaited by the first Read.
			st := &h2ClientStream{w: pw, ready: make(chan struct{})}
			go func() {
				defer close(st.ready)
				resp, err := tr.RoundTrip(req)
				if err != nil || resp.StatusCode != 200 {
					t.Errorf("h2mux open: %v %v", resp, err)
					st.r = io.NopCloser(strings.NewReader(""))
					return
				}
				st.r = resp.Body
			}()
			return st
		})
		tr.CloseIdleConnections()
	}
}

type h2ClientStream struct {
	r     io.ReadCloser // valid once ready is closed
	w     *io.PipeWriter
	ready chan struct{}
}

func (s *h2ClientStream) Read(b []byte) (int, error)       { <-s.ready; return s.r.Read(b) }
func (s *h2ClientStream) Write(b []byte) (int, error)      { return s.w.Write(b) }
func (s *h2ClientStream) Close() error                     { s.w.Close(); <-s.ready; return s.r.Close() }
func (s *h2ClientStream) LocalAddr() net.Addr              { return nil }
func (s *h2ClientStream) RemoteAddr() net.Addr             { return nil }
func (s *h2ClientStream) SetDeadline(time.Time) error      { return nil }
func (s *h2ClientStream) SetReadDeadline(time.Time) error  { return nil }
func (s *h2ClientStream) SetWriteDeadline(time.Time) error { return nil }

func TestV3SingMuxRefusals(t *testing.T) {
	h := startServer(t, 1000)

	// yamux would need another dependency: refused at once.
	c := singDial(t, h, 0, singProtoYamux, false)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("yamux: %v", err)
	}

	conn := singDial(t, h, 0, singProtoSmux, false)
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true
	sess, _ := smux.Client(conn, cfg)
	defer sess.Close()

	// TCP Brutal: "not enabled", as a sing-box server without it answers.
	st, _ := sess.OpenStream()
	st.SetDeadline(time.Now().Add(3 * time.Second))
	st.Write(append(singStreamRequest(0, singBrutalDomain, 0), 0, 0, 0, 0, 0, 1, 0, 0))
	b, _ := io.ReadAll(st)
	if len(b) < 3 || b[0] != singStatusOK || b[1] != 0 || !strings.Contains(string(b), "not enabled") {
		t.Fatalf("brutal: %q", b)
	}

	// A target that cannot be reached: status 1 + message.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	st, _ = sess.OpenStream()
	st.SetDeadline(time.Now().Add(15 * time.Second))
	st.Write(singStreamRequest(0, "127.0.0.1", port))
	b, _ = io.ReadAll(st)
	if len(b) < 2 || b[0] != singStatusError {
		t.Fatalf("dial error: %q", b)
	}
}

// The status byte goes out even when the target sends nothing before
// closing (otherwise the client reports a protocol error, not EOF).
func TestV3SingMuxStatusWithoutData(t *testing.T) {
	h := startServer(t, 1000)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	conn := singDial(t, h, 0, singProtoSmux, false)
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true
	sess, _ := smux.Client(conn, cfg)
	defer sess.Close()
	st, _ := sess.OpenStream()
	st.SetDeadline(time.Now().Add(3 * time.Second))
	st.Write(singStreamRequest(0, "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port)))
	b, _ := io.ReadAll(st)
	if !bytes.Equal(b, []byte{singStatusOK}) {
		t.Fatalf("got %q, want just the status byte", b)
	}
}

func TestV3PaddingConnRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	pa, pb := &singPaddingConn{Conn: a}, &singPaddingConn{Conn: b}
	var want bytes.Buffer
	go func() {
		for i := 0; i < 40; i++ { // crosses the 16 padded writes
			msg := bytes.Repeat([]byte{byte(i)}, i*37)
			pa.Write(msg)
		}
		pa.Close()
	}()
	for i := 0; i < 40; i++ {
		want.Write(bytes.Repeat([]byte{byte(i)}, i*37))
	}
	got, _ := io.ReadAll(pb)
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("padding round trip: %d bytes, want %d", len(got), want.Len())
	}
}

// countConn counts the bytes received.
type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	return n, err
}

// The first answer of every Trojan stream is as large as a web response,
// whatever the website sent, and the client sees none of the padding.
func TestTrojanFirstAnswerPadded(t *testing.T) {
	h := startServer(t, 1000)
	const msg = "a small answer"
	h2 := func(c net.Conn) net.Conn {
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		tr := &http.Transport{Protocols: &protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }}
		pr, pw := io.Pipe()
		req, _ := http.NewRequest(http.MethodConnect, "http://localhost", pr)
		st := &h2ClientStream{w: pw, ready: make(chan struct{})}
		go func() {
			defer close(st.ready)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Error(err)
				st.r = io.NopCloser(strings.NewReader(""))
				return
			}
			st.r = resp.Body
		}()
		return st
	}
	mux := func(c net.Conn) net.Conn {
		cfg := smux.DefaultConfig()
		cfg.KeepAliveDisabled = true
		sess, err := smux.Client(c, cfg)
		if err != nil {
			t.Fatal(err)
		}
		st, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	sing := func(proto byte) []byte { return append(header(testPassword, singMuxDomain, 444), 0, proto) }
	for _, tc := range []struct {
		name  string
		hello []byte                  // starts the connection
		open  func(net.Conn) net.Conn // nil: the connection is the stream
		req   []byte                  // starts the stream
		want  string
	}{
		{"plain", nil, nil, header(testPassword, "127.0.0.1", h.echoPort), msg},
		{"trojan-go mux", header(testPassword, protocol.MuxAddress.Host, 0), mux, request("127.0.0.1", h.echoPort), msg},
		{"sing-mux smux", sing(singProtoSmux), mux, singStreamRequest(0, "127.0.0.1", h.echoPort), "\x00" + msg},
		{"sing-mux h2mux", sing(singProtoH2), h2, singStreamRequest(0, "127.0.0.1", h.echoPort), "\x00" + msg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := net.Dial("tcp", h.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			var got atomic.Int64
			c := tls.Client(&countConn{raw, &got}, h.tlsCli)
			if err := c.Handshake(); err != nil {
				t.Fatal(err)
			}
			c.Write(tc.hello)
			st := net.Conn(c)
			if tc.open != nil {
				st = tc.open(c)
			}
			st.Write(append(tc.req, msg...))
			b := make([]byte, len(tc.want))
			if _, err := io.ReadFull(st, b); err != nil || string(b) != tc.want {
				t.Fatalf("got %q, %v", b, err)
			}
			// The rest of the padding may still be under way.
			for i := 0; i < 100 && got.Load() < 7000; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if n := got.Load(); n < 7000 {
				t.Errorf("only %d bytes on the wire", n)
			}
		})
	}
}

// A client that waits for the response before it sends its request is not
// left waiting for data that cannot come.
func TestSingMuxH2HeaderWithoutData(t *testing.T) {
	h := startServer(t, 1000)
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &protocols, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return singDial(t, h, 0, singProtoH2, false), nil
	}}
	defer tr.CloseIdleConnections()
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "http://localhost", pr)
	resp, err := tr.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	resp.Body.Close()
}

// UDP is not padded: every DNS query would cost a web page's worth of data.
func TestTrojanMuxUDPNotPadded(t *testing.T) {
	h := startServer(t, 1000)
	udpPort := echoUDP(t)
	raw, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	var got atomic.Int64
	c := tls.Client(&countConn{raw, &got}, h.tlsCli)
	defer c.Close()
	c.Write(append(header(testPassword, singMuxDomain, 444), 0, singProtoSmux))
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true
	sess, err := smux.Client(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	st.Write(append(singStreamRequest(singFlagUDP, "127.0.0.1", udpPort), 0, 4, 'p', 'i', 'n', 'g'))
	b := make([]byte, 7) // status, length, payload
	if _, err := io.ReadFull(st, b); err != nil || string(b[3:]) != "ping" {
		t.Fatalf("%q %v", b, err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := got.Load(); n > 4000 {
		t.Errorf("%d bytes on the wire for one datagram", n)
	}
}
