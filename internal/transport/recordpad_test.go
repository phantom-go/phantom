package transport

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/phantom-go/phantom/internal/testcert"
)

// tapConn records what the peer sent.
type tapConn struct {
	net.Conn
	mu  sync.Mutex
	got []byte
}

func (c *tapConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.got = append(c.got, b[:n]...)
	c.mu.Unlock()
	return n, err
}

// records returns the payload sizes of the records in the capture from off.
func (c *tapConn) records(t *testing.T, off int) (sizes []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for b := c.got[off:]; len(b) > 0; {
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+n {
			t.Fatal("capture ends inside a record")
		}
		sizes = append(sizes, n)
		b = b[5+n:]
	}
	return sizes
}

func (c *tapConn) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

type padPair struct {
	cli *tls.Conn
	srv *tls.Conn
	tap *tapConn
	ok  bool // PadRecords
}

func newPadPair(t *testing.T, ln net.Listener, cfg *tls.Config) *padPair {
	t.Helper()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p := &padPair{tap: &tapConn{Conn: raw}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		p.srv = c.(*tls.Conn)
		// One byte from the client, as after a Trojan request.
		if _, err := io.ReadFull(p.srv, make([]byte, 1)); err == nil {
			p.ok = PadRecords(NewRewindConn(p.srv))
		}
	}()
	p.cli = tls.Client(p.tap, cfg)
	if _, err := p.cli.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	<-done
	t.Cleanup(func() { p.cli.Close(); p.srv.Close() })
	return p
}

func padListenerForTest(t *testing.T) net.Listener {
	ln, err := ListenTLS("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:                []tls.Certificate{testcert.Get(t)},
		DynamicRecordSizingDisabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// The first records grow to the size of a web response, the client sees
// exactly the data that was written, and later records are left alone.
func TestPadRecords(t *testing.T) {
	ln := padListenerForTest(t)
	for range 20 {
		p := newPadPair(t, ln, &tls.Config{InsecureSkipVerify: true})
		if !p.ok {
			t.Fatal("padding refused on a TLS 1.3 connection")
		}
		var want []byte
		for i := range 40 {
			msg := make([]byte, 100+i)
			rand.Read(msg)
			want = append(want, msg...)
			if _, err := p.srv.Write(msg); err != nil {
				t.Fatal(err)
			}
		}
		big := make([]byte, 100<<10)
		rand.Read(big)
		want = append(want, big...)
		go func() { p.srv.Write(big); p.srv.CloseWrite() }()
		// Up to the first byte of data the client has read the handshake.
		first := make([]byte, 1)
		if _, err := io.ReadFull(p.cli, first); err != nil {
			t.Fatal(err)
		}
		rest, err := io.ReadAll(p.cli)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(append(first, rest...), want) {
			t.Fatal("data damaged")
		}
	}
}

func TestPadRecordsSizes(t *testing.T) {
	ln := padListenerForTest(t)
	const overhead = 1 + 16 // content type, authentication tag
	for range 50 {
		p := newPadPair(t, ln, &tls.Config{InsecureSkipVerify: true})
		// Read one plain message first so the capture is past the handshake.
		buf := make([]byte, 4096)
		p.srv.Write(buf[:10])
		io.ReadFull(p.cli, buf[:10])
		total := p.tap.records(t, 0)
		first := total[len(total)-1] - overhead
		if first < 8000 || first > maxRecordPayload {
			t.Fatalf("first record carries %d bytes, want 8000 to 16384", first)
		}
		for range 8 { // the budget is at most 64000 bytes: long used up
			p.srv.Write(buf[:10])
			io.ReadFull(p.cli, buf[:10])
		}
		off := p.tap.len()
		p.srv.Write(buf[:10])
		io.ReadFull(p.cli, buf[:10])
		if last := p.tap.records(t, off); len(last) != 1 || last[0] != 10+overhead {
			t.Fatalf("padding did not end: %v", last)
		}
	}
}

// Session tickets still work, although every connection has its own config.
func TestPadRecordsResumption(t *testing.T) {
	ln := padListenerForTest(t)
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: "x", ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	for i := range 3 {
		p := newPadPair(t, ln, cfg)
		b := make([]byte, 5)
		p.srv.Write([]byte("hello"))
		if _, err := io.ReadFull(p.cli, b); err != nil || string(b) != "hello" {
			t.Fatalf("connection %d: %q %v", i, b, err)
		}
		if got := p.cli.ConnectionState().DidResume; got != (i > 0) {
			t.Fatalf("connection %d: resumed = %v", i, got)
		}
	}
}

func TestPadRecordsNotOnTLS12(t *testing.T) {
	p := newPadPair(t, padListenerForTest(t), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if p.ok {
		t.Fatal("padding claimed on TLS 1.2")
	}
	b := make([]byte, 5)
	p.srv.Write([]byte("hello"))
	if _, err := io.ReadFull(p.cli, b); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
}

// sealRecord encrypts a record the way crypto/tls does.
func sealRecord(a cipher.AEAD, nonce, data []byte, typ byte) []byte {
	h := []byte{recordAppData, 3, 3, 0, 0}
	binary.BigEndian.PutUint16(h[3:], uint16(len(data)+1+a.Overhead()))
	return a.Seal(h, nonce, append(bytes.Clone(data), typ), h[:recordHeader])
}

// Every TLS 1.3 cipher suite, starting at any record number; anything that is
// not an ordinary data record under our key goes out unchanged.
func TestRecordPadder(t *testing.T) {
	for suite, size := range map[uint16]int{
		tls.TLS_AES_128_GCM_SHA256: 32, tls.TLS_AES_256_GCM_SHA384: 48, tls.TLS_CHACHA20_POLY1305_SHA256: 32,
	} {
		secret := make([]byte, size)
		rand.Read(secret)
		p, err := newRecordPadder(suite, secret, 20000)
		if err != nil {
			t.Fatal(err)
		}
		for seq := uint64(3); seq < 5; seq++ {
			rec := sealRecord(p.aead, p.nonce(seq), []byte("data"), recordAppData)
			out := p.pad(rec)
			inner, err := p.aead.Open(nil, p.nonce(seq), out[recordHeader:], out[:recordHeader])
			if err != nil {
				t.Fatalf("suite %x: %v", suite, err)
			}
			if want := map[uint64]int{3: maxRecordPayload, 4: 20000 - maxRecordPayload}[seq]; len(inner) != want+1 {
				t.Fatalf("suite %x: record %d has %d bytes, want %d", suite, seq, len(inner), want+1)
			}
			if got := bytes.TrimRight(inner, "\x00"); string(got) != "data\x17" {
				t.Fatalf("suite %x: %q", suite, got)
			}
		}
		if p.budget != 0 {
			t.Fatalf("budget left: %d", p.budget)
		}
		other := make([]byte, size)
		for name, rec := range map[string][]byte{
			"alert": sealRecord(p.aead, p.nonce(0), []byte{1, 0}, 21),
			"other key": func() []byte {
				q, _ := newRecordPadder(suite, other, 1)
				return sealRecord(q.aead, q.nonce(0), []byte("data"), recordAppData)
			}(),
			"truncated": sealRecord(p.aead, p.nonce(0), []byte("data"), recordAppData)[:20],
			"short":     {recordAppData, 3},
			"empty":     {},
		} {
			q, _ := newRecordPadder(suite, secret, 20000)
			if out := q.pad(rec); !bytes.Equal(out, rec) || q.budget != 0 {
				t.Errorf("suite %x: %s record was changed", suite, name)
			}
		}
	}
	if _, err := newRecordPadder(tls.TLS_AES_128_GCM_SHA256, nil, 1); err == nil {
		t.Error("accepted a missing secret")
	}
}

// faultConn records every record handed to the socket and fails one write at
// random: with nothing sent, or after a part of it.
type faultConn struct {
	net.Conn
	armed    bool
	failAt   int
	attempts [][]byte
}

func (c *faultConn) Write(b []byte) (int, error) {
	if !c.armed {
		return c.Conn.Write(b)
	}
	c.attempts = append(c.attempts, bytes.Clone(b))
	c.failAt--
	if c.failAt == 0 {
		n, _ := c.Conn.Write(b[:mrand.IntN(len(b))])
		return n, os.ErrDeadlineExceeded
	}
	return c.Conn.Write(b)
}

// The property everything rests on: over the life of a connection no record
// number, and so no nonce, is ever used for two different records on the
// wire, also when writes fail half way and the caller tries again.
func TestPadRecordsNeverReusesANumber(t *testing.T) {
	cfg := padConfig(&tls.Config{Certificates: []tls.Certificate{testcert.Get(t)}, DynamicRecordSizingDisabled: true})
	padded := 0
	for range 300 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		peer, err := ln.Accept()
		ln.Close()
		if err != nil {
			t.Fatal(err)
		}
		fc := &faultConn{Conn: peer, failAt: 1 + mrand.IntN(12)}
		srv := tls.Server(&recordPadConn{Conn: fc}, cfg)
		var keys bytes.Buffer
		cli := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, KeyLogWriter: &keys})
		done := make(chan struct{})
		go func() { defer close(done); cli.Handshake(); io.Copy(io.Discard, cli) }()
		if err := srv.Handshake(); err != nil {
			t.Fatal(err)
		}
		fc.armed = true
		if !PadRecords(srv) {
			t.Fatal("padding refused")
		}
		for range 10 { // goes on after the failure, as a careless caller might
			srv.Write(make([]byte, 1+mrand.IntN(40000)))
		}
		srv.CloseWrite()
		srv.Close()
		cli.Close()
		<-done

		secret := loggedSecret(keys.String(), "SERVER_TRAFFIC_SECRET_0")
		p, err := newRecordPadder(cli.ConnectionState().CipherSuite, secret, 0)
		if err != nil {
			t.Fatal(err)
		}
		used := map[uint64]bool{}
		for i, rec := range fc.attempts {
			found := false
			for seq := range uint64(80) {
				inner, err := p.aead.Open(nil, p.nonce(seq), rec[recordHeader:], rec[:recordHeader])
				if err != nil {
					continue
				}
				if used[seq] {
					t.Fatalf("record number %d used twice", seq)
				}
				used[seq], found = true, true
				if inner[len(inner)-1] == 0 {
					padded++
				}
			}
			if !found {
				t.Fatalf("write %d does not decrypt", i)
			}
		}
	}
	if padded == 0 {
		t.Fatal("nothing was padded")
	}
}

// The secret is gone as soon as the server writes anything unpadded, which
// includes the answer to a key update.
func TestPadRecordsForgetsTheSecret(t *testing.T) {
	ln := padListenerForTest(t)
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	defer cli.Close()
	go cli.Handshake()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := c.(*tls.Conn)
	if err := srv.Handshake(); err != nil {
		t.Fatal(err)
	}
	pc := srv.NetConn().(*recordPadConn)
	secret := pc.secret
	if len(secret) == 0 || !pc.holding.Load() {
		t.Fatal("no secret after the handshake")
	}
	if _, err := srv.Write([]byte("not padded")); err != nil {
		t.Fatal(err)
	}
	if pc.secret != nil || pc.holding.Load() || !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Error("secret still in memory after an unpadded write")
	}
	if PadRecords(srv) {
		t.Error("padding without a key")
	}
	for _, label := range []string{"SERVER_TRAFFIC_SECRET_0", "CLIENT_HANDSHAKE_TRAFFIC_SECRET"} {
		line := []byte(label + " 00ff 0123456789abcdef\n")
		if n, err := (keyLog{pc}).Write(line); n != len(line) || err != nil || !bytes.Equal(line, make([]byte, n)) {
			t.Errorf("%s: %d %v, line %q", label, n, err, line)
		}
	}
}

// The client may change the keys at any time and ask the server to do the
// same (RFC 9846, section 4.7.3). Whether that happens before or during the
// padding: the client reads exactly what was sent, and the old key is gone.
func TestPadRecordsKeyUpdate(t *testing.T) {
	ln := padListenerForTest(t)
	for _, before := range []bool{true, false} {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		var keys bytes.Buffer
		cli := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, KeyLogWriter: &keys})
		shaken := make(chan error, 1)
		go func() { shaken <- cli.Handshake() }()
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		srv := c.(*tls.Conn)
		if err := errors.Join(srv.Handshake(), <-shaken); err != nil {
			t.Fatal(err)
		}
		suite := cli.ConnectionState().CipherSuite

		// crypto/tls cannot ask for a key update, so the client's records
		// are made here: the request, then one byte under the new key.
		update := func(secret []byte, seq uint64) {
			p, err := newRecordPadder(suite, secret, 0)
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.New
			if suite == tls.TLS_AES_256_GCM_SHA384 {
				h = sha512.New384
			}
			next, _ := expandLabel(h, secret, "traffic upd", len(secret))
			q, _ := newRecordPadder(suite, next, 0)
			raw.Write(append(sealRecord(p.aead, p.nonce(seq), []byte{24, 0, 0, 1, 1}, 22),
				sealRecord(q.aead, q.nonce(0), []byte{1}, recordAppData)...))
			if _, err := io.ReadFull(srv, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
		}
		secret := loggedSecret(keys.String(), "CLIENT_TRAFFIC_SECRET_0")

		var want []byte
		write := func(n int) {
			b := make([]byte, n)
			rand.Read(b)
			want = append(want, b...)
			if _, err := srv.Write(b); err != nil {
				t.Fatal(err)
			}
		}
		if before {
			update(secret, 0)
			if PadRecords(srv) {
				t.Error("padding with the old key")
			}
		} else {
			if !PadRecords(srv) {
				t.Fatal("padding refused")
			}
			pc := srv.NetConn().(*recordPadConn)
			pc.padder.Load().budget = 60000
			write(500)
			if pc.padder.Load() == nil {
				t.Fatal("padding ended early")
			}
			update(secret, 0)
		}
		pc := srv.NetConn().(*recordPadConn)
		if pc.secret != nil || pc.padder.Load() != nil {
			t.Errorf("before = %v: old key still held", before)
		}
		for range 5 {
			write(700)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(cli, got); err != nil || !bytes.Equal(got, want) {
			t.Errorf("before = %v: the client read something else, %v", before, err)
		}
	}
}

// Closing a connection on which nothing was sent forgets the secret as well:
// crypto/tls says goodbye with a write.
func TestPadRecordsCloseForgetsTheSecret(t *testing.T) {
	p := newPadPair(t, padListenerForTest(t), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS13})
	pc := p.srv.NetConn().(*recordPadConn)
	pc.padder.Store(nil)
	(keyLog{pc}).Write([]byte("SERVER_TRAFFIC_SECRET_0 00ff 0123456789abcdef\n"))
	p.srv.Close()
	if pc.secret != nil {
		t.Error("secret still held")
	}
}

// loggedSecret finds a secret in a key log.
func loggedSecret(log, label string) []byte {
	for _, l := range strings.Split(log, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == label {
			b, _ := hex.DecodeString(f[2])
			return b
		}
	}
	return nil
}

// The caller may go on using its config: the listener works with a copy.
func TestListenTLSCopiesTheConfig(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testcert.Get(t)}}
	ln, err := ListenTLS("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.Certificates, cfg.MaxVersion = nil, tls.VersionTLS12
	if p := newPadPair(t, ln, &tls.Config{InsecureSkipVerify: true}); !p.ok {
		t.Error("the listener noticed the change")
	}
}

// Settings that ListenTLS would have to replace are refused, not ignored.
func TestListenTLSRefusesItsOwnHooks(t *testing.T) {
	for _, cfg := range []*tls.Config{
		nil,
		{KeyLogWriter: io.Discard},
		{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }},
	} {
		if ln, err := ListenTLS("tcp", "127.0.0.1:0", cfg); err == nil {
			ln.Close()
			t.Error("accepted")
		}
	}
}
