package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// testServer answers over DNS over TLS and DNS over HTTPS.
type testServer struct {
	dot, doh   string // addresses
	pool       *x509.CertPool
	tls        *tls.Config
	handshakes atomic.Int32 // DNS over TLS
	queries    atomic.Int32
	overHTTPS  atomic.Int32
	badLen     atomic.Int32
	delay      time.Duration // before every answer; set before the first query
}

func startServer(t *testing.T) *testServer {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.test"},
		DNSNames: []string{"dns.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ts := &testServer{pool: pool}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ts.tls = cfg
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ts.dot = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ts.handshakes.Add(1)
			go ts.serve(c)
		}
	}()

	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const mediaType = "application/dns-message"
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.Host != "dns.test" || r.URL.Path != "/dns-query" ||
			r.Header.Get("Content-Type") != mediaType || r.UserAgent() != "" {
			t.Errorf("DNS over HTTPS request: %s %s %s%s %v", r.Proto, r.Method, r.Host, r.URL, r.Header)
		}
		q, _ := io.ReadAll(r.Body)
		ts.overHTTPS.Add(1)
		w.Header().Set("Content-Type", mediaType)
		w.Write(ts.answer(q)[2:])
	}))
	web.TLS = cfg.Clone()
	web.EnableHTTP2 = true
	web.StartTLS()
	t.Cleanup(web.Close)
	ts.doh = web.Listener.Addr().String()
	return ts
}

func (ts *testServer) serve(c net.Conn) {
	defer c.Close()
	for {
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		c.Write(ts.answer(q))
	}
}

// answer returns the length-prefixed answer to a query.
func (ts *testServer) answer(q []byte) []byte {
	ts.queries.Add(1)
	time.Sleep(ts.delay)
	if len(q)%paddingBlock != 0 {
		ts.badLen.Add(1)
	}
	var p dnsmessage.Parser
	h, _ := p.Start(q)
	qq, _ := p.Question()
	name := qq.Name.String()
	rcode := dnsmessage.RCodeSuccess
	switch {
	case strings.HasPrefix(name, "fails"), strings.HasPrefix(name, "a-fails") && qq.Type == dnsmessage.TypeA:
		rcode = dnsmessage.RCodeServerFailure
	case strings.HasSuffix(name, "nx.test."):
		rcode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(make([]byte, 2, 512), dnsmessage.Header{ID: h.ID, Response: true, RCode: rcode})
	b.StartQuestions()
	b.Question(qq)
	b.StartAnswers()
	switch {
	case rcode != dnsmessage.RCodeSuccess, name == "missing.test.":
		// no answer records
	case qq.Type == dnsmessage.TypeA:
		b.AResource(dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
	case qq.Type == dnsmessage.TypeAAAA:
		b.AAAAResource(dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}})
	}
	msg, _ := b.Finish()
	binary.BigEndian.PutUint16(msg[:2], uint16(len(msg)-2))
	return msg
}

// newTestResolver returns a resolver that trusts ts and asks it over DNS over
// TLS only; tests replace the endpoints as needed.
func newTestResolver(t *testing.T, ts *testServer) *Encrypted {
	d, err := New([]string{ts.dot + "#dns.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.tlsCfg.RootCAs = ts.pool
	t.Cleanup(d.Close)
	return d
}

func TestResolveCacheReusePadding(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	ctx := context.Background()

	addrs, err := d.LookupNetIP(ctx, "Example.TEST.")
	if err != nil || len(addrs) != 2 {
		t.Fatalf("lookup: %v %v", addrs, err)
	}
	for i := 0; i < 50; i++ { // served from cache
		d.LookupNetIP(ctx, "example.test")
	}
	if q := ts.queries.Load(); q != 2 {
		t.Fatalf("expected 2 queries (A+AAAA) thanks to the cache, got %d", q)
	}
	d.cacheMu.Lock()
	d.cache = map[string]cacheEntry{}
	d.cacheMu.Unlock()
	d.LookupNetIP(ctx, "example.test")
	if h := ts.handshakes.Load(); h > 2 {
		t.Fatalf("connections not reused: %d TLS handshakes for 2 rounds", h)
	}
	if ts.badLen.Load() != 0 {
		t.Fatal("queries are not padded to the block size")
	}
	if _, err := d.LookupNetIP(ctx, "missing.test"); err != ErrNotFound {
		t.Fatalf("missing name: %v", err)
	}
}

func TestCoalescesConcurrentLookups(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	done := make(chan struct{})
	for i := 0; i < 32; i++ {
		go func() { d.LookupNetIP(context.Background(), "burst.test"); done <- struct{}{} }()
	}
	for i := 0; i < 32; i++ {
		<-done
	}
	if q := ts.queries.Load(); q != 2 {
		t.Fatalf("32 concurrent lookups should cost 2 queries, got %d", q)
	}
}

// With port 853 blocked the same server is used over HTTPS, and the lookups
// that follow go there directly.
func TestDNSOverHTTPSWhenDoTBlocked(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.endpoints = []*endpoint{{addr: silentServer(t), name: "dns.test"}, d.dohEndpoint(ts.doh, "dns.test")}
	for i, name := range []string{"one.test", "two.test"} {
		begin := time.Now()
		addrs, err := d.LookupNetIP(context.Background(), name)
		if err != nil || len(addrs) != 2 {
			t.Fatalf("%s: %v %v", name, addrs, err)
		}
		if took := time.Since(begin); i > 0 && took > connectTO/2 {
			t.Errorf("%s took %v: the blocked port was tried again", name, took)
		}
	}
	if n := ts.overHTTPS.Load(); n != 4 {
		t.Errorf("%d queries over HTTPS, want 4", n)
	}
	if ts.badLen.Load() != 0 {
		t.Error("queries over HTTPS are not padded")
	}
}

// One operator that is down does not matter, and as long as the first one
// works no other sees a single name.
func TestOtherOperator(t *testing.T) {
	first, second := startServer(t), startServer(t)
	d := newTestResolver(t, first)
	d.endpoints = append(d.endpoints, &endpoint{addr: second.dot, name: "dns.test"})
	if _, err := d.LookupNetIP(context.Background(), "x.test"); err != nil || second.queries.Load() != 0 {
		t.Fatalf("%v, %d queries at the second operator", err, second.queries.Load())
	}

	d = newTestResolver(t, second)
	d.endpoints = []*endpoint{{addr: "127.0.0.1:1", name: "other.test"}, {addr: second.dot, name: "dns.test"}}
	if addrs, err := d.LookupNetIP(context.Background(), "x.test"); err != nil || len(addrs) != 2 {
		t.Fatalf("second operator not used: %v %v", addrs, err)
	}
}

// If no server answers, the lookup fails: names never leave in plaintext.
func TestNoPlaintextFallback(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.endpoints = []*endpoint{{addr: "127.0.0.1:1", name: "dns.test"}, d.dohEndpoint("127.0.0.1:1", "dns.test")}
	// A name the system resolver knows on every machine under test.
	host, err := os.Hostname()
	if err != nil {
		t.Skip(err)
	}
	if addrs, err := d.LookupNetIP(context.Background(), host); err == nil {
		t.Fatalf("resolved %q without any DNS server: %v", host, addrs)
	}
	if _, err := d.Check(); err == nil {
		t.Fatal("Check passed without any DNS server")
	}
}

// A server that reports a failure is not asked again over its other
// transport, and stays the first choice.
func TestServerFailure(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.endpoints = append(d.endpoints, d.dohEndpoint(ts.doh, "dns.test"))
	if _, err := d.LookupNetIP(context.Background(), "fails.test"); err == nil {
		t.Fatal("lookup succeeded")
	}
	if n := ts.queries.Load(); n != 2 || d.first() != 0 {
		t.Fatalf("%d queries, want 2; first endpoint %d, want 0", n, d.first())
	}
}

// Check names the server that answered, not the first in the list.
func TestCheck(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.endpoints = []*endpoint{{addr: "127.0.0.1:1", name: "down.test"}, d.dohEndpoint(ts.doh, "dns.test")}
	if got, err := d.Check(); err != nil || !strings.HasPrefix(got, "dns.test (DNS over HTTPS") {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := newTestResolver(t, ts).Check(); err != nil || !strings.HasPrefix(got, "dns.test (DNS over TLS") {
		t.Fatalf("%q %v", got, err)
	}
}

func TestRejectsWrongCertificateName(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.endpoints = []*endpoint{{addr: ts.dot, name: "other.name"}, d.dohEndpoint(ts.doh, "other.name")}
	if _, err := d.LookupNetIP(context.Background(), "x.test"); err == nil {
		t.Fatal("resolver accepted a certificate for the wrong name")
	}
	if ts.queries.Load() != 0 {
		t.Fatal("a query was sent to a server that could not prove its name")
	}
}

func TestNewServerSyntax(t *testing.T) {
	for _, bad := range []string{"9.9.9.9", "9.9.9.9#", "dns.quad9.net#dns.quad9.net", "#x", ""} {
		if _, err := New([]string{bad}, nil); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for in, want := range map[string]string{
		"9.9.9.9#a":           "a (DNS over TLS, 9.9.9.9:853), a (DNS over HTTPS, 9.9.9.9:443)",
		"2620:fe::fe#a":       "a (DNS over TLS, [2620:fe::fe]:853), a (DNS over HTTPS, [2620:fe::fe]:443)",
		"[2620:fe::fe]#a":     "a (DNS over TLS, [2620:fe::fe]:853), a (DNS over HTTPS, [2620:fe::fe]:443)",
		"10.0.0.1:8853#a":     "a (DNS over TLS, 10.0.0.1:8853)",
		"[2001:db8::1]:853#a": "a (DNS over TLS, [2001:db8::1]:853)",
	} {
		d, err := New([]string{in}, nil)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		var got []string
		for _, e := range d.endpoints {
			got = append(got, e.String())
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%q: %s, want %s", in, s, want)
		}
	}
	// The built-in list: three operators, each with both transports, and no
	// two attempts in a row with the same operator or the same transport.
	d, err := New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for i, e := range d.endpoints {
		names[e.name]++
		if i > 0 && i != len(DefaultServers) {
			if last := d.endpoints[i-1]; last.name == e.name || (last.doh == nil) == (e.doh == nil) {
				t.Errorf("%s follows %s", e, last)
			}
		}
	}
	if len(d.endpoints) != 2*len(DefaultServers) || len(names) != 3 {
		t.Fatalf("built-in endpoints: %v", names)
	}
}

func TestLocalhostNeverQueried(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.LookupNetIP(context.Background(), "localhost")
	if ts.queries.Load() != 0 {
		t.Fatal("localhost must not be sent to the network")
	}
}

// silentServer accepts connections and never answers, like a DoT server
// behind a firewall that drops packets.
func silentServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		var held []net.Conn
		for {
			c, err := ln.Accept()
			if err != nil {
				for _, h := range held {
					h.Close()
				}
				return
			}
			held = append(held, c)
		}
	}()
	return ln.Addr().String()
}

// NXDOMAIN for one record type settles the lookup although the other failed.
func TestNXDomainIsFinal(t *testing.T) {
	d := newTestResolver(t, startServer(t))
	if _, err := d.LookupNetIP(context.Background(), "a-fails.nx.test"); err != ErrNotFound {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

// If only one address family answered, the result is used but not kept for
// its full TTL.
func TestPartialAnswerCachedBriefly(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	addrs, err := d.LookupNetIP(context.Background(), "a-fails.test")
	if err != nil || len(addrs) != 1 || !addrs[0].Is6() {
		t.Fatalf("lookup: %v %v", addrs, err)
	}
	d.cacheMu.Lock()
	left := time.Until(d.cache["a-fails.test"].expires)
	d.cacheMu.Unlock()
	if left > negativeTTL {
		t.Fatalf("IPv6-only answer cached for %v", left)
	}
}

// muteServer completes the TLS handshake, reads the query and never answers.
// This looks healthy to everything but a timeout.
func (ts *testServer) mute(t *testing.T) (addr string, asked *atomic.Int32) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", ts.tls)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	asked = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if n, _ := c.Read(make([]byte, 512)); n > 0 {
					asked.Add(1)
				}
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String(), asked
}

// Servers that accept a query and never answer must not use up the time of
// the ones behind them, and are not waited for again on the next lookup.
func TestMuteServers(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	var eps []*endpoint
	for range 3 {
		addr, _ := ts.mute(t)
		eps = append(eps, &endpoint{addr: addr, name: "dns.test"})
	}
	d.endpoints = append(eps, d.endpoints...)
	for i, name := range []string{"one.test", "two.test"} {
		begin := time.Now()
		addrs, err := d.LookupNetIP(context.Background(), name)
		took := time.Since(begin)
		if err != nil || len(addrs) != 2 {
			t.Fatalf("%s: %v %v after %v", name, addrs, err, took)
		}
		if limit := []time.Duration{3*hedgeDelay + time.Second, time.Second}[i]; took > limit {
			t.Errorf("%s took %v, want less than %v", name, took, limit)
		}
	}
}

// A slow answer is still used: asking the next server does not give up on it.
func TestSlowAnswerStillCounts(t *testing.T) {
	ts := startServer(t)
	ts.delay = hedgeDelay + 500*time.Millisecond
	d := newTestResolver(t, ts)
	addr, asked := ts.mute(t)
	d.endpoints = append(d.endpoints, &endpoint{addr: addr, name: "dns.test"})
	begin := time.Now()
	addrs, err := d.LookupNetIP(context.Background(), "x.test")
	if err != nil || len(addrs) != 2 || asked.Load() == 0 {
		t.Fatalf("%v %v after %v, second server asked %d times", addrs, err, time.Since(begin), asked.Load())
	}
}

// Every caller can give up on its own, the one that started the lookup too;
// the lookup goes on for the others.
func TestCallersGiveUpIndependently(t *testing.T) {
	ts := startServer(t)
	ts.delay = 600 * time.Millisecond
	d := newTestResolver(t, ts)
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	first := make(chan time.Duration, 1)
	begin := time.Now()
	go func() {
		if _, err := d.LookupNetIP(short, "x.test"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("first caller: %v", err)
		}
		first <- time.Since(begin)
	}()
	time.Sleep(50 * time.Millisecond)
	addrs, err := d.LookupNetIP(context.Background(), "x.test")
	if err != nil || len(addrs) != 2 || ts.queries.Load() != 2 {
		t.Fatalf("second caller: %v %v, %d queries", addrs, err, ts.queries.Load())
	}
	if took := <-first; took > 400*time.Millisecond {
		t.Errorf("first caller waited %v beyond its deadline", took)
	}
}
