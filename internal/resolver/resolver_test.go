package resolver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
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
	httpsConns atomic.Int32
	badLen     atomic.Int32
	delay      time.Duration // before every answer; set before the first query

	silent, slow dnsmessage.Type // not answered, answered later by slowBy
	slowBy       time.Duration   // 0 = 100 ms
}

func startServer(t *testing.T) *testServer {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.test"},
		DNSNames: []string{"dns.test", "other.test", "third.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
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
	web.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			ts.httpsConns.Add(1)
		}
	}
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
		if a := ts.answer(q); a != nil {
			c.Write(a)
		}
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
	switch qq.Type {
	case ts.silent:
		return nil
	case ts.slow:
		time.Sleep(max(ts.slowBy, 100*time.Millisecond))
	}
	name := qq.Name.String()
	rcode := dnsmessage.RCodeSuccess
	switch {
	case strings.HasPrefix(name, "fails"), strings.HasPrefix(name, "a-fails") && qq.Type == dnsmessage.TypeA:
		rcode = dnsmessage.RCodeServerFailure
	case strings.HasSuffix(name, "nx.test."), strings.HasSuffix(name, "nx6.test.") && qq.Type == dnsmessage.TypeAAAA:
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
	d.use([]*endpoint{{addr: silentServer(t), name: "dns.test"}, d.dohEndpoint(ts.doh, "dns.test")})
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
	d.use(append(d.endpoints, &endpoint{addr: second.dot, name: "dns.test"}))
	if _, err := d.LookupNetIP(context.Background(), "x.test"); err != nil || second.queries.Load() != 0 {
		t.Fatalf("%v, %d queries at the second operator", err, second.queries.Load())
	}

	d = newTestResolver(t, second)
	d.use([]*endpoint{{addr: "127.0.0.1:1", name: "other.test"}, {addr: second.dot, name: "dns.test"}})
	if addrs, err := d.LookupNetIP(context.Background(), "x.test"); err != nil || len(addrs) != 2 {
		t.Fatalf("second operator not used: %v %v", addrs, err)
	}
}

// If no server answers, the lookup fails: names never leave in plaintext.
func TestNoPlaintextFallback(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	d.use([]*endpoint{{addr: "127.0.0.1:1", name: "dns.test"}, d.dohEndpoint("127.0.0.1:1", "dns.test")})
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
	d.use(append(d.endpoints, d.dohEndpoint(ts.doh, "dns.test")))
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
	d.use([]*endpoint{{addr: "127.0.0.1:1", name: "down.test"}, d.dohEndpoint(ts.doh, "dns.test")})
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
	d.use([]*endpoint{{addr: ts.dot, name: "other.name"}, d.dohEndpoint(ts.doh, "other.name")})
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
}

// From every endpoint a lookup may start with: all are asked, no operator
// twice while another one that is not used up waits, and with the built-in
// list never the same transport twice in a row.
func TestTurns(t *testing.T) {
	var many []string
	for i := range 12 {
		many = append(many, fmt.Sprintf("10.0.0.%d:853#a", i+1))
	}
	for name, servers := range map[string][]string{
		"built-in":           nil,
		"one":                {"10.0.0.1#a"},
		"twelve and one":     append(slices.Clone(many), "10.0.1.1:853#b"),
		"one and twelve":     append([]string{"10.0.1.1:853#b"}, many...),
		"uneven, mixed":      {"10.0.0.1#a", "10.0.0.2#a", "10.0.0.3#a", "10.0.1.1:853#b", "10.0.2.1#c", "10.0.0.4#a"},
		"grouped, unsorted":  {"10.0.1.1#b", "10.0.0.1#a", "10.0.1.2#b", "10.0.2.1:853#c", "10.0.0.2:853#a"},
		"one of each of six": {"10.0.0.1#a", "10.0.0.2#b", "10.0.0.3#c", "10.0.0.4#d", "10.0.0.5#e", "10.0.0.6#f"},
	} {
		d, err := New(servers, nil)
		if err != nil {
			t.Fatal(err)
		}
		if servers == nil && (len(d.endpoints) != 2*len(DefaultServers) || d.endpoints[0].String() != "dns.quad9.net (DNS over TLS, 9.9.9.9:853)") {
			t.Fatalf("built-in endpoints: %v", d.endpoints)
		}
		for start, order := range d.turns {
			left := map[string]int{} // endpoints of each operator still to ask
			for _, e := range d.endpoints {
				left[e.name]++
			}
			seen := map[int]bool{}
			since := map[string]int{} // turns since the operator was asked
			for i, n := range order {
				e := d.endpoints[n]
				if seen[n] || (i == 0 && n != start) {
					t.Fatalf("%s, from %d: order %v", name, start, order)
				}
				seen[n] = true
				left[e.name]--
				for o, n := range left {
					if o == e.name {
						since[o] = 0
					} else if since[o]++; n > 0 && since[o] >= len(left) {
						t.Errorf("%s, from %d: %s waits for %d turns: %v", name, start, o, since[o], order)
					}
				}
				if servers == nil && i > 0 && (d.endpoints[order[i-1]].doh == nil) == (e.doh == nil) {
					t.Errorf("%s, from %d: %s follows %s", name, start, e, d.endpoints[order[i-1]])
				}
			}
			if len(order) != len(d.endpoints) {
				t.Errorf("%s, from %d: %d of %d endpoints", name, start, len(order), len(d.endpoints))
			}
		}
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
// Some name servers answer AAAA with "no such name" for a name that has only an
// IPv4 address: that must not hide the address, whichever answer comes first.
func TestNXDomainForIPv6Only(t *testing.T) {
	for _, after := range []time.Duration{100 * time.Millisecond, 3500 * time.Millisecond} {
		t.Run(after.String(), func(t *testing.T) {
			t.Parallel()
			ts := startServer(t)
			ts.slow, ts.slowBy = dnsmessage.TypeA, after // the wrong answer comes first
			d := newTestResolver(t, ts)
			addrs, err := d.LookupNetIP(context.Background(), "site.nx6.test")
			if err != nil || len(addrs) != 1 || !addrs[0].Is4() {
				t.Fatalf("got %v, %v; want the IPv4 address", addrs, err)
			}
		})
	}
}

// If the IPv4 query fails, the wrong answer for IPv6 is not remembered.
func TestUncertainAnswerIsNotCached(t *testing.T) {
	d := newTestResolver(t, startServer(t))
	if _, err := d.LookupNetIP(context.Background(), "a-fails.nx6.test"); err != ErrNotFound {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if len(d.cache) != 0 {
		t.Error("cached")
	}
}

// Many new names at once share a few connections instead of opening two each,
// and none of them fails or is sent to a second operator because of that.
func TestConnectionLimit(t *testing.T) {
	for _, over := range []string{"TLS", "HTTPS"} {
		t.Run(over, func(t *testing.T) {
			ts := startServer(t)
			ts.delay = 20 * time.Millisecond
			d := newTestResolver(t, ts)
			// All connections made, not only those open at one time: one that is
			// given up, on a busy machine, is replaced.
			most, connections := int32(maxConns*3/2), &ts.handshakes
			if over == "HTTPS" {
				d.use([]*endpoint{d.dohEndpoint(ts.doh, "dns.test")})
				most, connections = 10, &ts.httpsConns
			}
			second := startServer(t)
			d.use(append(d.endpoints, &endpoint{addr: second.dot, name: "other.test"}))
			var wg sync.WaitGroup
			begin := time.Now()
			for i := range 100 {
				wg.Go(func() {
					if _, err := d.LookupNetIP(context.Background(), fmt.Sprintf("n%d.test", i)); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if n := connections.Load(); n > most {
				t.Errorf("%d connections, want at most %d", n, most)
			}
			if n := second.queries.Load(); n != 0 && time.Since(begin) < hedgeDelay {
				t.Errorf("%d queries went to a second operator", n)
			}
		})
	}
}

// A query that finds every connection in use waits, but not beyond its time.
func TestWaitingForConnection(t *testing.T) {
	d := newTestResolver(t, startServer(t))
	ep := d.endpoints[0]
	for range maxConns {
		ep.busy <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.exchangeDoT(ctx, ep, nil); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "in use") {
		t.Errorf("got %v", err)
	}
	if len(ep.busy) != maxConns {
		t.Errorf("a query that never got a connection released one: %d in use", len(ep.busy))
	}
}

// Names that cannot be in the public DNS are not sent to an operator, and are
// no reason to report that DNS has failed.
func TestLocalNamesAreNotSent(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	var logged bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logged, nil))
	for _, name := range []string{"printer", "nas.local", "LOCAL", "wiki.corp.internal", "router.home.arpa", "box.lan",
		"abcdefghij.onion", "x.alt", "", ".", "a..b.test", ".a.test", "a b.test", "a\x00.test", "b\u00fccher.test",
		strings.Repeat("x", 64) + ".test", strings.Repeat("x.", 126) + "test"} {
		if addrs, err := d.LookupNetIP(context.Background(), name); err != ErrNotFound {
			t.Errorf("%q: %v, %v; want ErrNotFound", name, addrs, err)
		}
	}
	if n := ts.queries.Load(); n != 0 || logged.Len() != 0 {
		t.Errorf("%d queries sent; logged %q", n, logged.String())
	}
	for _, name := range []string{"notlocal.test", "local.test", "_dmarc.a-b.test", "-x-.test", "Xn--bcher-kva.TEST.", strings.Repeat("x", 63) + ".test"} {
		if _, err := d.LookupNetIP(context.Background(), name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// An answer that has arrived is used before one more operator is asked, also if
// the timer has fired meanwhile. (PH-040)
func TestAnswerComesBeforeTimer(t *testing.T) {
	for _, due := range []bool{false, true} {
		answers, tick := make(chan answer, 1), make(chan time.Time, 1)
		answers <- answer{ep: 7}
		tick <- time.Time{}
		a, _, ok := nextAnswer(context.Background(), answers, tick, due, func() { t.Error("one more operator was asked") })
		if !ok || a.ep != 7 || len(tick) != 1 {
			t.Errorf("due %v: %+v, %v", due, a, ok)
		}
	}
	// Without an answer the timer counts, and ctx ends the wait.
	ctx, cancel := context.WithCancel(context.Background())
	tick := make(chan time.Time, 1)
	tick <- time.Time{}
	asked := 0
	if _, _, ok := nextAnswer(ctx, nil, tick, false, func() { asked++; cancel() }); ok || asked != 1 {
		t.Errorf("asked %d times, ok %v", asked, ok)
	}
}

// A lookup ends in time even if something holds up its workers. (PH-046)
func TestLookupEndsInTime(t *testing.T) {
	d := newTestResolver(t, startServer(t))
	d.idleMu.Lock()
	defer d.idleMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	_, err := d.query(ctx, "x.test", dnsmessage.TypeA)
	if took := time.Since(begin); !errors.Is(err, context.DeadlineExceeded) || took > time.Second {
		t.Errorf("%v after %v", err, took)
	}
}

// Expired names do not stay in memory; the others do.
func TestSweepForgetsExpiredNames(t *testing.T) {
	d := newTestResolver(t, startServer(t))
	d.sweeping = true // no timer: the test calls sweep
	now := time.Now()
	d.store("old.test", cacheEntry{expires: now.Add(-time.Second)})
	d.store("new.test", cacheEntry{expires: now.Add(time.Hour)})
	d.sweep()
	d.cacheMu.Lock()
	_, old := d.cache["old.test"]
	_, kept := d.cache["new.test"]
	d.cache["new.test"] = cacheEntry{expires: now}
	again := d.sweeping
	d.cacheMu.Unlock()
	if old || !kept || !again {
		t.Errorf("expired name kept %v, valid name kept %v, sweeping again %v", old, kept, again)
	}
	d.sweep()
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if len(d.cache) != 0 || d.sweeping {
		t.Errorf("%d names left, sweeping %v", len(d.cache), d.sweeping)
	}
}

// The cache never exceeds its limit and always takes the new entry.
func TestCacheLimit(t *testing.T) {
	d := newTestResolver(t, startServer(t))
	for i := range maxCache + maxCache/8 {
		name := fmt.Sprintf("n%d.test", i)
		d.store(name, cacheEntry{expires: time.Now().Add(time.Hour)})
		if _, ok := d.cache[name]; !ok || len(d.cache) > maxCache {
			t.Fatalf("after %d names: %d kept, the newest %v", i+1, len(d.cache), ok)
		}
	}
	if len(d.cache) < maxCache-maxCache/16 {
		t.Errorf("only %d names kept", len(d.cache))
	}
}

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
	d.use(append(eps, d.endpoints...))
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
	d.use(append(d.endpoints, &endpoint{addr: addr, name: "dns.test"}))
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
	if d.LookupNetIP(context.Background(), "x.test"); ts.queries.Load() != 2 {
		t.Error("the answer the first caller did not wait for was not cached")
	}
}

// One address family is enough to connect: a lookup does not wait long for a
// query that gets no answer. (Some name servers ignore AAAA queries.)
func TestAddressFamilies(t *testing.T) {
	const a, aaaa = dnsmessage.TypeA, dnsmessage.TypeAAAA
	for _, tc := range []struct {
		name         string
		host         string
		silent       dnsmessage.Type // never answered; 0 = none
		slow         dnsmessage.Type // answered after 100 ms
		want         int             // addresses
		is6          bool
		err          error
		failed       bool // an error that is not "no such host" and is not cached
		uncached     bool
		limit        time.Duration
		cachedAtMost time.Duration
	}{
		{name: "AAAA never answered", host: "x.test", silent: aaaa, want: 1, limit: time.Second, cachedAtMost: negativeTTL},
		{name: "A never answered", host: "x.test", silent: a, want: 1, is6: true, limit: 2*hedgeDelay + time.Second, cachedAtMost: negativeTTL},
		{name: "AAAA a little later", host: "x.test", slow: aaaa, want: 2, limit: time.Second},
		{name: "A a little later", host: "x.test", slow: a, want: 2, limit: time.Second},
		{name: "no such name, A never answered", host: "nx.test", silent: a, err: ErrNotFound, limit: exchangeTO + time.Second, uncached: true},
		{name: "no such name, AAAA never answered", host: "nx.test", silent: aaaa, err: ErrNotFound, limit: time.Second},
		// An empty answer says nothing about the other family.
		{name: "no AAAA record, A never answered", host: "missing.test", silent: a, failed: true, limit: exchangeTO + time.Second},
		{name: "no A record, AAAA never answered", host: "missing.test", silent: aaaa, failed: true, limit: exchangeTO + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts := startServer(t)
			ts.silent, ts.slow = tc.silent, tc.slow
			d := newTestResolver(t, ts)
			begin := time.Now()
			addrs, err := d.LookupNetIP(context.Background(), tc.host)
			if took := time.Since(begin); took > tc.limit {
				t.Errorf("took %v, want less than %v", took, tc.limit)
			}
			if tc.failed {
				d.cacheMu.Lock()
				defer d.cacheMu.Unlock()
				if err == nil || errors.Is(err, ErrNotFound) || len(d.cache) != 0 {
					t.Fatalf("got %v, %v; %d cached", addrs, err, len(d.cache))
				}
				return
			}
			if err != tc.err || len(addrs) != tc.want || (tc.want == 1 && addrs[0].Is6() != tc.is6) {
				t.Fatalf("got %v, %v", addrs, err)
			}
			d.cacheMu.Lock()
			if tc.uncached && len(d.cache) != 0 {
				t.Error("an uncertain answer was cached")
			}
			left := time.Until(d.cache[tc.host].expires)
			d.cacheMu.Unlock()
			if tc.cachedAtMost > 0 && left > tc.cachedAtMost {
				t.Errorf("incomplete answer cached for %v", left)
			}
		})
	}
}

// An earlier server that fails late does not cost the one being asked its
// turn, and does not disclose the name to yet another operator.
func TestLateFailureAsksNobodyElse(t *testing.T) {
	ts, third := startServer(t), startServer(t)
	ts.delay = 450 * time.Millisecond
	ln, err := tls.Listen("tcp", "127.0.0.1:0", ts.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Read(make([]byte, 512))
		time.Sleep(hedgeDelay + 150*time.Millisecond)
		c.Close()
	}()
	d := newTestResolver(t, ts)
	d.tlsCfg.RootCAs = ts.pool.Clone()
	d.use([]*endpoint{{addr: ln.Addr().String(), name: "dns.test"}, {addr: ts.dot, name: "dns.test"}, {addr: third.dot, name: "dns.test"}})
	a, err := d.query(context.Background(), "x.test", dnsmessage.TypeA)
	if err != nil || a.ep != 1 {
		t.Fatalf("answered by endpoint %d, %v; want 1", a.ep, err)
	}
	if n := third.handshakes.Load(); n != 0 {
		t.Errorf("a third operator was contacted")
	}
}

// Which operator is asked next must not depend on the lookups before: not on
// a new resolver only, but from every endpoint that may have worked last.
func TestOperatorsTakeTurnsAfterSuccess(t *testing.T) {
	const answers, fails, mute = 0, 1, 2
	ts := startServer(t)
	server := func() (addr string, mode, asked *atomic.Int32) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", ts.tls)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		mode, asked = new(atomic.Int32), new(atomic.Int32)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					for {
						q := make([]byte, 512)
						n, err := c.Read(q)
						if err != nil || mode.Load() == fails {
							return
						}
						asked.Add(1)
						if mode.Load() == answers {
							c.Write(ts.answer(q[2:n]))
						}
					}
				}()
			}
		}()
		return ln.Addr().String(), mode, asked
	}

	// Twelve addresses of one operator, one of another.
	var servers []string
	var modes []*atomic.Int32
	for range 12 {
		addr, mode, _ := server()
		servers, modes = append(servers, addr+"#dns.test"), append(modes, mode)
	}
	addr, other, asked := server()
	d, err := New(append(servers, addr+"#other.test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.tlsCfg.RootCAs = ts.pool

	// The second address of the large operator is the first to answer.
	modes[0].Store(fails)
	other.Store(fails)
	if _, err := d.LookupNetIP(context.Background(), "one.test"); err != nil {
		t.Fatal(err)
	}
	if e := d.endpoints[d.first()]; e.addr+"#dns.test" != servers[1] {
		t.Fatalf("the next lookup starts with %s", e)
	}
	// Then that operator stops answering altogether.
	for _, m := range modes {
		m.Store(mute)
	}
	other.Store(answers)
	begin := time.Now()
	addrs, err := d.LookupNetIP(context.Background(), "two.test")
	took := time.Since(begin)
	if err != nil || len(addrs) != 2 || took > hedgeDelay+time.Second {
		t.Errorf("%v %v after %v; the other operator was asked %d times", addrs, err, took, asked.Load())
	}
}

// A connection that has been idle for long may be dead without either end
// having been told, for example after a NAT forgot it: it is not used again.
func TestOldConnectionsAreNotReused(t *testing.T) {
	ts := startServer(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", ts.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var later atomic.Bool // connections made before get no answers from then on, and no error
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(fresh bool) {
				defer c.Close()
				q := make([]byte, 512)
				for {
					n, err := c.Read(q)
					if err != nil {
						return
					}
					if fresh || !later.Load() {
						c.Write(ts.answer(q[2:n]))
					}
				}
			}(later.Load())
		}
	}()
	d := newTestResolver(t, ts)
	d.use([]*endpoint{{addr: ln.Addr().String(), name: "dns.test"}})
	if _, err := d.LookupNetIP(context.Background(), "one.test"); err != nil {
		t.Fatal(err)
	}
	d.idleMu.Lock()
	for i := range d.idle {
		d.idle[i].until = time.Now()
	}
	n := len(d.idle)
	d.idleMu.Unlock()
	later.Store(true)
	begin := time.Now()
	addrs, err := d.LookupNetIP(context.Background(), "two.test")
	if n == 0 || err != nil || len(addrs) != 2 {
		t.Fatalf("%d idle connections; then %v, %v after %v", n, addrs, err, time.Since(begin))
	}
}

// An operator that answers with a failure is not asked again over its other
// endpoints; the rest go on taking turns, however many drop out and when.
func TestTurnsGoOnAfterRefusals(t *testing.T) {
	t.Run("another operator answers", func(t *testing.T) {
		testTurns(t, true, []int{0, 1, 2, 4, 5}, 5)
	})
	// The operator that failed is all there is: its other endpoint is asked
	// after all, once nobody else is left.
	t.Run("no other operator can be reached", func(t *testing.T) {
		testTurns(t, false, []int{0, 1, 2, 4, 5, 3}, 3)
	})
}

// As long as something could not be asked, the rest is asked, one operator's
// endpoint after another, and each only once.
func TestTurnsUntilNoneIsLeft(t *testing.T) {
	ts := startServer(t)
	d := newTestResolver(t, ts)
	refuses := []string{"dns.test", "other.test", "third.test"}
	var eps []*endpoint
	var asked []int
	var mu sync.Mutex
	for i, e := range []struct {
		name string
		as   string // refuses, breaks, answers
	}{{refuses[0], "refuses"}, {refuses[1], "refuses"}, {refuses[2], "breaks"}, {refuses[0], "refuses"}, {refuses[1], "breaks"}, {refuses[0], "answers"}} {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", ts.tls)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			q := make([]byte, 512)
			n, err := c.Read(q)
			if err != nil {
				return
			}
			mu.Lock()
			asked = append(asked, i)
			mu.Unlock()
			if a := ts.answer(q[2:n]); e.as != "breaks" {
				if e.as == "refuses" {
					a[5] |= byte(dnsmessage.RCodeServerFailure)
				}
				c.Write(a)
			}
		}()
		eps = append(eps, &endpoint{addr: ln.Addr().String(), name: e.name})
	}
	d.use(eps)
	a, err := d.query(context.Background(), "x.test", dnsmessage.TypeA)
	mu.Lock()
	defer mu.Unlock()
	if err != nil || a.ep != 5 || !slices.Equal(asked, []int{0, 1, 2, 3, 4, 5}) {
		t.Errorf("asked %v; answered by %d, %v", asked, a.ep, err)
	}
}

func testTurns(t *testing.T, thirdAnswers bool, want []int, by int) {
	const refuses, breaks, answers = "fails.test.", "", "x.test."
	last := breaks
	if thirdAnswers {
		last = answers
	}
	ts := startServer(t)
	var mu sync.Mutex
	var asked []int
	server := func(n int, as string) string {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", ts.tls)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				q := make([]byte, 512)
				if k, err := c.Read(q); err == nil {
					mu.Lock()
					asked = append(asked, n)
					mu.Unlock()
					if as != breaks {
						a := ts.answer(q[2:k])
						if as == refuses {
							a[5] |= byte(dnsmessage.RCodeServerFailure)
						}
						c.Write(a)
					}
				}
				c.Close()
			}
		}()
		return ln.Addr().String()
	}
	d := newTestResolver(t, ts)
	var eps []*endpoint
	for i, e := range []struct{ name, as string }{
		{"dns.test", refuses}, {"other.test", breaks}, {"third.test", breaks},
		{"dns.test", answers}, {"other.test", refuses}, {"third.test", last},
	} {
		eps = append(eps, &endpoint{addr: server(i, e.as), name: e.name})
	}
	d.use(eps)
	a, err := d.query(context.Background(), "x.test", dnsmessage.TypeA)
	mu.Lock()
	defer mu.Unlock()
	if err != nil || a.ep != by || !slices.Equal(asked, want) {
		t.Fatalf("asked %v, want %v; answered by %d, %v", asked, want, a.ep, err)
	}
}
