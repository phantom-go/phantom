// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

// Package resolver resolves relay targets for phantom-server.
//
// Go's built-in resolver sends every lookup in plaintext to the resolver in
// /etc/resolv.conf (normally the VPS provider's) and caches nothing. For a
// proxy that means the provider — and anyone on the path to its resolver —
// sees every domain every user visits, and each new proxied connection pays
// a DNS round trip.
//
// Encrypted fixes both: queries go only over TLS, are padded to a block size
// (RFC 8467) so their length does not reveal the domain length, answers are
// cached for their TTL, and identical concurrent lookups are coalesced.
//
// There is no plaintext fallback. Several operators are used instead, each
// over two transports: DNS over TLS (RFC 7858, port 853) and, because port
// 853 is easily blocked, DNS over HTTPS (RFC 8484, port 443). If none of them
// answers, the lookup fails. No single operator or port can prevent an answer:
// see Encrypted.query.
package resolver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolver looks up the addresses of a host name.
type Resolver interface {
	LookupNetIP(ctx context.Context, host string) ([]netip.Addr, error)
}

// DefaultServers are used when none are configured: three independent
// operators that validate DNSSEC, over IPv4 and IPv6.
var DefaultServers = []string{
	"9.9.9.9#dns.quad9.net",
	"1.1.1.1#one.one.one.one",
	"94.140.14.140#unfiltered.adguard-dns.com",
	"[2620:fe::fe]#dns.quad9.net",
	"[2606:4700:4700::1111]#one.one.one.one",
	"[2a10:50c0::1:ff]#unfiltered.adguard-dns.com",
}

const (
	minTTL      = 5 * time.Second
	maxTTL      = 30 * time.Minute
	negativeTTL = 15 * time.Second
	maxCache    = 8192
	sweepEvery  = time.Minute // expired names are forgotten this often
	// maxConns limits the DNS over TLS connections to one endpoint. Each
	// carries one query at a time; further queries wait for their turn, within
	// their exchangeTO. (Without a limit 40 new names at once opened 80.) A
	// lower limit makes them wait past hedgeDelay sooner, and then another
	// operator is asked as well.
	maxConns = 32
	// maxConnsHTTP limits those of DNS over HTTPS, which carry any number.
	maxConnsHTTP = 2
	// maxFlights caps concurrent unique uncached DNS resolutions so a burst
	// of random hostnames cannot amplify goroutines without bound.
	maxFlights = 128
	idleTime   = 30 * time.Second // an unused connection is kept this long
	connectTO  = 2 * time.Second  // TCP + TLS handshake with a server
	exchangeTO = 5 * time.Second  // connecting (if needed) and one query
	lookupTO   = 10 * time.Second
	// hedgeDelay is how long an endpoint is waited for before the next one
	// is asked as well.
	hedgeDelay = 1500 * time.Millisecond
	// Once one address family is known, the other is waited for this long:
	// briefly for IPv6, longer for IPv4, which few hosts can do without.
	// (Some name servers do not answer AAAA queries at all.)
	waitForIPv6 = 250 * time.Millisecond
	waitForIPv4 = 2 * hedgeDelay
	// stickyTime is how long lookups start with the endpoint that worked
	// after an earlier one gave no answer.
	stickyTime   = 10 * time.Minute
	paddingBlock = 128 // RFC 8467 recommended query block size
)

// ErrNotFound reports that the name has no A/AAAA records.
var ErrNotFound = errors.New("resolver: no such host")

var errNotAwaited = errors.New("resolver: the other address family sufficed")

// endpoint is one way to reach one server.
type endpoint struct {
	addr string          // "ip:port"
	name string          // on the server's certificate
	doh  *http.Transport // nil: DNS over TLS
	busy chan struct{}   // DNS over TLS: one element per connection in use
}

func (e *endpoint) String() string {
	if e.doh != nil {
		return e.name + " (DNS over HTTPS, " + e.addr + ")"
	}
	return e.name + " (DNS over TLS, " + e.addr + ")"
}

// Encrypted is a caching resolver that uses only encrypted DNS.
type Encrypted struct {
	endpoints []*endpoint
	turns     [][]int // turns[i]: the order of a lookup that starts with i
	tlsCfg    *tls.Config
	log       *slog.Logger

	// While now < stickyUntil lookups start at endpoint sticky.
	stickyMu    sync.Mutex
	sticky      int
	stickyUntil time.Time

	idleMu sync.Mutex
	idle   []idleConn

	cacheMu    sync.Mutex
	cache      map[string]cacheEntry
	sweeping   bool // sweep is due to run
	sweepTimer *time.Timer
	closed     bool

	flightMu   sync.Mutex
	flights    map[string]*flight
	resolveSem chan struct{}

	lastWarn atomic.Int64
}

type idleConn struct {
	*tls.Conn
	until time.Time
}

type cacheEntry struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

type flight struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

// New returns a resolver for servers, or for DefaultServers if there are
// none. A server is written "IP#name" or "IP:port#name", where name is the
// name on its certificate. Without a port it is asked over DNS over TLS on
// port 853 and over DNS over HTTPS (path /dns-query) on port 443; with a port,
// only over DNS over TLS on that port.
//
// Servers with the same name count as one operator. The operators take turns,
// however many addresses each has and whichever of them a lookup starts with,
// also after some have refused to answer. The transports alternate where the
// list allows it, except that skipping a refusal can put two alike in a row.
func New(servers []string, log *slog.Logger) (*Encrypted, error) {
	if len(servers) == 0 {
		servers = DefaultServers
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	d := &Encrypted{
		tlsCfg:     &tls.Config{MinVersion: tls.VersionTLS12},
		log:        log,
		cache:      make(map[string]cacheEntry),
		flights:    make(map[string]*flight),
		resolveSem: make(chan struct{}, maxFlights),
	}
	var eps []*endpoint
	for _, s := range servers {
		addr, name, _ := strings.Cut(s, "#")
		if name == "" {
			return nil, fmt.Errorf("resolver: DNS server %q needs the name on its certificate, for example %q", s, DefaultServers[0])
		}
		// An IP is required: resolving the resolver would leak the first
		// query in plaintext and create a bootstrap loop.
		ap, err := netip.ParseAddrPort(addr)
		onlyDoT := err == nil
		if !onlyDoT {
			ip, err := netip.ParseAddr(strings.Trim(addr, "[]"))
			if err != nil {
				return nil, fmt.Errorf("resolver: DNS server %q must be an IP address", s)
			}
			ap = netip.AddrPortFrom(ip, 853)
		}
		eps = append(eps, &endpoint{addr: ap.String(), name: name})
		if !onlyDoT {
			eps = append(eps, d.dohEndpoint(netip.AddrPortFrom(ap.Addr(), 443).String(), name))
		}
	}
	d.use(eps)
	return d, nil
}

// use sets the endpoints and the order in which lookups ask them.
func (d *Encrypted) use(eps []*endpoint) {
	d.endpoints, d.turns = eps, make([][]int, len(eps))
	for i, e := range eps {
		e.busy = make(chan struct{}, maxConns)
		d.turns[i] = takeTurns(eps, i)
	}
}

// takeTurns returns the order in which a lookup starting with eps[first] asks
// the endpoints: each time the next operator that has one left, over the
// transport not used just before if it can.
func takeTurns(eps []*endpoint, first int) []int {
	var operators []string
	for _, e := range eps {
		if !slices.Contains(operators, e.name) {
			operators = append(operators, e.name)
		}
	}
	order, used := []int{first}, make([]bool, len(eps))
	used[first] = true
	for len(order) < len(eps) {
		last := eps[order[len(order)-1]]
		at, next := slices.Index(operators, last.name), -1
		for i := 1; next < 0; i++ { // ends with the last operator itself
			name := operators[(at+i)%len(operators)]
			for j, e := range eps {
				if used[j] || e.name != name {
					continue
				}
				alternates := (e.doh == nil) != (last.doh == nil)
				if next < 0 || alternates {
					next = j
				}
				if alternates {
					break
				}
			}
		}
		used[next] = true
		order = append(order, next)
	}
	return order
}

func (d *Encrypted) dohEndpoint(addr, name string) *endpoint {
	return &endpoint{addr: addr, name: name, doh: &http.Transport{
		Proxy: nil, // never through a proxy from the environment
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.dial(ctx, addr, name, "h2", "http/1.1")
		},
		ForceAttemptHTTP2:   true,
		MaxConnsPerHost:     maxConnsHTTP,
		MaxIdleConnsPerHost: maxConnsHTTP,
		IdleConnTimeout:     idleTime,
	}}
}

// Check asks for a name that always exists and reports which endpoint
// answered, or why none did.
func (d *Encrypted) Check() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTO)
	defer cancel()
	a, err := d.query(ctx, "example.com", dnsmessage.TypeA)
	if err != nil {
		return "", err
	}
	return d.endpoints[a.ep].String(), nil
}

// LookupNetIP implements Resolver.
func (d *Encrypted) LookupNetIP(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	// RFC 6761: "localhost" never goes to the network.
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	if !Public(host) {
		return nil, ErrNotFound
	}

	now := time.Now()
	d.cacheMu.Lock()
	if e, ok := d.cache[host]; ok && now.Before(e.expires) {
		d.cacheMu.Unlock()
		return e.addrs, e.err
	}
	d.cacheMu.Unlock()

	// Coalesce concurrent lookups of the same name.
	d.flightMu.Lock()
	if f, ok := d.flights[host]; ok {
		d.flightMu.Unlock()
		select {
		case <-f.done:
			return f.addrs, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	d.flights[host] = f
	d.flightMu.Unlock()

	// In a goroutine of its own, so that this caller can give up like any
	// other while the lookup goes on for the rest.
	go func() {
		f.addrs, f.err = d.resolve(host)
		d.flightMu.Lock()
		delete(d.flights, host)
		d.flightMu.Unlock()
		close(f.done)
	}()
	select {
	case <-f.done:
		return f.addrs, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// localDomains are never in the public DNS. A name in one of them says something
// about a private network, or about a hidden service, so it is not sent to a DNS
// operator (RFC 6761, 6762, 7686, 8375, 9476; "internal" is reserved by ICANN,
// "lan" is what many routers use).
var localDomains = []string{"localhost", "invalid", "local", "internal", "home.arpa", "lan", "onion", "alt"}

// Public reports whether host can have an address in the public DNS: it is a
// well-formed name of at least two labels, not an IP literal, and not in one of
// localDomains.
func Public(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	var lastLabel string
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
		lastLabel = label
	}
	// All-numeric TLDs do not exist in the public DNS (and catch dotted-quad
	// IPv4-like strings such as "0177.0.0.1").
	allDigits := true
	for _, c := range []byte(lastLabel) {
		if c < '0' || c > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return false
	}
	for _, d := range localDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return false
		}
	}
	return true
}

// resolve queries A and AAAA in parallel and caches the result. It uses its
// own timeout rather than the caller's context so one impatient caller does
// not fail a lookup that other callers are waiting on.
func (d *Encrypted) resolve(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTO)
	defer cancel()
	if d.resolveSem != nil {
		select {
		case d.resolveSem <- struct{}{}:
			defer func() { <-d.resolveSem }()
		case <-ctx.Done():
			return nil, fmt.Errorf("resolver: overloaded: %w", ctx.Err())
		}
	}

	ch := make(chan answer, 2)
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA} {
		go func(qt dnsmessage.Type) {
			a, err := d.query(ctx, host, qt)
			a.qt, a.err = qt, err
			ch <- a
		}(qt)
	}
	var addrs []netip.Addr
	ttl := maxTTL
	noName, no6 := false, false // NXDOMAIN for A, for AAAA
	var errs []error
	var enough <-chan time.Time
	for answered := 0; answered < 2; answered++ {
		var r answer
		select {
		case r = <-ch:
		case <-enough:
			r.err = errNotAwaited
		}
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		if r.nx && r.qt == dnsmessage.TypeA {
			noName = true
			break // there is no such name, whatever becomes of the other query
		}
		// NXDOMAIN covers every record type, but some name servers give it for
		// AAAA when a name has only an A record (RFC 4074, 4.2). Like an empty
		// answer it is no reason to wait less for the A record.
		no6 = no6 || r.nx
		addrs = append(addrs, r.addrs...)
		if len(r.addrs) > 0 {
			ttl = min(ttl, r.ttl)
			wait := waitForIPv6
			if r.addrs[0].Is6() {
				wait = waitForIPv4
			}
			enough = time.After(wait)
		}
	}

	if len(addrs) == 0 && len(errs) > 0 && !noName {
		if no6 {
			return nil, ErrNotFound // likely, but not certain enough to remember
		}
		err := errors.Join(errs...)
		d.warn("encrypted DNS lookup failed without a usable address; the connection is refused rather than looked up in plaintext", err)
		return nil, fmt.Errorf("resolver: %w", err)
	}

	var err error
	expires := time.Now().Add(clampTTL(ttl))
	if len(addrs) == 0 {
		err = ErrNotFound
		expires = time.Now().Add(negativeTTL)
	} else if len(errs) > 0 {
		// Only one address family answered: good enough for now, but ask
		// again soon (a host without IPv6 cannot use an AAAA-only result).
		expires = time.Now().Add(min(clampTTL(ttl), negativeTTL))
	}
	d.store(host, cacheEntry{addrs: addrs, err: err, expires: expires})
	return addrs, err
}

func clampTTL(t time.Duration) time.Duration {
	if t < minTTL {
		return minTTL
	}
	if t > maxTTL {
		return maxTTL
	}
	return t
}

func (d *Encrypted) store(host string, e cacheEntry) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if len(d.cache) >= maxCache {
		// Make room by dropping arbitrary entries (map order is random):
		// amortised O(1) per insert.
		dropped := 0
		for k := range d.cache {
			if dropped++; dropped > maxCache/16 {
				break
			}
			delete(d.cache, k)
		}
	}
	if d.closed {
		return
	}
	d.cache[host] = e
	if !d.sweeping {
		d.sweeping = true
		d.sweepTimer = time.AfterFunc(sweepEvery, d.sweep)
	}
}

// sweep forgets the expired names. Without it the cache was a list of the
// sites visited since the server started, for anyone who gets hold of its
// memory. It also closes the connections that have been idle for too long.
func (d *Encrypted) sweep() {
	d.closeOldIdle()
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if d.closed {
		d.sweeping = false
		d.sweepTimer = nil
		return
	}
	now := time.Now()
	maps.DeleteFunc(d.cache, func(_ string, e cacheEntry) bool { return !now.Before(e.expires) })
	if d.sweeping = len(d.cache) > 0; d.sweeping {
		d.sweepTimer = time.AfterFunc(sweepEvery, d.sweep)
	} else {
		d.sweepTimer = nil
		d.cache = make(map[string]cacheEntry) // a map keeps the memory of deleted entries
	}
}

func (d *Encrypted) warn(msg string, err error) {
	now := time.Now().Unix()
	if last := d.lastWarn.Load(); now-last >= 60 && d.lastWarn.CompareAndSwap(last, now) {
		d.log.Warn(msg, "err", err)
	}
}

// first returns the endpoint to start with.
func (d *Encrypted) first() int {
	d.stickyMu.Lock()
	defer d.stickyMu.Unlock()
	if time.Now().Before(d.stickyUntil) {
		return d.sticky
	}
	return 0
}

func (d *Encrypted) stick(i int) {
	d.stickyMu.Lock()
	d.sticky, d.stickyUntil = i, time.Now().Add(stickyTime)
	d.stickyMu.Unlock()
}

// rcodeError is an answer that reports a failure, such as SERVFAIL.
type rcodeError struct{ code dnsmessage.RCode }

func (e rcodeError) Error() string { return "resolver: DNS server returned " + e.code.String() }

// answer is the result of asking one endpoint.
type answer struct {
	qt    dnsmessage.Type
	order int // position in which the endpoint was asked
	ep    int // index of the endpoint
	addrs []netip.Addr
	ttl   time.Duration
	nx    bool
	err   error
}

// query performs one question. The endpoints are asked one after another: the
// next one as soon as the last has failed, or after hedgeDelay while the
// earlier ones may still answer. An endpoint that accepts queries and never
// answers therefore costs hedgeDelay, not the time of all those behind it.
//
// Every operator asked learns the name, so no more are asked than needed:
// normally one, and the one asked last always gets its full hedgeDelay. That
// an earlier one fails late is no reason to go on to yet another.
func (d *Encrypted) query(ctx context.Context, host string, qt dnsmessage.Type) (answer, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return answer{}, ErrNotFound
	}
	ctx, cancel := context.WithCancel(ctx) // ends the attempts still running
	defer cancel()

	total := len(d.endpoints)
	start := d.first()
	order := d.turns[start]
	answers := make(chan answer, total)
	refused := map[string]bool{} // operators that answered with a failure
	var skipped []int            // their other endpoints
	next, asked, pending := 0, 0, 0
	unanswered := 0 // endpoints that could not be asked
	first := answer{order: total}
	ask := func() {
		for ; next < len(order) && ctx.Err() == nil; next++ {
			i := order[next]
			if refused[d.endpoints[i].name] {
				skipped = append(skipped, i) // would most likely say the same
				continue
			}
			nth := asked
			go func() { answers <- d.ask(ctx, nth, i, name, qt) }()
			next, asked, pending = next+1, asked+1, pending+1
			return
		}
	}

	ask()
	hedge := time.NewTicker(hedgeDelay)
	defer hedge.Stop()
	due := false // hedgeDelay has passed since the last endpoint was asked
	for pending > 0 {
		var a answer
		var ok bool
		if a, due, ok = nextAnswer(ctx, answers, hedge.C, due, ask); !ok {
			if first.order == total { // no failure reported, so no answer at all
				first = answer{ep: start, err: ctx.Err()}
			}
			break
		}
		pending--
		if a.err == nil {
			if a.ep != start && unanswered+pending > 0 {
				d.stick(a.ep)
			}
			return a, nil
		}
		// Report the failure of the endpoint asked first: the last ones
		// are usually IPv6 servers on a host without IPv6.
		if a.order < first.order {
			first = a
		}
		if errors.As(a.err, new(rcodeError)) {
			refused[d.endpoints[a.ep].name] = true
		} else {
			unanswered++
		}
		if a.order == asked-1 { // the one asked last
			due = false
			ask()
			hedge.Reset(hedgeDelay)
		}
		if pending == 0 && len(skipped) > 0 && unanswered > 0 {
			// Not every operator could be asked, so a failure that was only
			// temporary may be all there is. The operators that reported one
			// know the name already: ask their other endpoints after all.
			order, next, skipped = skipped, 0, nil
			clear(refused)
			unanswered = 0 // from here on
			ask()
			hedge.Reset(hedgeDelay)
		}
	}
	return answer{}, fmt.Errorf("%s: %w (attempts started: %d of %d)", d.endpoints[first.ep], first.err, asked, total)
}

// nextAnswer waits for the next answer, or for ctx to end (then ok is false).
// Meanwhile it calls ask whenever tick fires. An answer that has arrived comes
// first: asking one more operator would tell it the name for nothing. due says
// that tick has fired and ask is still to be called; it is carried from one
// call to the next.
func nextAnswer(ctx context.Context, answers <-chan answer, tick <-chan time.Time, due bool, ask func()) (a answer, stillDue, ok bool) {
	for {
		select {
		case a = <-answers:
			return a, due, true
		default:
		}
		if due {
			due = false
			ask()
		}
		select {
		case a = <-answers:
			return a, due, true
		case <-tick:
			due = true
		case <-ctx.Done():
			return answer{}, due, false
		}
	}
}

func (d *Encrypted) ask(ctx context.Context, order, ep int, name dnsmessage.Name, qt dnsmessage.Type) answer {
	a := answer{order: order, ep: ep}
	id, query, err := buildQuery(name, qt)
	if err != nil {
		a.err = err
		return a
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTO)
	defer cancel()
	exchange := d.exchangeDoT
	if d.endpoints[ep].doh != nil {
		exchange = exchangeDoH
	}
	resp, err := exchange(ctx, d.endpoints[ep], query)
	if err != nil {
		a.err = err
		return a
	}
	a.addrs, a.ttl, a.nx, a.err = parseResponse(resp, id, name, qt)
	return a
}

// exchangeDoT sends a length-prefixed query over DNS over TLS.
func (d *Encrypted) exchangeDoT(ctx context.Context, ep *endpoint, query []byte) ([]byte, error) {
	select {
	case ep.busy <- struct{}{}:
		// Released after putIdle, so that the next in line finds the connection.
		defer func() { <-ep.busy }()
	case <-ctx.Done():
		return nil, fmt.Errorf("resolver: all %d connections stayed in use: %w", maxConns, ctx.Err())
	}
	for {
		conn := d.getIdle(ep.addr)
		reused := conn != nil
		if !reused {
			var err error
			if conn, err = d.dial(ctx, ep.addr, ep.name); err != nil {
				return nil, err
			}
		}
		resp, err := roundTrip(ctx, conn, query)
		if err == nil {
			d.putIdle(conn)
			return resp, nil
		}
		go conn.Close() // see closeAll
		if !reused || ctx.Err() != nil {
			return nil, err
		}
		// The server had closed the pooled connection: try another.
	}
}

func roundTrip(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Another endpoint may answer first: do not wait for the deadline then.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err() // the deadline has been or is being changed
	}
	return resp, conn.SetDeadline(time.Time{})
}

// exchangeDoH sends the query over DNS over HTTPS.
func exchangeDoH(ctx context.Context, ep *endpoint, query []byte) ([]byte, error) {
	const mediaType = "application/dns-message"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ep.name+"/dns-query", bytes.NewReader(query[2:]))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mediaType)
	req.Header.Set("Accept", mediaType)
	req.Header.Set("User-Agent", "") // sends none
	resp, err := ep.doh.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolver: HTTP status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}

func (d *Encrypted) dial(ctx context.Context, addr, name string, protos ...string) (*tls.Conn, error) {
	cfg := d.tlsCfg.Clone()
	cfg.ServerName, cfg.NextProtos = name, protos
	// tls.Dialer applies the timeout to the TLS handshake as well.
	c, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: connectTO}, Config: cfg}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

// closeAll closes connections in the background: TLS says goodbye first, which
// takes seconds if the server has gone. No lookup waits for that.
func closeAll(conns []idleConn) {
	for _, c := range conns {
		go c.Close()
	}
}

func (d *Encrypted) closeOldIdle() {
	d.idleMu.Lock()
	defer d.idleMu.Unlock()
	now := time.Now()
	var old []idleConn
	d.idle = slices.DeleteFunc(d.idle, func(c idleConn) bool {
		if now.Before(c.until) {
			return false
		}
		old = append(old, c)
		return true
	})
	closeAll(old)
}

func (d *Encrypted) getIdle(server string) *tls.Conn {
	d.idleMu.Lock()
	defer d.idleMu.Unlock()
	now := time.Now()
	for i := len(d.idle) - 1; i >= 0; i-- {
		c := d.idle[i]
		old := !now.Before(c.until)
		if !old && c.RemoteAddr().String() != server {
			continue
		}
		d.idle = append(d.idle[:i], d.idle[i+1:]...)
		if !old {
			return c.Conn
		}
		closeAll([]idleConn{c})
	}
	return nil
}

func (d *Encrypted) putIdle(c *tls.Conn) {
	d.idleMu.Lock()
	defer d.idleMu.Unlock()
	if len(d.idle) >= maxConns {
		closeAll([]idleConn{{Conn: c}})
		return
	}
	d.idle = append(d.idle, idleConn{c, time.Now().Add(idleTime)})
}

// Close releases pooled connections and stops background cache sweeps.
func (d *Encrypted) Close() {
	d.cacheMu.Lock()
	d.closed = true
	if d.sweepTimer != nil {
		d.sweepTimer.Stop()
		d.sweepTimer = nil
	}
	d.sweeping = false
	d.cache = make(map[string]cacheEntry)
	d.cacheMu.Unlock()

	d.idleMu.Lock()
	defer d.idleMu.Unlock()
	closeAll(d.idle)
	d.idle = nil
	for _, ep := range d.endpoints {
		if ep.doh != nil {
			ep.doh.CloseIdleConnections()
		}
	}
}

// buildQuery returns a length-prefixed DNS query with EDNS(0) padding.
func buildQuery(name dnsmessage.Name, qt dnsmessage.Type) (uint16, []byte, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return 0, nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])

	build := func(pad int) ([]byte, error) {
		b := dnsmessage.NewBuilder(make([]byte, 2, 2+paddingBlock), dnsmessage.Header{ID: id, RecursionDesired: true})
		b.EnableCompression()
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(dnsmessage.Question{Name: name, Type: qt, Class: dnsmessage.ClassINET}); err != nil {
			return nil, err
		}
		if err := b.StartAdditionals(); err != nil {
			return nil, err
		}
		var rh dnsmessage.ResourceHeader
		if err := rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
			return nil, err
		}
		opts := []dnsmessage.Option{{Code: 12, Data: make([]byte, pad)}} // EDNS padding
		if err := b.OPTResource(rh, dnsmessage.OPTResource{Options: opts}); err != nil {
			return nil, err
		}
		return b.Finish()
	}

	// Measure, then pad the DNS message to a multiple of paddingBlock.
	msg, err := build(0)
	if err != nil {
		return 0, nil, err
	}
	size := len(msg) - 2
	pad := (paddingBlock - size%paddingBlock) % paddingBlock
	if pad != 0 {
		if msg, err = build(pad); err != nil {
			return 0, nil, err
		}
	}
	binary.BigEndian.PutUint16(msg[:2], uint16(len(msg)-2))
	return id, msg, nil
}

func parseResponse(resp []byte, id uint16, name dnsmessage.Name, qt dnsmessage.Type) ([]netip.Addr, time.Duration, bool, error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, 0, false, err
	}
	if h.ID != id || !h.Response {
		return nil, 0, false, errors.New("resolver: mismatched DNS response")
	}
	if h.Truncated {
		return nil, 0, false, errors.New("resolver: truncated DNS response")
	}
	q, err := p.Question()
	if err != nil || !strings.EqualFold(q.Name.String(), name.String()) || q.Type != qt {
		return nil, 0, false, errors.New("resolver: DNS response for a different question")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, false, err
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, negativeTTL, true, nil
	default:
		return nil, 0, false, rcodeError{h.RCode}
	}

	var addrs []netip.Addr
	ttl := maxTTL
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, false, err
		}
		if t := time.Duration(rh.TTL) * time.Second; t < ttl {
			ttl = t
		}
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return nil, 0, false, err
			}
			if qt == dnsmessage.TypeA {
				addrs = append(addrs, netip.AddrFrom4(r.A))
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return nil, 0, false, err
			}
			if qt == dnsmessage.TypeAAAA {
				addrs = append(addrs, netip.AddrFrom16(r.AAAA).Unmap())
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, false, err
			}
		}
	}
	return addrs, ttl, false, nil
}
