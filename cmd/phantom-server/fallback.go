// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phantom-go/phantom/internal/relay"
)

// fallbackAddr (the website, fallback_addr) is swapped atomically on SIGHUP.
var fallbackAddr atomic.Pointer[string]

func setFallbacks(http1 string) { fallbackAddr.Store(&http1) }

// fallbackFor returns the website backend. (2.0 also had an HTTP/2 backend
// for "h2" probes; since 3.0 the TCP listener offers only HTTP/1.1.)
func fallbackFor(string) string {
	if p := fallbackAddr.Load(); p != nil {
		return *p
	}
	return ""
}

// completeHandshake finishes the TLS handshake (bounded by handshakeTimeout)
// and returns the negotiated ALPN protocol. Non-TLS conns (WebSocket) report
// "" and no error.
func completeHandshake(conn net.Conn) (string, error) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return "", nil
	}
	if !tc.ConnectionState().HandshakeComplete {
		_ = tc.SetDeadline(time.Now().Add(handshakeTimeout))
		if err := tc.Handshake(); err != nil {
			return "", err
		}
		_ = tc.SetDeadline(time.Time{})
	}
	return tc.ConnectionState().NegotiatedProtocol, nil
}

// negotiatedALPN is completeHandshake without the error.
func negotiatedALPN(conn net.Conn) string {
	alpn, _ := completeHandshake(conn)
	return alpn
}

// doFallback replays conn to the web server matching alpn.
func doFallback(conn net.Conn, remoteAddr net.Addr, alpn string) {
	addr := fallbackFor(alpn)
	if addr == "" {
		return
	}
	releaseSource, ok := fallbackBySource.Acquire(remoteAddr)
	if !ok {
		return
	}
	defer releaseSource()
	if !tryAcquire(fallbackSem) {
		return
	}
	defer func() { <-fallbackSem }()

	remote, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		log.Error("fallback dial", "err", err)
		return
	}
	defer remote.Close()

	log.Debug("fallback connection", "from", remoteAddr, "alpn", alpn)
	relay.Pipe(context.Background(), conn, remote, fallbackIdleTimeout)
}

// httpFallback serves non-Phantom HTTP requests (WebSocket mode, HTTP/3)
// by reverse-proxying them to fallback_addr, so probers see the real site.
type httpFallback struct {
	mu    sync.Mutex
	addr  string
	proxy *httputil.ReverseProxy
}

func (h *httpFallback) current() *httputil.ReverseProxy {
	addr := fallbackFor("")
	if addr == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proxy != nil && h.addr == addr {
		return h.proxy
	}
	raw := addr
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		log.Error("parse fallback addr", "err", err)
		return nil
	}
	tr := &http.Transport{
		Proxy:                 nil, // never honour HTTP_PROXY/HTTPS_PROXY for local fallback
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          256,
		MaxConnsPerHost:       maxFallbackConns,
	}
	p := &httputil.ReverseProxy{
		Transport: tr,
		// Rewrite (unlike the deprecated Director) never adds
		// X-Forwarded-* headers unless asked, so the fallback site does
		// not learn client addresses, and hop-by-hop headers — including
		// Proxy-Authorization, which carries Phantom credentials on
		// HTTP/3 — are already stripped from the outbound request.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host // keep the Host the visitor asked for
		},
	}
	p.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelDebug)
	h.addr, h.proxy = addr, p
	return p
}

func (h *httpFallback) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := h.current()
	if p == nil {
		http.NotFound(w, r)
		return
	}
	p.ServeHTTP(w, r)
}
