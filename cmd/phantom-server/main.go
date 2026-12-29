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
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/phantom-go/phantom/internal/auth"
	"github.com/phantom-go/phantom/internal/config"
	"github.com/phantom-go/phantom/internal/logger"
	"github.com/phantom-go/phantom/internal/metrics"
	"github.com/phantom-go/phantom/internal/relay"
	"github.com/phantom-go/phantom/internal/resolver"
	"github.com/phantom-go/phantom/internal/transport"
)

var log *slog.Logger

// allowPrivateTargets mirrors cfg.Server.AllowPrivateTargets. Set once at
// startup; read by the SSRF guard.
var allowPrivateTargets bool

// version is injected at build time via -ldflags "-X main.version=...".
var version = "dev"

const (
	// handshakeTimeout bounds TLS handshake + phantom header parsing.
	handshakeTimeoutDefault = 10 * time.Second
	// probeIdleTimeout bounds how long a connection that has sent nothing
	// may stay open while we wait for its first byte. 60s mirrors nginx's
	// default client_header_timeout, so the timing is indistinguishable
	// from the fallback web server, and exceeds smux's 10s keep-alive so a
	// freshly dialled but idle client session is not mistaken for a probe.
	probeIdleTimeoutDefault = 60 * time.Second
	// fallbackIdleTimeout bounds silent fallback (probe) connections.
	fallbackIdleTimeout = 2 * time.Minute
	// maxPendingHandshakes caps concurrent not-yet-authenticated
	// connections process-wide; maxPendingPerSource caps them per source
	// IP (IPv6: per /64) so one source cannot occupy every global slot;
	// maxPendingPerSession caps the streams of ONE multiplexed session that
	// are still sending their stream request.
	maxPendingHandshakes = 4096
	maxPendingPerSource  = 64
	maxPendingPerSession = 64
	// maxFallbackConns caps concurrent connections proxied to the
	// fallback web server so a probe flood cannot exhaust its sockets.
	maxFallbackConns = 2048
	// maxUDPTargetsPerStream caps the destinations one UDP association
	// remembers; when full, idle (udpTargetIdle) or least recently used
	// destinations are forgotten to make room.
	maxUDPTargetsPerStream = 256
	udpTargetIdle          = 60 * time.Second
	// shutdownGrace bounds how long shutdown waits for live sessions.
	shutdownGrace = 30 * time.Second
)

// tcpNextProtos is the ALPN list of the TCP listener: HTTP/1.1 only, like
// a site without HTTP/2. A real HTTP/2 server sends its SETTINGS frame as
// soon as the handshake completes; a Phantom (or any Trojan-style) server
// must first see whether the client is a proxy client, so an "h2" client
// that stays silent could tell the two apart. With HTTP/1.1 the server
// speaks first in neither case — exactly like nginx.
var tcpNextProtos = []string{"http/1.1"}

// Variables (not constants) so tests can shorten them.
var (
	handshakeTimeout = handshakeTimeoutDefault
	probeIdleTimeout = probeIdleTimeoutDefault
	relayIdleTimeout = relay.DefaultIdleTimeout
)

var (
	pendingSem      = make(chan struct{}, maxPendingHandshakes)
	pendingBySource = auth.NewConcurrencyLimiter(maxPendingPerSource)
	fallbackSem     = make(chan struct{}, maxFallbackConns)
)

// trojanNotice is logged at startup and on the first trojan:// connection.
const trojanNotice = "trojan:// support is temporary and may end at any time; use phantom://."

var trojanSeen sync.Once

// certStore serves the certificate through tls.Config.GetCertificate so it
// can be replaced on SIGHUP (e.g. after a Let's Encrypt renewal).
type certStore struct {
	cert atomic.Pointer[tls.Certificate]
}

func (cs *certStore) load(certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	cs.cert.Store(&c)
	return nil
}

func (cs *certStore) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return cs.cert.Load(), nil
}

// checkDNS logs whether relay targets can be resolved. There is no plaintext
// fallback, so without DNS every connection to a domain name fails.
func checkDNS(r *resolver.Encrypted) {
	server, err := r.Check()
	if err != nil {
		log.Error("no encrypted DNS server can be reached: connections to domain names will fail until one can", "err", err)
		return
	}
	log.Info("relay targets are resolved over encrypted DNS only", "server", server)
}

func main() {
	useQUIC := flag.Bool("quic", false, "use QUIC (HTTP/3) transport")
	configPath := flag.String("config", "config.json", "path to configuration file")
	showVersion := flag.Bool("version", false, "print version and exit")
	logLevel := flag.String("log-level", os.Getenv("PHANTOM_LOG_LEVEL"), "log level: debug, info, warn, error")
	flag.Parse()

	if *showVersion {
		os.Stdout.WriteString("phantom-server " + version + "\n")
		return
	}

	log = logger.NewWithLevel(*logLevel)

	cfg, err := config.LoadServer(*configPath)
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	if config.InsecurePermissions(*configPath) {
		log.Warn("config file is readable by other users and contains passwords; run: chmod 640 " + *configPath)
	}
	if os.Geteuid() == 0 {
		log.Warn("running as root; run phantom-server as an unprivileged user with CAP_NET_BIND_SERVICE (the installer does this)")
	}

	quicEnabled := *useQUIC || cfg.Server.Transport == "quic"
	if quicEnabled && cfg.Server.Transport == "ws" {
		log.Error("QUIC and transport=ws are mutually exclusive")
		os.Exit(1)
	}

	if cfg.Server.Transport == "ws" && cfg.Server.WSPath == config.LegacyWSPath {
		log.Warn("ws_path is the default " + config.LegacyWSPath + ", which every Phantom server shares and a prober can look for; " +
			"set a random ws_path (e.g. \"/" + randomHex(8) + "\") here and the same path in your clients")
	}

	allowPrivateTargets = cfg.Server.AllowPrivateTargets
	if allowPrivateTargets {
		log.Warn("SSRF guard disabled (allow_private_targets=true): clients may reach loopback/private/metadata addresses")
	}
	setFallbacks(cfg.Server.FallbackAddr)

	dns, err := resolver.New(cfg.Server.EncryptedDNS, log)
	if err != nil {
		log.Error("encrypted_dns", "err", err)
		os.Exit(1)
	}
	defer dns.Close()
	targetResolver = dns
	go checkDNS(dns)

	certs := &certStore{}
	if err := certs.load(cfg.Server.CertFile, cfg.Server.KeyFile); err != nil {
		log.Error("load cert", "err", err)
		os.Exit(1)
	}

	tlsCfg := &tls.Config{
		// Full-size records, as nginx sends by default (Go would otherwise
		// split the first 128 KB of every connection into ~1.2 KB records,
		// which the website we stand in for does not do).
		DynamicRecordSizingDisabled: true,
		GetCertificate:              certs.get,
		NextProtos:                  tcpNextProtos,
		MinVersion:                  tls.VersionTLS12,
	}

	authenticator := auth.NewStaticAuth(cfg.Server.Passwords)
	limiter := auth.NewRateLimiter(20, 5*time.Minute, 5*time.Minute)
	defer limiter.Close()
	m := metrics.New()
	webFallback := &httpFallback{}

	var wg sync.WaitGroup
	var shuttingDown atomic.Bool
	var closers []func()

	switch {
	case quicEnabled:
		ql, err := transport.ListenQUIC(cfg.Server.Listen, tlsCfg)
		if err != nil {
			log.Error("listen quic", "err", err)
			os.Exit(1)
		}
		closers = append(closers, func() { ql.Close() })
		log.Info("listening on QUIC (HTTP/3)", "addr", cfg.Server.Listen, "version", version)
		h := &h3Handler{auth: authenticator, limiter: limiter, metrics: m, fallback: webFallback, local: ql.Addr()}
		go handleSignals(*configPath, cfg, certs, authenticator, m, &shuttingDown, closers)
		serveQUIC(ql, &wg, h)

	case cfg.Server.Transport == "ws":
		// In WebSocket mode visitors are served by Go's own HTTP server,
		// which speaks HTTP/2 genuinely (it sends its SETTINGS at once).
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		ln, err := tls.Listen("tcp", cfg.Server.Listen, tlsCfg)
		if err != nil {
			log.Error("listen", "err", err)
			os.Exit(1)
		}
		log.Info("listening on TCP (WebSocket mode)", "addr", cfg.Server.Listen, "path", cfg.Server.WSPath, "version", version)
		httpServer := &http.Server{
			Handler: wsHandler(cfg, webFallback, limiter, func(c net.Conn) {
				if shuttingDown.Load() {
					c.Close()
					return
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					handleSession(c, authenticator, limiter, m)
				}()
			}),
			ReadHeaderTimeout: handshakeTimeout,
			IdleTimeout:       probeIdleTimeout,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		}
		closers = append(closers, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = httpServer.Shutdown(ctx)
			cancel()
		})
		go handleSignals(*configPath, cfg, certs, authenticator, m, &shuttingDown, closers)
		_ = httpServer.Serve(ln)

	default:
		ln, err := transport.ListenTLS("tcp", cfg.Server.Listen, tlsCfg)
		if err != nil {
			log.Error("listen", "err", err)
			os.Exit(1)
		}
		closers = append(closers, func() { ln.Close() })
		log.Info("listening on TCP", "addr", cfg.Server.Listen, "version", version)
		go handleSignals(*configPath, cfg, certs, authenticator, m, &shuttingDown, closers)
		acceptLoop(ln, &wg, func(c net.Conn) {
			handleSession(c, authenticator, limiter, m)
		})
	}

	waitTimeout(&wg, shutdownGrace)
	log.Info("shutdown complete")
}

// wsHandler hands WebSocket connections on ws_path to serve and every other
// request to the website.
//
// It is not an http.ServeMux, which reads ws_path as a pattern (a space or a
// brace in it ended the program) and answers some paths itself, with redirects
// the website would not send.
func wsHandler(cfg *config.Config, website http.Handler, limiter *auth.RateLimiter, serve func(net.Conn)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != cfg.Server.WSPath || limiter.IsBanned(transport.ClientAddr(r, cfg.Server.TrustProxyHeaders)) {
			website.ServeHTTP(w, r)
			return
		}
		c, err := transport.AcceptWS(w, r, cfg.Server.TrustProxyHeaders)
		if err != nil {
			log.Debug("websocket accept failed", "err", err)
			return
		}
		serve(c)
	})
}

func handleSignals(configPath string, cfg *config.Config, certs *certStore, authenticator auth.Authenticator, m *metrics.Metrics, shuttingDown *atomic.Bool, closers []func()) {
	log.Info("native protocol: phantom://. " + trojanNotice)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s != syscall.SIGHUP {
			logStats(m)
			log.Info("shutting down")
			shuttingDown.Store(true)
			for _, c := range closers {
				c()
			}
			return
		}
		log.Info("received SIGHUP, reloading configuration")
		if err := reload(configPath, cfg, certs, authenticator); err != nil {
			log.Error("reload refused; the previous users, certificate and website stay in use", "err", err)
			continue
		}
		logStats(m)
		log.Info("users, certificate and website reloaded")
	}
}

// reload replaces the users, the certificate and the website with those in
// the configuration file: all of them, or none if anything is wrong with it.
func reload(path string, cfg *config.Config, certs *certStore, authenticator auth.Authenticator) error {
	newCfg, err := config.LoadServer(path)
	if err != nil {
		return err
	}
	if err := certs.load(newCfg.Server.CertFile, newCfg.Server.KeyFile); err != nil {
		return err
	}
	// Nothing below can fail.
	authenticator.Reload(newCfg.Server.Passwords)
	setFallbacks(newCfg.Server.FallbackAddr)
	if newCfg.Server.Listen != cfg.Server.Listen {
		log.Warn("listen address change requires restart", "current", cfg.Server.Listen, "ignored", newCfg.Server.Listen)
	}
	return nil
}

// acceptLoop accepts until the listener is closed. Transient errors such as
// EMFILE/ENFILE back off and retry instead of ending the process.
func acceptLoop(ln net.Listener, wg *sync.WaitGroup, handle func(net.Conn)) {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			log.Warn("accept error; retrying", "err", err, "backoff", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			handle(c)
		}(conn)
	}
}

func waitTimeout(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		log.Warn("shutdown grace period elapsed; closing remaining sessions")
	}
}

func logStats(m *metrics.Metrics) {
	for hash, stats := range m.Snapshot() {
		log.Info("user stats", "hash", hash[:8], "sent", stats[0], "recv", stats[1])
	}
}

// tryAcquire takes a slot from sem without blocking.
func tryAcquire(sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// randomHex returns n random bytes, hex-encoded.
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
