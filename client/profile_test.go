package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

func TestWSConversionFailure(t *testing.T) {
	cfg, _ := fakeServer(t, func(c net.Conn) { c.(*tls.Conn).Handshake() })
	c := newClient(t, cfg)
	// Simulate a preset unknown to this version of uTLS, without changing the shared map.
	c.cfg.Fingerprint = "unavailable"
	conn, err := c.dialUTLSOnce(t.Context(), []string{"http/1.1"})
	if conn != nil {
		conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "convert WebSocket fingerprint") {
		t.Fatalf("wanted conversion error, got %v", err)
	}
}

func TestFingerprintTransports(t *testing.T) {
	for profile := range fingerprints {
		for _, mode := range []string{"tcp", "ws", "quic"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				cert := testcert.Get(t)
				sum := sha256.Sum256(cert.Certificate[0])
				cfg := Config{Password: "pw", Transport: mode, WSPath: "/", Fingerprint: profile, SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(sum[:])}
				server := &tls.Config{Certificates: []tls.Certificate{cert}}
				if mode == "quic" {
					ln, err := transport.ListenQUIC("127.0.0.1:0", server)
					if err != nil {
						t.Fatal(err)
					}
					defer ln.Close()
					cfg.Server = ln.Addr().String()
					s, err := newClient(t, cfg).connectQUIC(ctx, ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer s.Close()
					peer, err := ln.Accept(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if got := peer.ConnectionState().TLS.NegotiatedProtocol; got != "h3" {
						t.Fatalf("QUIC ALPN %q", got)
					}
					return
				}
				server.NextProtos = []string{"h2", "http/1.1"}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				cfg.Server = ln.Addr().String()
				offers := make(chan []string, 4)
				go func() {
					for {
						raw, err := ln.Accept()
						if err != nil {
							return
						}
						var offered []string
						sc := server.Clone()
						sc.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
							offered = slices.Clone(h.SupportedProtos)
							return nil, nil
						}
						peer := tls.Server(raw, sc)
						if peer.HandshakeContext(ctx) == nil {
							offers <- offered
						}
						peer.Close()
					}
				}()
				var alpn []string
				if mode == "ws" {
					alpn = []string{"http/1.1"}
				}
				conn, err := newClient(t, cfg).dialUTLS(ctx, alpn)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				select {
				case got := <-offers:
					// Randomized ClientHellos may omit ALPN altogether.
					if profile == "HelloRandomized" && len(got) == 0 {
						return
					}
					if mode == "ws" && !slices.Equal(got, alpn) {
						t.Fatalf("WS ALPN %q", got)
					}
					if mode == "tcp" && (!slices.Contains(got, "h2") || !slices.Contains(got, "http/1.1")) {
						t.Fatalf("TCP ALPN %q", got)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			})
		}
	}
}
