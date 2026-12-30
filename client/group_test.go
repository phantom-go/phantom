package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

func TestDefaultNegotiatedGroup(t *testing.T) {
	for _, mode := range []string{"tcp", "ws", "quic"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cert := testcert.Get(t)
			sum := sha256.Sum256(cert.Certificate[0])
			server := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
			cfg := Config{Password: "pw", Transport: mode, WSPath: "/", SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(sum[:])}
			var state tls.ConnectionState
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
				state = peer.ConnectionState().TLS
			} else {
				ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				cfg.Server = ln.Addr().String()
				done := make(chan error, 1)
				go func() {
					peer, err := ln.Accept()
					if err == nil {
						defer peer.Close()
						tc := peer.(*tls.Conn)
						err = tc.HandshakeContext(ctx)
						state = tc.ConnectionState()
					}
					done <- err
				}()
				var alpn []string
				if mode == "ws" {
					alpn = []string{"http/1.1"}
				}
				c, err := newClient(t, cfg).dialUTLS(ctx, alpn)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if !state.HandshakeComplete || state.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("completed=%t, negotiated group=%v, want X25519MLKEM768", state.HandshakeComplete, state.CurveID)
			}
		})
	}
}
