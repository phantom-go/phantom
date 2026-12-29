package client

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/phantom-go/phantom/internal/testcert"
)

func pinServer(t *testing.T) (string, []byte) {
	cert := testcert.Get(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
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
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	sum := sha256.Sum256(cert.Certificate[0])
	return ln.Addr().String(), sum[:]
}

func TestUTLSPinning(t *testing.T) {
	addr, good := pinServer(t)
	for _, fp := range []string{"HelloChrome_Auto", "HelloFirefox_Auto", "HelloRandomized"} {
		dial := func(pin []byte) error {
			c := newClient(t, Config{Server: addr, Password: "pw", Fingerprint: fp, SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(pin)})
			conn, err := c.dialUTLS(t.Context(), nil)
			if err == nil {
				conn.Close()
			}
			return err
		}
		if err := dial(good); err != nil {
			t.Errorf("%s: correct pin rejected: %v", fp, err)
		}
		if err := dial(make([]byte, 32)); !errors.Is(err, ErrPinMismatch) {
			t.Errorf("%s: wrong pin: %v", fp, err)
		}
	}
}
