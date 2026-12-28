package main

import (
	"crypto/sha256"
	"crypto/tls"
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
		if c, err := dialUTLS(addr, fp, false, good, nil); err != nil {
			t.Errorf("%s: correct pin rejected: %v", fp, err)
		} else {
			c.Close()
		}
		bad := make([]byte, 32)
		if c, err := dialUTLS(addr, fp, false, bad, nil); err == nil {
			c.Close()
			t.Errorf("%s: WRONG pin accepted", fp)
		}
	}
}
