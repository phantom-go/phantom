package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phantom-go/phantom/internal/auth"
	"github.com/phantom-go/phantom/internal/config"
	"github.com/phantom-go/phantom/internal/logger"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
)

// A reload takes over everything or nothing. It used to replace the users
// before it looked at the certificate, and to accept a file without any.
func TestReloadIsAllOrNothing(t *testing.T) {
	log = logger.NewWithLevel("error")
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cert := testcert.Get(t)
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	keyFile := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	broken := write("broken.pem", []byte("not a certificate"))
	conf := func(pw, cert, website string) []byte {
		b, _ := json.Marshal(map[string]any{"server": map[string]any{"listen": ":443", "passwords": []string{pw},
			"cert_file": cert, "key_file": keyFile, "fallback_addr": website}})
		return b
	}

	path := write("config.json", conf("old", certFile, "127.0.0.1:1"))
	cfg, err := config.LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	a, certs := auth.NewStaticAuth(nil), &certStore{}
	previous := fallbackFor("")
	t.Cleanup(func() { setFallbacks(previous) })
	if err := reload(path, cfg, certs, a); err != nil {
		t.Fatal(err)
	}
	accepts := func(pw string) bool { return a.Verify(protocol.HashPassword(pw)) }
	current := certs.cert.Load()

	for name, data := range map[string][]byte{
		"empty object":       []byte(`{}`),
		"cut off":            conf("new", certFile, "127.0.0.1:2")[:40],
		"no users":           []byte(`{"server": {"listen": ":443", "cert_file": "x", "key_file": "x"}}`),
		"broken certificate": conf("new", broken, "127.0.0.1:2"),
	} {
		write("config.json", data)
		if err := reload(path, cfg, certs, a); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if !accepts("old") || accepts("new") || certs.cert.Load() != current || fallbackFor("") != "127.0.0.1:1" {
			t.Errorf("%s: the running configuration changed", name)
		}
	}

	write("config.json", conf("new", certFile, "127.0.0.1:2"))
	if err := reload(path, cfg, certs, a); err != nil {
		t.Fatal(err)
	}
	if accepts("old") || !accepts("new") || certs.cert.Load() == current || fallbackFor("") != "127.0.0.1:2" {
		t.Error("a correct file was not taken over completely")
	}
}

// Any ws_path works, and all other requests reach the website unchanged.
func TestWSHandlerPaths(t *testing.T) {
	log = logger.NewWithLevel("error")
	limiter := auth.NewRateLimiter(20, time.Minute, time.Minute)
	defer limiter.Close()
	website := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "site "+r.URL.Path) })
	for _, path := range []string{"/3f9a", "/a b", "/a{b", "/x/"} {
		served := make(chan struct{}, 1)
		srv := httptest.NewServer(wsHandler(&config.Config{Server: config.ServerConfig{WSPath: path}}, website, limiter,
			func(c net.Conn) { c.Close(); served <- struct{}{} }))
		req, _ := http.NewRequest("GET", srv.URL, nil)
		req.URL.Path = path
		req.Header = http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"},
			"Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Errorf("%q: status %d", path, resp.StatusCode)
		} else {
			<-served
		}
		for _, other := range []string{"/", path + "/more", "//double", "/a/../b"} {
			c, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			req := &http.Request{Method: "GET", Host: "x", URL: req.URL.ResolveReference(req.URL)}
			req.URL.Path, req.Close = other, true
			req.Write(c)
			got, _ := io.ReadAll(c)
			c.Close()
			if want := "site " + other; len(got) < len(want) || string(got[len(got)-len(want):]) != want {
				t.Errorf("ws_path %q, request %q: %q", path, other, got)
			}
		}
		srv.Close()
	}
}

// 100 concurrent HTTP requests from a single client IP to httpFallback must
// all reach the backend website without synthetic 503 responses.
func TestHTTPFallback100ConcurrentNo503(t *testing.T) {
	log = logger.NewWithLevel("error")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Millisecond)
		io.WriteString(w, "ok")
	}))
	defer backend.Close()

	oldFB := fallbackFor("")
	setFallbacks(backend.Listener.Addr().String())
	defer setFallbacks(oldFB)

	fb := &httpFallback{}
	proxy := httptest.NewServer(fb)
	defer proxy.Close()

	const n = 100
	errs := make(chan int, n)
	cli := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: n, MaxConnsPerHost: n}}
	for range n {
		go func() {
			resp, err := cli.Get(proxy.URL + "/")
			if err != nil {
				errs <- -1
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			errs <- resp.StatusCode
		}()
	}
	for range n {
		if code := <-errs; code != http.StatusOK {
			t.Fatalf("fallback returned status %d, want 200", code)
		}
	}
}
