package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const testPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseLink(t *testing.T) {
	no := new(bool)
	for _, tc := range []struct {
		name, link string
		want       ClientConfig
	}{
		{"domain", "phantom://pw@example.com:443?type=tcp&security=tls&sni=example.com&allowInsecure=0#Phantom",
			ClientConfig{ServerAddr: "example.com:443", Password: "pw", Transport: "tcp"}},
		{"pinned IP", "phantom://pw@192.0.2.1:443?type=tcp&security=tls&sni=192.0.2.1&allowInsecure=1&pinSHA256=" + testPin + "#Phantom",
			ClientConfig{ServerAddr: "192.0.2.1:443", Password: "pw", Transport: "tcp", Verify: no, PinnedCertSHA256: testPin}},
		{"quic", "phantom://pw@192.0.2.1:443?type=quic&allowInsecure=1&pinSHA256=" + testPin,
			ClientConfig{ServerAddr: "192.0.2.1:443", Password: "pw", Transport: "quic", Verify: no, PinnedCertSHA256: testPin}},
		{"websocket", "phantom://pw@example.com:8443?type=ws&path=%2Fabc",
			ClientConfig{ServerAddr: "example.com:8443", Password: "pw", Transport: "ws", WSPath: "/abc"}},
		{"IPv6", "phantom://pw@[2001:db8::1]:443?sni=2001:db8::1&allowInsecure=1&pinSHA256=" + testPin,
			ClientConfig{ServerAddr: "[2001:db8::1]:443", Password: "pw", Transport: "tcp", Verify: no, PinnedCertSHA256: testPin}},
		{"pin with colons, upper case", "phantom://pw@192.0.2.1:443?allowInsecure=1&pinSHA256=" + colons(strings.ToUpper(testPin)),
			ClientConfig{ServerAddr: "192.0.2.1:443", Password: "pw", Transport: "tcp", Verify: no, PinnedCertSHA256: testPin}},
		{"verified and pinned", "phantom://pw@example.com:443?pinSHA256=" + testPin,
			ClientConfig{ServerAddr: "example.com:443", Password: "pw", Transport: "tcp", PinnedCertSHA256: testPin}},
		{"escaped password", "phantom://p%40s%2Fs%3A%25+w%23@example.com:443",
			ClientConfig{ServerAddr: "example.com:443", Password: "p@s/s:%+w#", Transport: "tcp"}},
		{"plain colon in password", "phantom://a:b:c@example.com:443",
			ClientConfig{ServerAddr: "example.com:443", Password: "a:b:c", Transport: "tcp"}},
		{"fingerprint", "phantom://pw@example.com:443?fp=random",
			ClientConfig{ServerAddr: "example.com:443", Password: "pw", Transport: "tcp", TLSFingerprint: "HelloRandomized"}},
		{"surrounding space, unknown parameter", " phantom://pw@example.com:443?future=1 \r\n",
			ClientConfig{ServerAddr: "example.com:443", Password: "pw", Transport: "tcp"}},
	} {
		tc.want.Socks5Addr = DefaultSocks5Addr
		got, err := ParseLink(tc.link)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, *got, tc.want)
		}
	}
}

func colons(s string) string {
	var parts []string
	for ; len(s) >= 2; s = s[2:] {
		parts = append(parts, s[:2])
	}
	return strings.Join(parts, ":")
}

func TestParseLinkRejects(t *testing.T) {
	for _, link := range []string{
		"",
		"example.com:443",
		"https://s3cret@example.com:443",
		"trojan://s3cret@example.com:443",
		"phantom://example.com:443",
		"phantom://@example.com:443",
		"phantom://s3cret@example.com",
		"phantom://s3cret@example.com:0",
		"phantom://s3cret@example.com:65536",
		"phantom://s3cret@:443",
		"phantom://s3cret@<your-server-ip>:443",
		"phantom://s3cret/x@example.com:443",
		"phantom://s3cret%zz@example.com:443",
		"phantom://s3cret@example.com:443/path",
		"phantom://s3cret@example.com:443?type=udp",
		"phantom://s3cret@example.com:443?type=ws&path=abc",
		"phantom://s3cret@example.com:443?security=none",
		"phantom://s3cret@example.com:443?sni=other.example",
		"phantom://s3cret@example.com:443?fp=safari",
		"phantom://s3cret@example.com:443?allowInsecure=true",
		"phantom://s3cret@example.com:443?pinSHA256=abcd",
		"phantom://s3cret@example.com:443?type=tcp&type=quic",
	} {
		_, err := ParseLink(link)
		if err == nil {
			t.Errorf("accepted %q", link)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("the error for %q contains the password: %v", link, err)
		}
	}
}

func TestParseLinkRejectsUnpinned(t *testing.T) {
	for _, link := range []string{
		"phantom://pw@192.0.2.1:443?type=tcp&security=tls&sni=192.0.2.1&allowInsecure=1#Phantom",
		"phantom://pw@192.0.2.1:443?allowInsecure=1&pinSHA256=",
		"phantom://pw@192.0.2.1:443?allowInsecure=1&pinsha256=" + testPin,
	} {
		if _, err := ParseLink(link); !errors.Is(err, ErrLinkUnpinned) {
			t.Errorf("%q: got %v, want ErrLinkUnpinned", link, err)
		}
	}
}

func FuzzParseLink(f *testing.F) {
	f.Add("phantom://pw@example.com:443?type=tcp&security=tls&sni=example.com&allowInsecure=0#Phantom")
	f.Add("phantom://pw@[2001:db8::1]:443?type=quic&allowInsecure=1&pinSHA256=" + testPin)
	f.Fuzz(func(t *testing.T, link string) {
		c, err := ParseLink(link)
		if err != nil {
			return
		}
		if !c.VerifyEnabled() && c.PinnedCertBytes() == nil {
			t.Fatalf("%q gives a client that does not authenticate the server", link)
		}
		full := Config{Client: *c}
		if err := full.Validate(); err != nil {
			t.Fatalf("%q gives an invalid configuration: %v", link, err)
		}
	})
}

func TestSaveClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	want, err := ParseLink("phantom://a%22%26%3Cb@192.0.2.1:443?allowInsecure=1&pinSHA256=" + testPin)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveClient(path, want); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	got, err := LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Client.Password != `a"&<b` || got.Client.VerifyEnabled() || got.Client.PinnedCertSHA256 != testPin {
		t.Errorf("read back %+v", got.Client)
	}

	// An existing file, the user's own configuration, is left alone.
	if err := SaveClient(path, &ClientConfig{}); !errors.Is(err, os.ErrExist) {
		t.Errorf("overwriting: got %v, want ErrExist", err)
	}
	if again, err := LoadClient(path); err != nil || again.Client.Password != got.Client.Password {
		t.Error("the existing file was changed")
	}
}
