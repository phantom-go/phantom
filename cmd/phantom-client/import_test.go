package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/config"
)

func TestImportLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	pin := strings.Repeat("ab", 32)
	link := "phantom://s3cret@192.0.2.1:443?type=quic&security=tls&sni=192.0.2.1&allowInsecure=1&pinSHA256=" + pin + "#Phantom"

	var out bytes.Buffer
	if err := importLink(strings.NewReader(link+"\n"), &out, path, func(*config.Config) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "s3cret") {
		t.Error("the password was printed")
	}
	cfg, err := config.LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Client; c.ServerAddr != "192.0.2.1:443" || c.Password != "s3cret" || c.Transport != "quic" ||
		c.VerifyEnabled() || c.PinnedCertSHA256 != pin || c.Socks5Addr != config.DefaultSocks5Addr {
		t.Errorf("imported %+v", c)
	}

	before, _ := os.ReadFile(path)
	if err := importLink(strings.NewReader("phantom://other@example.com:443\n"), &out, path, func(*config.Config) error { return nil }); err == nil {
		t.Error("an existing configuration was replaced")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("an existing configuration was changed")
	}
}

// A rejected link must not leave a file behind.
func TestImportLinkRejected(t *testing.T) {
	for _, link := range []string{"", "phantom://pw@192.0.2.1:443?allowInsecure=1"} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := importLink(strings.NewReader(link), &bytes.Buffer{}, path, func(*config.Config) error { return nil }); err == nil {
			t.Errorf("accepted %q", link)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%q left a file behind", link)
		}
	}
}

func TestImportTriesLink(t *testing.T) {
	link := "phantom://s3cret@example.com:443\n"
	for _, tc := range []struct {
		name  string
		err   error
		saved bool
	}{
		{"accepted", nil, true},
		{"unreachable", &net.OpError{Op: "dial", Err: errors.New("no route to host")}, true},
		{"refused", client.ErrRefused, false},
		{"another certificate", client.ErrPinMismatch, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		var out bytes.Buffer
		err := importLink(strings.NewReader(link), &out, path, func(cfg *config.Config) error {
			if cfg.Client.Password != "s3cret" || cfg.Client.TLSFingerprint == "" {
				t.Errorf("tried an incomplete configuration: %+v", cfg.Client)
			}
			return tc.err
		})
		_, serr := os.Stat(path)
		if saved := serr == nil; saved != tc.saved || (err == nil) != tc.saved {
			t.Errorf("%s: saved %v, error %v; want saved %v", tc.name, saved, err, tc.saved)
		}
		if strings.Contains(out.String(), "s3cret") {
			t.Errorf("%s: the password was printed", tc.name)
		}
	}
}
