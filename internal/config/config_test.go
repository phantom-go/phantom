package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ── ClientConfig.VerifyEnabled ──────────────────────────────────────────────

func TestVerifyEnabledDefaultsTrue(t *testing.T) {
	c := &ClientConfig{}
	if !c.VerifyEnabled() {
		t.Error("VerifyEnabled() with nil pointer should default to true")
	}
}

func TestVerifyEnabledExplicitTrue(t *testing.T) {
	yes := true
	c := &ClientConfig{Verify: &yes}
	if !c.VerifyEnabled() {
		t.Error("VerifyEnabled() with explicit true should return true")
	}
}

func TestVerifyEnabledExplicitFalse(t *testing.T) {
	no := false
	c := &ClientConfig{Verify: &no}
	if c.VerifyEnabled() {
		t.Error("VerifyEnabled() with explicit false should return false")
	}
}

// ── requireLoopbackSocks5 ───────────────────────────────────────────────────

func TestRequireLoopbackSocks5Accepts(t *testing.T) {
	good := []string{
		"127.0.0.1:1080",
		"127.5.6.7:1080", // entire 127.0.0.0/8 is loopback
		"[::1]:1080",
		"localhost:1080",
	}
	for _, addr := range good {
		if err := requireLoopbackSocks5(addr); err != nil {
			t.Errorf("expected %q to be accepted, got error: %v", addr, err)
		}
	}
}

func TestRequireLoopbackSocks5RejectsEmptyHost(t *testing.T) {
	err := requireLoopbackSocks5(":1080")
	if err == nil {
		t.Fatal("expected empty-host bind to be rejected")
	}
	if !strings.Contains(err.Error(), "open relay") {
		t.Errorf("error should mention open relay risk, got: %v", err)
	}
}

func TestRequireLoopbackSocks5RejectsBindAll(t *testing.T) {
	bad := []string{
		"0.0.0.0:1080",
		"[::]:1080",
	}
	for _, addr := range bad {
		if err := requireLoopbackSocks5(addr); err == nil {
			t.Errorf("expected %q to be rejected", addr)
		}
	}
}

func TestRequireLoopbackSocks5RejectsLAN(t *testing.T) {
	bad := []string{
		"192.168.1.10:1080",
		"10.0.0.5:1080",
		"172.16.5.10:1080",
		"[2001:db8::1]:1080",
	}
	for _, addr := range bad {
		err := requireLoopbackSocks5(addr)
		if err == nil {
			t.Errorf("expected %q to be rejected", addr)
		}
	}
}

// ── Validate end-to-end ─────────────────────────────────────────────────────

func TestValidateClientRejectsNonLoopbackByDefault(t *testing.T) {
	c := &Config{
		Client: ClientConfig{
			ServerAddr: "example.com:443",
			Password:   "x",
			Socks5Addr: "0.0.0.0:1080",
		},
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate should reject 0.0.0.0 socks5 bind without allow_lan_socks5")
	}
}

func TestValidateClientAllowsLANOptIn(t *testing.T) {
	c := &Config{
		Client: ClientConfig{
			ServerAddr:     "example.com:443",
			Password:       "x",
			Socks5Addr:     "0.0.0.0:1080",
			AllowLANSocks5: true,
		},
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate should accept 0.0.0.0 bind when allow_lan_socks5=true: %v", err)
	}
}

func TestValidateClientLoopbackByDefault(t *testing.T) {
	c := &Config{
		Client: ClientConfig{
			ServerAddr: "example.com:443",
			Password:   "x",
			Socks5Addr: "127.0.0.1:1080",
		},
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate should accept loopback socks5: %v", err)
	}
}

// ── LoadServer / LoadClient ─────────────────────────────────────────────────

// A file without the program's own section is an error, not an empty
// configuration: a server that reloaded one lost all its users.
func TestLoadRequiresSection(t *testing.T) {
	const server = `"server": {"listen": ":443", "passwords": ["pw"], "cert_file": "c", "key_file": "k"}`
	const client = `"client": {"server_addr": "example.com:443", "password": "pw", "socks5_addr": "127.0.0.1:1080"}`
	for _, tc := range []struct {
		data           string
		server, client bool
	}{
		{`{}`, false, false},
		{`{` + server + `}`, true, false},
		{`{` + client + `}`, false, true},
		{`{` + server + `,` + client + `}`, true, true},
		{`{"server": {"lisen": ":443", "passwords": ["pw"], "cert_file": "c", "key_file": "k"}}`, false, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadServer(path); (err == nil) != tc.server {
			t.Errorf("LoadServer(%s): %v", tc.data, err)
		}
		if _, err := LoadClient(path); (err == nil) != tc.client {
			t.Errorf("LoadClient(%s): %v", tc.data, err)
		}
	}
}

// A client must be able to tell its server from an impostor.
func TestClientRequiresServerIdentity(t *testing.T) {
	for _, tc := range []struct {
		verify *bool
		pin    string
		ok     bool
	}{
		{nil, "", true},
		{nil, testPin, true},
		{new(bool), testPin, true},
		{new(bool), "", false},
	} {
		c := Config{Client: ClientConfig{ServerAddr: "192.0.2.1:443", Password: "pw", Socks5Addr: DefaultSocks5Addr,
			Verify: tc.verify, PinnedCertSHA256: tc.pin}}
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("verify %v, pin %q: %v", c.Client.VerifyEnabled(), tc.pin, err)
		}
	}
}

// A service that systemd gives its settings to warned at every start that they
// were open to everyone.
func TestInsecurePermissionsOfCredentials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permissions")
	}
	dir, elsewhere := t.TempDir(), t.TempDir()
	file := func(dir string, mode os.FileMode) string {
		p := filepath.Join(dir, fmt.Sprintf("config-%o.json", mode))
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir+"/")
	for mode, want := range map[os.FileMode]bool{0o400: false, 0o440: false, 0o444: true, 0o460: true} {
		if got := InsecurePermissions(file(dir, mode)); got != want {
			t.Errorf("credential with mode %o: insecure=%v, want %v", mode, got, want)
		}
	}
	if !InsecurePermissions(file(elsewhere, 0o440)) {
		t.Error("a file elsewhere that its group can read is not reported")
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if !InsecurePermissions(filepath.Join(dir, "config-440.json")) {
		t.Error("without systemd, a file that its group can read is not reported")
	}
}

func TestInsecurePermissionsChecksGroupBits(t *testing.T) {
	dir := t.TempDir()
	check := func(mode os.FileMode, wantClient, wantServer bool) {
		t.Helper()
		p := filepath.Join(dir, mode.String())
		if err := os.WriteFile(p, []byte("{}"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if got := InsecurePermissions(p); got != wantClient {
			t.Errorf("mode %o: InsecurePermissions=%v, want %v", mode, got, wantClient)
		}
		if got := InsecureServerPermissions(p); got != wantServer {
			t.Errorf("mode %o: InsecureServerPermissions=%v, want %v", mode, got, wantServer)
		}
	}
	check(0o600, false, false)
	check(0o640, true, false)
	check(0o660, true, true)
	check(0o604, true, true)
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	data := `{"client":{"server_addr":"example.com:443","password":"pw","socks5_addr":"127.0.0.1:1080","pined_cert_sha256":"` + testPin + `"}}`
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClient(p); err == nil {
		t.Fatal("expected unknown field pined_cert_sha256 to be rejected")
	}
}

func TestParseLinkWSDefaultPathPropagated(t *testing.T) {
	c, err := ParseLink("phantom://pw@example.com:443?type=ws")
	if err != nil {
		t.Fatal(err)
	}
	if c.WSPath != LegacyWSPath {
		t.Fatalf("WSPath = %q, want %q", c.WSPath, LegacyWSPath)
	}
}
