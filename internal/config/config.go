package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// LegacyWSPath is the WebSocket path used when ws_path is not set. It is the
// same on every server, so a prober can look for it; the installer writes a
// random ws_path instead, and phantom-server warns when this one is in use.
const LegacyWSPath = "/api/v1/stream"

// Thin wrappers — kept as package-locals so the validation helpers
// above can read like spec text without net. prefixes everywhere, and
// so they remain trivially replaceable in tests if needed.
var (
	splitHostPort = net.SplitHostPort
	parseIP       = net.ParseIP
)

type Config struct {
	Server ServerConfig `json:"server"`
	Client ClientConfig `json:"client"`
}

type ServerConfig struct {
	Listen       string   `json:"listen"`
	Passwords    []string `json:"passwords"`
	CertFile     string   `json:"cert_file"`
	KeyFile      string   `json:"key_file"`
	FallbackAddr string   `json:"fallback_addr"`
	Transport    string   `json:"transport"` // "tcp", "quic", or "ws"
	WSPath       string   `json:"ws_path"`   // e.g., "/api/v1/stream"

	// TrustProxyHeaders controls whether X-Forwarded-For / X-Real-IP
	// from incoming WebSocket requests are honoured when computing the
	// remote address used by rate limiting.
	//
	// Default false. Only enable when phantom-server runs behind a
	// trusted reverse proxy (Nginx, Caddy, Cloudflare) that strips
	// client-supplied XFF and writes a verified value. Enabling without
	// a fronting proxy lets any client spoof its source IP, which both
	// evades the rate limiter and lets the attacker arrange for innocent
	// IPs to be banned.
	TrustProxyHeaders bool `json:"trust_proxy_headers"`

	// AllowPrivateTargets disables the SSRF guard that, by default,
	// refuses to relay to loopback, link-local, private (RFC 1918 /
	// ULA) and cloud-metadata addresses.
	//
	// Default false (guard active). Any client holding a valid password
	// can otherwise ask the server to dial arbitrary hosts, turning it
	// into a probe into the server's own internal network and the cloud
	// metadata endpoint (169.254.169.254). Enable only when the server
	// is deliberately used to reach a trusted private network.
	AllowPrivateTargets bool `json:"allow_private_targets"`

	// EncryptedDNS lists the DNS servers that resolve relay targets, each
	// as "IP#name on its certificate". Empty = the built-in list
	// (resolver.DefaultServers). Relay targets are never looked up in
	// plaintext: if no server answers, the connection fails.
	EncryptedDNS []string `json:"encrypted_dns,omitempty"`

	// DNSOverTLS is the setting EncryptedDNS replaced. It is only read to
	// refuse it: ignoring it would silently send the lookups to other
	// servers than the ones chosen.
	DNSOverTLS []string `json:"dns_over_tls,omitempty"`
}

type ClientConfig struct {
	ServerAddr     string `json:"server_addr"`
	Password       string `json:"password"`
	Target         string `json:"target,omitempty"`
	Socks5Addr     string `json:"socks5_addr"`
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	Transport      string `json:"transport,omitempty"` // "tcp", "quic", or "ws"
	WSPath         string `json:"ws_path,omitempty"`   // e.g., "/api/v1/stream"

	// Verify controls TLS certificate validation against the configured
	// SNI. Default true.
	//
	// Set to false only for direct-IP + self-signed deployments (matches
	// the protocol-spec ?allowInsecure=1 URI parameter). For
	// domain + CA-issued certificate deployments, leaving this true gives
	// real MITM protection — without it the uTLS layer alone provides
	// fingerprint mimicry but no peer authentication.
	//
	// Pointer so a missing JSON field defaults to true rather than false.
	Verify *bool `json:"verify,omitempty"`

	// AllowLANSocks5 must be set true to allow socks5_addr to bind on
	// anything other than a loopback / link-local address. Default false.
	//
	// The client's SOCKS5 listener performs no authentication (sends the
	// canonical 0x00 "no-auth" reply). When bound to 0.0.0.0:1080 or a
	// LAN address it becomes an open relay reachable by anyone who can
	// route to the host. This guard catches the most common operator
	// mistake; operators who legitimately want LAN access opt in
	// explicitly.
	AllowLANSocks5 bool `json:"allow_lan_socks5,omitempty"`

	// SessionPoolSize controls how many underlying transport sessions
	// (TLS+smux for tcp/ws, or quic.Conn for quic) the client keeps to the
	// server. Default 1.
	//
	// At 1 (the default) behaviour is identical to the original
	// single-session client: exactly one connection to the server, so the
	// TLS fingerprint appears exactly once and there is no multi-connection
	// signature. SOCKS requests still multiplex over that one session via
	// smux/QUIC streams.
	//
	// At N > 1 the client round-robins new streams across up to N sessions
	// for higher aggregate throughput and resilience (one session dropping
	// no longer stalls everything). Sessions are NOT pre-opened: the pool
	// grows on demand, one session at a time, only when the busiest
	// existing session is carrying enough concurrent streams to justify
	// another — this avoids the obvious signature of N simultaneous
	// handshakes at startup.
	//
	// Raising this above 1 trades a little stealth (the server sees several
	// connections from one client) for throughput/availability. Leave it at
	// 1 if blending in matters more than peak speed.
	SessionPoolSize int `json:"session_pool_size,omitempty"`

	// SessionGrowthThreshold is the per-session concurrent-stream count at
	// or above which the pool will consider opening another session (only
	// relevant when SessionPoolSize > 1). Default 16.
	//
	// This is the stealth/throughput dial:
	//   - LARGER value  -> the pool packs more streams onto each existing
	//     session before opening another, so fewer connections appear to
	//     the server (more stealth, less parallelism).
	//   - SMALLER value -> the pool opens additional sessions sooner under
	//     load, raising aggregate throughput at the cost of more visible
	//     connections.
	// Ignored when SessionPoolSize == 1 (the pool never grows past one).
	SessionGrowthThreshold int `json:"session_growth_threshold,omitempty"`

	// PinnedCertSHA256 pins the server's leaf certificate by the SHA-256
	// of its DER encoding (hex, colons optional — the format printed by
	// `openssl x509 -noout -fingerprint -sha256`).
	//
	// When set, the connection is accepted only if the presented leaf
	// matches, even with verify=false. This gives real MITM protection to
	// direct-IP + self-signed deployments, which previously had none at
	// all (verify=false skipped every check). With verify=true both the
	// CA chain and the pin must pass.
	PinnedCertSHA256 string `json:"pinned_cert_sha256,omitempty"`

	// SessionIdleTimeout (seconds) closes a connection to the server once
	// it has carried no streams for this long; the next request reconnects.
	// 0 = default (300). Negative = never close (always-on, the pre-2.0
	// behaviour, which also re-dials every 15 s when the link drops).
	//
	// An always-on session sends a keep-alive every 10 s around the clock:
	// a recognisable traffic pattern, battery drain on phones, and ~170 KiB
	// of server memory per idle client.
	SessionIdleTimeout int `json:"session_idle_timeout,omitempty"`
}

// IdleTimeout returns the effective session idle timeout; 0 means never.
func (c *ClientConfig) IdleTimeout() time.Duration {
	const maxIdleSeconds = int((1<<63 - 1) / int64(time.Second))
	switch {
	case c.SessionIdleTimeout < 0:
		return 0
	case c.SessionIdleTimeout == 0:
		return 300 * time.Second
	case c.SessionIdleTimeout > maxIdleSeconds:
		return time.Duration(maxIdleSeconds) * time.Second
	default:
		return time.Duration(c.SessionIdleTimeout) * time.Second
	}
}

// PinnedCertBytes returns the decoded certificate pin, or nil when unset.
func (c *ClientConfig) PinnedCertBytes() []byte {
	if c.PinnedCertSHA256 == "" {
		return nil
	}
	b, err := decodePin(c.PinnedCertSHA256)
	if err != nil {
		return nil
	}
	return b
}

func decodePin(s string) ([]byte, error) {
	clean := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(s))
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("client.pinned_cert_sha256: not hex: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("client.pinned_cert_sha256: want 32 bytes (SHA-256), got %d", len(b))
	}
	return b, nil
}

func validTransport(t string) bool {
	switch t {
	case "tcp", "ws", "quic":
		return true
	}
	return false
}

// InsecurePermissions reports whether the config file is readable or writable
// by group or other. Client configs hold plaintext passwords and should be
// mode 0600 on Unix.
//
// A file that systemd hands to a service (LoadCredential=) shows a group bit
// although the group has no access: it lets the service in through an access
// list, whose limit takes the place of the group's rights. The folder is open to
// that service alone.
func InsecurePermissions(path string) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	others := os.FileMode(0o077)
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" && filepath.Dir(path) == filepath.Clean(dir) {
		others = 0o037 // reading by the "group" is the access list
	}
	return fi.Mode().Perm()&others != 0
}

// InsecureServerPermissions reports whether a server config file is writable
// by group or accessible by other users (mode 0640 root:phantom is allowed).
func InsecureServerPermissions(path string) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return fi.Mode().Perm()&0o027 != 0
}

// LoadServer reads a server's configuration file.
func LoadServer(path string) (*Config, error) {
	cfg, err := load(path)
	if err == nil && cfg.Server.Listen == "" {
		return nil, fmt.Errorf("server.listen is required")
	}
	return cfg, err
}

// LoadClient reads a client's configuration file.
func LoadClient(path string) (*Config, error) {
	cfg, err := load(path)
	if err == nil && cfg.Client.ServerAddr == "" {
		return nil, fmt.Errorf("client.server_addr is required")
	}
	return cfg, err
}

// load reads and validates a file. One file may hold both sections, so load
// accepts it without either; LoadServer and LoadClient require theirs.
func load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data after JSON object")
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	// Server side validation
	if c.Server.Listen != "" {
		if len(c.Server.Passwords) == 0 {
			return fmt.Errorf("server.passwords is required")
		}
		seen := make(map[string]struct{}, len(c.Server.Passwords))
		for i, pw := range c.Server.Passwords {
			if pw == "" {
				return fmt.Errorf("server.passwords[%d] is empty", i)
			}
			if _, dup := seen[pw]; dup {
				return fmt.Errorf("server.passwords[%d] is a duplicate", i)
			}
			seen[pw] = struct{}{}
		}
		if c.Server.CertFile == "" {
			return fmt.Errorf("server.cert_file is required")
		}
		if c.Server.KeyFile == "" {
			return fmt.Errorf("server.key_file is required")
		}
		// Default transport to tcp if not specified
		if c.Server.Transport == "" {
			c.Server.Transport = "tcp"
		}
		if !validTransport(c.Server.Transport) {
			return fmt.Errorf("server.transport %q: must be tcp, ws or quic", c.Server.Transport)
		}
		if c.Server.WSPath != "" && !strings.HasPrefix(c.Server.WSPath, "/") {
			return fmt.Errorf("server.ws_path %q must start with '/'", c.Server.WSPath)
		}
		if len(c.Server.DNSOverTLS) > 0 {
			return fmt.Errorf(`server.dns_over_tls and server.dns_tls_name have been replaced by server.encrypted_dns: ` +
				`write each server as "IP#name on its certificate", or remove them to use the built-in servers`)
		}
		// Fall back to the old shared default for configs written before
		// 2.0.1; the server warns about it (see LegacyWSPath).
		if c.Server.Transport == "ws" && c.Server.WSPath == "" {
			c.Server.WSPath = LegacyWSPath
		}
	}

	// Client side validation
	if c.Client.ServerAddr != "" {
		if c.Client.Password == "" {
			return fmt.Errorf("client.password is required")
		}
		if c.Client.Socks5Addr == "" {
			return fmt.Errorf("client.socks5_addr is required")
		}
		if c.Client.TLSFingerprint == "" {
			c.Client.TLSFingerprint = "HelloChrome_Auto"
		}
		// Default transport to tcp if not specified
		if c.Client.Transport == "" {
			c.Client.Transport = "tcp"
		}
		if !validTransport(c.Client.Transport) {
			return fmt.Errorf("client.transport %q: must be tcp, ws or quic", c.Client.Transport)
		}
		if c.Client.WSPath != "" && !strings.HasPrefix(c.Client.WSPath, "/") {
			return fmt.Errorf("client.ws_path %q must start with '/'", c.Client.WSPath)
		}
		if _, _, err := net.SplitHostPort(c.Client.ServerAddr); err != nil {
			return fmt.Errorf("client.server_addr %q is not host:port: %w", c.Client.ServerAddr, err)
		}
		if c.Client.PinnedCertSHA256 != "" {
			if _, err := decodePin(c.Client.PinnedCertSHA256); err != nil {
				return err
			}
		} else if !c.Client.VerifyEnabled() {
			// Anyone on the way could answer in the server's place and read
			// the password and all traffic.
			return fmt.Errorf(`client.verify is false and client.pinned_cert_sha256 is not set, so the server would not be verified: ` +
				`set the fingerprint of its certificate, or move this file away and import a link with phantom-client --import ` +
				`(run the installer on the server and choose "Show users" for both)`)
		}
		// Pool size defaults to 1 (single-session, zero extra signature).
		if c.Client.SessionPoolSize == 0 {
			c.Client.SessionPoolSize = 1
		}
		if c.Client.SessionPoolSize < 0 {
			return fmt.Errorf("client.session_pool_size must be >= 1")
		}
		// Growth threshold defaults to 16; must be positive if set.
		if c.Client.SessionGrowthThreshold == 0 {
			c.Client.SessionGrowthThreshold = 16
		}
		if c.Client.SessionGrowthThreshold < 0 {
			return fmt.Errorf("client.session_growth_threshold must be >= 1")
		}
		// Must match the server; the installer gives the server a random
		// path, which then has to be copied here.
		if c.Client.Transport == "ws" && c.Client.WSPath == "" {
			c.Client.WSPath = LegacyWSPath
		}

		// Verify the SOCKS5 listener is loopback-only unless the
		// operator has explicitly opted into LAN exposure. This
		// catches the most common misconfiguration where socks5_addr
		// would otherwise turn the client into an open relay.
		if !c.Client.AllowLANSocks5 {
			if err := requireLoopbackSocks5(c.Client.Socks5Addr); err != nil {
				return err
			}
		}
	}

	return nil
}

// VerifyEnabled reports whether the client should verify the server's TLS
// certificate. Pointer-based default-true: omitted field -> true; explicit
// false -> false. Centralised here so call sites stay readable.
func (c *ClientConfig) VerifyEnabled() bool {
	if c.Verify == nil {
		return true
	}
	return *c.Verify
}

// requireLoopbackSocks5 enforces that socks5_addr binds to a loopback
// address. host part may be empty (which net.Listen treats as 0.0.0.0
// — explicitly rejected), an IPv4/IPv6 loopback literal, or "localhost".
func requireLoopbackSocks5(addr string) error {
	host, _, err := splitHostPort(addr)
	if err != nil {
		return fmt.Errorf("client.socks5_addr is not a valid host:port: %w", err)
	}
	// Empty host means bind-to-all — reject unless opted-in.
	if host == "" {
		return fmt.Errorf(
			"client.socks5_addr=%q binds to all interfaces; "+
				"this would turn the client into an open relay (the SOCKS5 listener has no auth). "+
				"Either bind to 127.0.0.1 / ::1, or set client.allow_lan_socks5 = true to acknowledge the risk",
			addr,
		)
	}
	if host == "localhost" {
		return nil
	}
	ip := parseIP(host)
	if ip == nil {
		return fmt.Errorf(
			"client.socks5_addr=%q: host must be 127.0.0.1, ::1, localhost, or another loopback address "+
				"(or set client.allow_lan_socks5 = true)",
			addr,
		)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf(
			"client.socks5_addr=%q binds to a non-loopback address; "+
				"this exposes an unauthenticated SOCKS5 proxy to the network. "+
				"Either bind to 127.0.0.1 / ::1, or set client.allow_lan_socks5 = true to acknowledge the risk",
			addr,
		)
	}
	return nil
}
