package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// DefaultSocks5Addr is where a client configured from a link listens.
const DefaultSocks5Addr = "127.0.0.1:1080"

var errLink = errors.New("not a valid phantom:// link; copy it again, from phantom:// to its end")

// ErrLinkUnpinned rejects a link that turns certificate verification off
// without saying which certificate to expect. Anyone on the path could answer
// in the server's place and read the password and all traffic. Accepting it
// with a warning would not help: the user has nothing to check it against.
var ErrLinkUnpinned = errors.New("the link does not verify the server (allowInsecure=1) and has no certificate " +
	"fingerprint (pinSHA256), so anyone on the way could impersonate it; for a new link run the installer " +
	"on the server and choose \"Show users\"")

// ParseLink turns a phantom:// link (docs/protocol-spec.md, "URI Format")
// into a client configuration.
//
// Errors never quote the link: it contains the password, and error messages
// end up in logs and bug reports.
func ParseLink(link string) (*ClientConfig, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return nil, errLink
	}
	switch u.Scheme {
	case "phantom":
	case "trojan":
		return nil, errors.New("this is a trojan:// link; phantom-client needs the phantom:// link")
	default:
		return nil, errLink
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errLink
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errLink
	}
	for _, v := range q {
		if len(v) > 1 {
			return nil, errors.New("the link gives a parameter twice")
		}
	}

	// A colon in the password need not be escaped.
	password := u.User.Username()
	if rest, ok := u.User.Password(); ok {
		password += ":" + rest
	}
	if password == "" {
		return nil, errors.New("the link has no password")
	}
	host := u.Hostname()
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if !validHost(host) || err != nil || port == 0 {
		return nil, errors.New("the link has no valid host:port")
	}
	if s := q.Get("security"); s != "" && s != "tls" {
		return nil, errors.New("the link's security is not tls")
	}
	if sni := q.Get("sni"); sni != "" && !strings.EqualFold(sni, host) {
		return nil, errors.New("the link's sni differs from its host, which phantom-client does not support")
	}

	c := &ClientConfig{
		ServerAddr: net.JoinHostPort(host, strconv.FormatUint(port, 10)),
		Password:   password,
		Socks5Addr: DefaultSocks5Addr,
		Transport:  q.Get("type"),
		WSPath:     q.Get("path"),
	}
	if c.Transport == "" {
		c.Transport = "tcp"
	}
	switch q.Get("fp") {
	case "", "chrome":
	case "firefox":
		c.TLSFingerprint = "HelloFirefox_Auto"
	case "random":
		c.TLSFingerprint = "HelloRandomized"
	default:
		return nil, errors.New("the link's fp is not chrome, firefox or random")
	}
	if pin := q.Get("pinSHA256"); pin != "" {
		b, err := decodePin(pin)
		if err != nil {
			return nil, errors.New("the link's pinSHA256 is not a SHA-256 fingerprint; copy the link again")
		}
		c.PinnedCertSHA256 = hex.EncodeToString(b)
	}
	switch q.Get("allowInsecure") {
	case "", "0":
	case "1":
		if c.PinnedCertSHA256 == "" {
			return nil, ErrLinkUnpinned
		}
		c.Verify = new(bool)
	default:
		return nil, errors.New("the link's allowInsecure is not 0 or 1")
	}

	// Validate fills in defaults (such as LegacyWSPath for ws links without path).
	full := Config{Client: *c}
	if err := full.Validate(); err != nil {
		return nil, err
	}
	if c.Transport == "ws" && c.WSPath == "" {
		c.WSPath = full.Client.WSPath
	}
	return c, nil
}

// validHost reports whether host is an IP address or can be a DNS name. The
// url package lets nearly anything through.
func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	return host != "" && !strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_')
	})
}

// SaveClient writes c as a new configuration file that only its owner can
// read (on Windows the directory's permissions apply). It never overwrites.
func SaveClient(path string, c *ClientConfig) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err = enc.Encode(struct {
		Client *ClientConfig `json:"client"`
	}{c})
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(path)
	}
	return err
}
