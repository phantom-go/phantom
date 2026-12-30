package transport

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/coder/websocket"
)

// wsConnWrapper overwrites the RemoteAddr method to preserve the original client's IP address.
type wsConnWrapper struct {
	net.Conn
	remoteAddr net.Addr
}

func (w *wsConnWrapper) RemoteAddr() net.Addr {
	return w.remoteAddr
}

// IsWSConn reports whether c is a server-side WebSocket connection (including
// when wrapped inside a RewindConn).
func IsWSConn(c net.Conn) bool {
	if rc, ok := c.(*RewindConn); ok {
		c = rc.Conn
	}
	_, ok := c.(*wsConnWrapper)
	return ok
}

func wsURLHost(serverAddr string) string {
	host, port, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host, port = serverAddr, ""
	}
	if port != "" && port != "443" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

// DialWS establishes a WebSocket connection over a pre-established net.Conn (e.g., uTLS connection)
// and wraps it into a net.Conn compatible object.
func DialWS(ctx context.Context, rawConn net.Conn, serverAddr, wsPath string) (net.Conn, error) {
	// Crucial Fix: Use "ws" instead of "wss" because the underlying rawConn
	// is already an established uTLS encrypted channel. Setting it to "wss"
	// would trigger an erroneous double-TLS handshake.
	u := url.URL{
		Scheme: "ws",
		Host:   wsURLHost(serverAddr),
		Path:   wsPath,
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return rawConn, nil
			},
		},
		// Do not follow redirects off the authenticated tunnel.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	options := &websocket.DialOptions{
		HTTPClient: httpClient,
	}

	wsConn, _, err := websocket.Dial(ctx, u.String(), options)
	if err != nil {
		rawConn.Close()
		return nil, err
	}

	return websocket.NetConn(context.Background(), wsConn, websocket.MessageBinary), nil
}

// AcceptWS upgrades an incoming HTTP request into a WebSocket session and
// wraps it as a net.Conn.
//
// When trustProxyHeaders is true, X-Forwarded-For / X-Real-IP from the
// request are honoured to determine the real client address (use this
// only behind a trusted reverse proxy that overwrites/strips client-set
// XFF — Nginx, Caddy, Cloudflare). When false (default), the proxy
// headers are ignored entirely and r.RemoteAddr is used: this prevents
// an attacker reaching phantom-server directly from spoofing a source
// IP to evade rate limiting or get innocent IPs banned.
func AcceptWS(w http.ResponseWriter, r *http.Request, trustProxyHeaders bool) (net.Conn, error) {
	options := &websocket.AcceptOptions{
		// InsecureSkipVerify here disables the websocket Origin check,
		// NOT TLS verification. Phantom uses its own auth, so origin
		// filtering would only block legitimate clients.
		InsecureSkipVerify: true,
	}

	wsConn, err := websocket.Accept(w, r, options)
	if err != nil {
		return nil, err
	}

	nc := websocket.NetConn(context.Background(), wsConn, websocket.MessageBinary)

	return &wsConnWrapper{Conn: nc, remoteAddr: ClientAddr(r, trustProxyHeaders)}, nil
}

// ClientAddr determines the address used for rate limiting.
//
// Security notes:
//   - Only when trustProxyHeaders is set are proxy headers consulted.
//   - X-Real-IP (last header value) is preferred when present (Nginx sets it
//     to $remote_addr), falling back to the RIGHT-most X-Forwarded-For entry.
//     Operators enabling trust_proxy_headers behind a reverse proxy must
//     configure that proxy to overwrite/strip client-supplied X-Real-IP if
//     it only populates X-Forwarded-For.
//   - Header values are parsed with netip (pure parsing, never DNS).
func ClientAddr(r *http.Request, trustProxyHeaders bool) net.Addr {
	if trustProxyHeaders {
		if xri := r.Header.Values("X-Real-IP"); len(xri) > 0 {
			if ap, ok := parseHeaderIP(xri[len(xri)-1]); ok {
				return net.TCPAddrFromAddrPort(ap)
			}
		}
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			last := xff[len(xff)-1]
			if idx := strings.LastIndexByte(last, ','); idx != -1 {
				last = last[idx+1:]
			}
			if ap, ok := parseHeaderIP(last); ok {
				return net.TCPAddrFromAddrPort(ap)
			}
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return net.TCPAddrFromAddrPort(ap)
	}
	if ap, ok := parseHeaderIP(r.RemoteAddr); ok {
		return net.TCPAddrFromAddrPort(ap)
	}
	return &net.TCPAddr{}
}

func parseHeaderIP(v string) (netip.AddrPort, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return netip.AddrPort{}, false
	}
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
	if a, err := netip.ParseAddr(v); err == nil {
		return netip.AddrPortFrom(a.Unmap(), 0), true
	}
	return netip.AddrPort{}, false
}
