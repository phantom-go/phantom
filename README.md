# Phantom

![Version](https://img.shields.io/badge/version-v3.5.0-blue) ![License](https://img.shields.io/badge/license-AGPL--3.0-orange) ![Go](https://img.shields.io/badge/go-1.26.12%2B-00ADD8)

An encrypted proxy with its own protocol, `phantom://`, over TLS, WebSocket or
HTTP/3 (QUIC).

> [!IMPORTANT]
> `trojan://` support is temporary and may end at any time. Use `phantom://`.

## Features

- **One connection for everything.** A new request needs no handshake, and a
  stalled download blocks no other.
- **Looks like a website.** Chrome's TLS fingerprint (TCP, WebSocket) or
  standard HTTP/3 (QUIC). Without the password, visitors get a real web server.
- **Hides the handshakes inside the tunnel.** In our lab a fixed detection rule
  flagged 99.6% of sessions without this and 1–5% with it. A model trained on
  Phantom's own traffic can still recognise it.
- **Encrypted DNS only.** Quad9, Cloudflare and AdGuard stand in for one
  another; if none answers, the connection fails. The hosting provider still
  sees destination IPs and TLS server names.
- **Certificate pinning** for servers without a domain.
- **Safe defaults.** Bans for password guessing, no access to the server's
  private network, an unprivileged service, signed releases.
- **Live reload** of users and certificates, traffic metrics per user.

257 MB/s on one stream (loopback); 28 KiB per idle connection.

## Install

Debian / Ubuntu / CentOS, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/phantom-go/phantom/main/docs/install.sh)
```

It checks that the server works and prints your link and QR code. Run it again to
upgrade, uninstall, manage users or see a link again. Upgrading keeps users,
passwords and certificates, and goes back to the old version if the new one does
not work. Uninstalling gives Nginx its original settings back and closes the ports.
phantom-client and phantom-server must both be 3.x. See the
[Changelog](CHANGELOG.md).

## Connect

Linux with systemd, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/phantom-go/phantom/main/docs/client.sh)
```

It asks for the `phantom://` link, tries it, and starts a SOCKS5 proxy on
127.0.0.1:1080 with the machine. Run it again to update, change the link, or
uninstall. It adds a program, a settings file and a service, and leaves network
settings alone.

Elsewhere, download phantom-client from the
[releases](https://github.com/phantom-go/phantom/releases), then:

```bash
./phantom-client --import    # once: paste the phantom:// link; it is tried at once
./phantom-client             # SOCKS5 proxy on 127.0.0.1:1080
```

The link contains your password; keep it private. For a self-signed certificate,
links from installers before 3.2 are refused, because they do not contain its
fingerprint. "Show users" in the current installer prints new ones.

## Configuration

`--import` writes the client's file for you.

Server:

```json
{
  "server": {
    "listen": ":443",
    "passwords": ["your-password"],
    "cert_file": "/path/to/cert.pem",
    "key_file": "/path/to/key.pem",
    "fallback_addr": "127.0.0.1:8080",
    "transport": "tcp"
  }
}
```

Client:

```json
{
  "client": {
    "server_addr": "your-server.com:443",
    "password": "your-password",
    "socks5_addr": "127.0.0.1:1080",
    "transport": "tcp"
  }
}
```

With a self-signed certificate, add its fingerprint (`--import` does). The
client does not start with `verify: false` and no fingerprint.

```json
    "verify": false,
    "pinned_cert_sha256": "AB:CD:…:EF"
```

<details>
<summary>All options</summary>

| Option | Side | Default | Meaning |
|:---|:---|:---|:---|
| `transport` | both | `tcp` | `tcp`, `ws` (WebSocket, for CDNs) or `quic` |
| `ws_path` | both | random (installer) | WebSocket path, the same on both sides; choose a random one |
| `tls_fingerprint` | client | `HelloChrome_Auto` | or `HelloRandomized`; Firefox and Edge profiles are outdated |
| `verify` | client | `true` | verify the certificate against a CA |
| `pinned_cert_sha256` | client | — | accept only this certificate |
| `session_pool_size` | client | `1` | max connections to the server (more = faster, less stealthy). QUIC opens another whenever 90 streams are in use or a download is paused |
| `session_growth_threshold` | client | `16` | streams per connection before opening another |
| `session_idle_timeout` | client | `300` | seconds until an unused connection is closed (`-1` = never) |
| `allow_lan_socks5` | client | `false` | allow SOCKS5 on a non-loopback address (it has no password!) |
| `trust_proxy_headers` | server | `false` | trust `X-Real-IP` / `X-Forwarded-For`; only behind your own reverse proxy |
| `allow_private_targets` | server | `false` | let clients reach private addresses |
| `encrypted_dns` | server | built-in | DNS servers as `"IP#name on its certificate"`, e.g. `["9.9.9.9#dns.quad9.net"]`: over TLS (853) and HTTPS (443, `/dns-query`), or only over TLS with `IP:port#name` |

Log level: `--log-level` or `PHANTOM_LOG_LEVEL` (`debug`, `info`, `warn`, `error`).

</details>

## Manual setup

```bash
tar -xzf phantom-<version>-linux-amd64.tar.gz

IP=203.0.113.10   # your server's public IP
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout server.key -out server.crt -days 3650 -nodes \
  -subj "/CN=$IP" -addext "subjectAltName=IP:$IP"

# Port 443 needs root or CAP_NET_BIND_SERVICE; prefer an unprivileged user
# (see docs/phantom-server.service).
./phantom-server --config config.json          # add --quic for QUIC (HTTP/3)
./phantom-client --config config.json          # SOCKS5 on socks5_addr

kill -HUP $(pgrep phantom-server)              # reload users + certificate
```

## Clients

| Client | `phantom://` | `trojan://` (temporary) |
|:---|:---|:---|
| phantom-client | ✅ | — |
| sing-box, mihomo, NekoBox | — | ✅ mux: `smux` or `h2mux` |
| v2rayN (Xray) | — | ✅ turn mux off |
| Shadowrocket | — | ✅ |

For `trojan://` apps:

- sing-box, mihomo: set `max_connections: 4`, `min_streams: 4` and
  `padding: true` (mihomo: `max-connections`, `min-streams`). Without them most
  requests pay a full handshake, and the sizes of what the app sends show.
- Turn on TLS 1.3 if the app has the option (Quantumult X: `tls13=true`).
  Without mux, the server can pad its answers only then, and not over WebSocket.

Client developers: Go programs can use the `client` package
(`go get github.com/phantom-go/phantom/client@main`); its API may still change.
For other languages, see the [protocol specification](docs/protocol-spec.md).

## Docs

[Protocol](docs/protocol-spec.md) · [Design](docs/design.md) · [Philosophy](docs/philosophy.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0](LICENSE)
