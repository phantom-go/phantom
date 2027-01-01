# Phantom

![Version](https://img.shields.io/badge/version-v3.5.1-blue) ![License](https://img.shields.io/badge/license-AGPL--3.0-orange) ![Go](https://img.shields.io/badge/go-1.26.12%2B-00ADD8)

An encrypted proxy with its own protocol, `phantom://`, over TLS, WebSocket or
HTTP/3 (QUIC). Visitors without the password see an ordinary website.

> [!IMPORTANT]
> `trojan://` support is temporary and may end at any time. Use `phantom://`.

## Set up

**1. The server** – Debian, Ubuntu or CentOS, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/phantom-go/phantom/main/docs/install.sh)
```

It asks for a domain, which is optional, sets everything up, checks that the
server works, and prints your link and its QR code.

**2. The client** – Linux with systemd, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/phantom-go/phantom/main/docs/client.sh)
```

It asks for the link and tries it. Then a SOCKS5 proxy runs on `127.0.0.1:1080`,
and starts with the machine. Network settings stay as they are.

On macOS, Windows or another Linux, download phantom-client from the
[releases](https://github.com/phantom-go/phantom/releases) and run:

```bash
./phantom-client --import    # once: paste the link
./phantom-client             # the proxy runs until you end it
```

The link contains your password. Keep it private.

## Manage

Run the same line again and choose from the menu:

| | Server | Client |
|:---|:---:|:---:|
| Update | 2 | 1 |
| Show a link and its QR code | 4 | – |
| Add or remove a user | 5, 6 | – |
| Change the link | – | 2 |
| Check that it works | – | 3 |
| Uninstall | 3 | 4 |

- **Updating** keeps users, passwords, certificates and links. If the new version
  does not work, the old one comes back by itself. Server and client may differ in
  version as long as both are 3.x.
- **Uninstalling the server** gives Nginx its original settings back and closes the
  ports that the installer had opened. SSH and the firewall stay on.
- **Uninstalling the client** removes its program, settings and service. There is
  nothing else.

**It does not connect?**

- The provider's own firewall has to let in port 443, TCP and UDP.
- For a server without a domain, links from installers before 3.2 are refused:
  they lack the fingerprint of the certificate. "Show users" prints new ones.
- The log tells more: `journalctl -u phantom-client` on the client,
  `journalctl -u phantom-server-tcp -u phantom-server-quic` on the server.

## Features

- **One connection for everything.** A new request needs no handshake, and a
  stalled download blocks no other.
- **Looks like a website.** Chrome's TLS fingerprint (TCP, WebSocket) or
  standard HTTP/3 (QUIC).
- **Hides the handshakes inside the tunnel.** In our lab a fixed detection rule
  flagged 99.6% of sessions without this and 1–5% with it. A model trained on
  Phantom's own traffic can still recognise it.
- **Encrypted DNS only.** Quad9, Cloudflare and AdGuard stand in for one
  another; if none answers, the connection fails. The hosting provider still
  sees destination IPs and TLS server names.
- **Certificate pinning** for servers without a domain.
- **Safe defaults.** Bans for password guessing, no access to the server's
  private network, services without root rights, signed releases.

## Reviews welcome

The [protocol specification](docs/protocol-spec.md) describes the protocol and
its cryptography in full. Nobody outside the project has reviewed them yet. If
this is your field, you are warmly invited: open an issue, whatever the size of
the finding.

Until then, if being discovered would put you in danger, let Phantom be one of
several protections, not the only one.

## Configuration

The installers write these files. Changes by hand need a restart:

| | File | Then |
|:---|:---|:---|
| Server | `/etc/phantom/config.json` | `systemctl restart phantom-server-tcp phantom-server-quic` |
| Client | `/etc/phantom-client/config.json` | `systemctl restart phantom-client` |

For users, the certificate and the website, `reload` in place of `restart` is
enough on the server. It ends no connections but those of removed users.

<details>
<summary>All options</summary>

| Option | Side | Default | Meaning |
|:---|:---|:---|:---|
| `transport` | both | `tcp` | `tcp`, `ws` (WebSocket, for CDNs) or `quic`. A server with `ws` offers no QUIC |
| `ws_path` | both | random (installer) | WebSocket path, the same on both sides; choose a random one |
| `fallback_addr` | server | `127.0.0.1:8080` (installer) | the website for visitors without the password |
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

<details>
<summary>Setting up by hand</summary>

A certificate for a server without a domain, and its fingerprint:

```bash
IP=203.0.113.10   # your server's public IP
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout server.key -out server.crt -days 3650 -nodes \
  -subj "/CN=$IP" -addext "subjectAltName=IP:$IP"
openssl x509 -in server.crt -noout -fingerprint -sha256
```

`server.json`; the website runs on `fallback_addr`:

```json
{
  "server": {
    "listen": ":443",
    "passwords": ["your-password"],
    "cert_file": "server.crt",
    "key_file": "server.key",
    "fallback_addr": "127.0.0.1:8080"
  }
}
```

`client.json`; with a certificate from a CA, leave out the last two lines:

```json
{
  "client": {
    "server_addr": "203.0.113.10:443",
    "password": "your-password",
    "socks5_addr": "127.0.0.1:1080",
    "verify": false,
    "pinned_cert_sha256": "AB:CD:…:EF"
  }
}
```

```bash
# Port 443 needs root or CAP_NET_BIND_SERVICE; prefer an unprivileged user
# (see docs/phantom-server.service).
./phantom-server --config server.json          # a second one with --quic for QUIC
./phantom-client --config client.json

kill -HUP $(pgrep phantom-server)              # reload users, certificate, website
```

</details>

## Other apps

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

## For developers

Go programs can use the `client` package
(`go get github.com/phantom-go/phantom/client@main`); its API may still change.
For other languages, see the [protocol specification](docs/protocol-spec.md).

[Protocol](docs/protocol-spec.md) · [Design](docs/design.md) · [Philosophy](docs/philosophy.md) · [Changelog](CHANGELOG.md) · [AGPL-3.0](LICENSE)
