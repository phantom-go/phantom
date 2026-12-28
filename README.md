# Phantom

![Version](https://img.shields.io/badge/version-v3.1.0-blue) ![License](https://img.shields.io/badge/license-AGPL--3.0-orange) ![Go](https://img.shields.io/badge/go-1.26.12%2B-00ADD8)

**A next-generation encrypted transport, built from the ground up for speed,
stealth and security — with its own native `phantom://` protocol.**

One connection carries every request. QUIC that speaks standard HTTP/3. A TLS
handshake modelled on Chrome's, with post-quantum key exchange. A server that
looks like an ordinary website to anyone who probes it, and serves nothing
else before the password is checked. And a compact codebase (about 7,000
lines of Go) that you can actually audit.

> [!IMPORTANT]
> **`trojan://` support is temporary and may end at any time.** Its links will
> stop working then. Use **`phantom://`**.

---

## Why Phantom

### ⚡ Built for speed
- **Native QUIC transport over real HTTP/3** — no TCP head-of-line blocking
  and faster loss recovery, ideal for mobile and long-distance links.
- **True stream multiplexing with per-stream flow control** — one TLS session
  carries every connection, so while it is open a new request costs no
  handshake; and a stalled download never freezes your other tabs.
- **Zero-waste hot path** — headers and UDP frames go out in a single write
  with no heap allocation; relay buffers are pooled and grow only for bulk
  transfers.
- **Adaptive session pool** — opened on demand, grown only under load, and
  closed after 5 idle minutes: no around-the-clock heartbeat.
- **NAT-friendly UDP** — every destination sees the same source port, as
  games, WebRTC and P2P hole punching expect; replies are accepted only from
  addresses you have contacted.

### 🛡 Built for stealth
- **Browser-grade TLS fingerprint** (TCP and WebSocket modes) — a Chrome
  ClientHello via uTLS (its newest Chrome profile, Chrome 133), including the
  post-quantum X25519MLKEM768 key share.
- **Nothing says "Phantom"** — standard ALPN (`http/1.1`; `h3` for QUIC), a
  neutral self-signed certificate on new installs, and QUIC streams that are
  ordinary HTTP/3 `CONNECT` requests.
- **Active-probe defense** — nothing is reachable before the password is
  checked; everything else, down to a one-byte probe, goes straight to a real
  web server (HTTP/1.1, or HTTP/3 over QUIC). Scanners see a normal website,
  answered as fast as the website itself answers.
- **Hides the handshakes inside the tunnel** — every website you open makes
  its own TLS handshake inside the tunnel, and its sizes are what published
  "TLS in TLS" detectors look for. Phantom pads the start of every proxied
  connection to look like an ordinary request and response, merges small
  writes, and sends full-size TLS records like nginx. In our lab a fixed
  detection rule of that kind flagged 99.6% of sessions without these
  measures and 1–5% with them, for about 27 KB of extra traffic per new
  connection. A censor that trains a model on Phantom's own traffic can
  still tell it apart: the research finds that multiplexing and padding
  reduce these signs but cannot remove them.
- **CDN-ready WebSocket mode** on a random path that only your clients know.

### 🔒 Built for security
- **Certificate pinning** — real man-in-the-middle protection even on
  IP-only, self-signed servers.
- **Private DNS, without exceptions** — the server looks up destinations only
  over encrypted DNS, with padded queries, never in plaintext through the
  hosting provider's resolver. Three independent operators (Quad9, Cloudflare,
  AdGuard), each over TLS (port 853) and HTTPS (port 443), stand in for one
  another; if none of them answers, the connection fails. (As with any proxy, the provider can still see the
  destination IPs and the TLS server names of the connections it carries.)
- **Brute-force protection** — automatic bans, IPv6-aware (per /64), with
  per-source limits so a single source cannot lock other users out.
- **SSRF guard** — clients cannot reach the server's private network or cloud
  metadata, checked on the exact address at connect time.
- **Least privilege** — the installer runs the server as an unprivileged user
  in a sandboxed systemd service; releases (from v2.0.0) carry signed build
  provenance and are checksum-verified on install.

### 🧰 Built for operators
- **One-line install** with automatic TLS, firewall and QR codes.
- **Hot reload** of users *and* certificates — no dropped connections,
  automatic after Let's Encrypt renewal.
- **Per-user identities and traffic metrics** — revoke one stolen device
  without touching anyone else: its new connections are refused at once.

---

## Performance

| Benchmark | Result |
|:---|:---|
| Single-stream tunnel throughput (TLS + smux) | **257 MB/s** (≈ 2 Gbps on one stream) |
| Concurrent streams (open → 1 KB echo → close, in parallel) | **~24,000 streams/s** |
| Stream round-trip latency (open → 1 B echo → close) | **~83 µs** |

> Measured on a 4-vCPU virtual machine, TLS + smux over loopback. Results vary
> with hardware and network. Reproduce with
> `go test -run xxx -bench . -benchmem ./internal/benchmark/`.

**Resource gains** (each pair measured on the same machine with the same
toolchain):

| Measure | Before | Now |
|:---|:---|:---|
| New connection via a `trojan://` app, 100 ms RTT² | 306 ms (no mux) | **102 ms** (app mux on, v3.0) |
| Memory per idle proxied connection¹ | 87.5 KiB (v1.3.1) | **27.9 KiB** (v2.0) |
| Server cost of an idle, connected client | forever (v1.3.1) | **released after 5 min** (v2.0) |
| UDP sockets per association | 1 per destination (v1.3.1) | **1** (v2.0) |
| Handshake header encode | 188 ns · 8 allocs · 5 writes (v1.2) | **41 ns · 0 allocs · 1 write** |
| Handshake header parse | 490 ns · 12 allocs (v1.2) | **320 ns · 4 allocs** |
| Memory garbage per relayed connection | 68 KB (v1.2) | **4 KB** |
| Concurrent connects on a cold client | 64 TLS handshakes (v1.2) | **1 handshake** |
| One stalled stream blocks the session | yes (v1.2) | **no** |

¹ End-to-end test with client, server and target in one process; the server's
own share is smaller. ² Time to the first response byte of a new proxied
connection over an emulated 100 ms path: without mux every connection needs its own TCP and TLS handshakes; with
sing-box / mihomo multiplex it is one round trip. `phantom://` always works
this way.

---

## `phantom://` vs. `trojan://` compatibility mode

| | `phantom://` | `trojan://` (temporary) |
|:---|:---:|:---:|
| TCP & UDP proxying | ✅ | ✅ |
| Native QUIC transport (as standard HTTP/3) | ✅ | — |
| Multiplexed streams (no handshake per request) | ✅ | if the app's mux is on¹ |
| Per-stream flow control (no head-of-line blocking) | ✅ | `h2mux` only |
| Browser-grade TLS fingerprint | ✅ | depends on the app |
| Hides the handshakes inside the tunnel | ✅ both directions | server's side only² |
| Adaptive multi-session pool | ✅ | — |
| Future protocol features | ✅ | — |

¹ sing-box and mihomo (Clash Meta) "multiplex" with `smux` or `h2mux` (the
sing-box default), with or without padding, and trojan-go-style mux. Xray's
mux and `yamux` are not supported: turn mux off in those apps.
² The server pads its first answer in every `trojan://` mode, with no change to
the app (without mux: TLS 1.3 only, and not over WebSocket). What the app
sends, only the app can pad: sing-box and mihomo do with `padding: true`.

> [!TIP]
> In sing-box or mihomo, set the multiplex options `max_connections: 4`,
> `min_streams: 4` and `padding: true` (mihomo: `max-connections`,
> `min-streams`). With the defaults an open connection is reused only while
> it is idle, so most requests still pay a full handshake; padding also hides
> the sizes of what the app sends.

> [!TIP]
> If your `trojan://` app has a TLS 1.3 option (for example `tls13=true` in
> Quantumult X), turn it on: every new connection saves one round trip, and
> the server certificate is sent encrypted instead of in plain text, and the
> server can pad its answers.

---

## Install

```bash
bash <(curl -sL https://raw.githubusercontent.com/phantom-go/phantom/main/docs/install.sh)
```

Debian / Ubuntu / CentOS, as root. The installer sets up Nginx (fallback site),
a TLS certificate (Let's Encrypt with a domain, otherwise self-signed), a random
password, the firewall and systemd services, then prints your connection link
and QR code.

Run it again to manage the server:

```
[1] Install Phantom
[2] Upgrade Phantom (keeps users & certificates)
[3] Uninstall Phantom
[4] Show users (URI + QR code)
[5] Add user
[6] Remove user
[7] Exit
```

**Upgrading?** Choose `[2]`: it installs the latest release and keeps every
user, password and certificate, so existing links keep working.
**phantom-client and phantom-server must both be 3.x** (the session is now
authenticated before anything else); `trojan://` apps are not affected.
Upgrades from 1.x also move the service to the unprivileged `phantom` user
and enable encrypted DNS; self-signed servers from before 2.0 keep their old
certificate so pinned clients keep working (reinstall with `[1]` for a
neutral one). Details: [Changelog](CHANGELOG.md).

Each password is a separate user with its own traffic metrics. Adding or
removing one takes effect immediately for new connections, without
disconnecting anyone else.

---

## Configuration

### Server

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

### Client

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

Using an **IP address with a self-signed certificate**? Add these two lines —
the installer prints the fingerprint:

```json
    "verify": false,
    "pinned_cert_sha256": "AB:CD:…:EF"
```

Without the pin, `verify: false` does not check who you are talking to.

<details>
<summary>All options</summary>

| Option | Side | Default | Meaning |
|:---|:---|:---|:---|
| `transport` | both | `tcp` | `tcp`, `ws` (WebSocket, for CDNs) or `quic` |
| `ws_path` | both | random (installer) | WebSocket path; clients must use the server's path. Without one, the shared old default `/api/v1/stream` is used and the server warns |
| `tls_fingerprint` | client | `HelloChrome_Auto` | also `HelloRandomized`; `HelloFirefox_Auto` / `HelloEdge_Auto` imitate outdated browsers and are not recommended |
| `verify` | client | `true` | verify the server certificate against a CA |
| `pinned_cert_sha256` | client | — | accept only this exact certificate |
| `session_pool_size` | client | `1` | max connections to the server (more = faster, less stealthy) |
| `session_growth_threshold` | client | `16` | streams per connection before opening another |
| `session_idle_timeout` | client | `300` | seconds with no open connections before the link to the server is closed (`-1` = always on) |
| `allow_lan_socks5` | client | `false` | allow SOCKS5 on a non-loopback address (it has no password!) |
| `trust_proxy_headers` | server | `false` | trust `X-Real-IP` / `X-Forwarded-For` — only behind your own reverse proxy |
| `allow_private_targets` | server | `false` | let clients reach private / internal addresses |
| `encrypted_dns` | server | built-in | DNS servers for destinations, in order: `"IP#name on its certificate"`, e.g. `["9.9.9.9#dns.quad9.net"]`. Asked over TLS (853) and HTTPS (443, path `/dns-query`); with `IP:port#name` only over TLS on that port. Default: Quad9, Cloudflare, AdGuard (no filtering) |

Log level: `--log-level` or `PHANTOM_LOG_LEVEL` (`debug`, `info`, `warn`, `error`).

</details>

---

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

---

## Clients

| Client | Platform | `phantom://` | `trojan://` (temporary) |
|:---|:---|:---|:---|
| phantom-client | All | ✅ | — |
| Shadowrocket | iOS | Pending | ✅ |
| NekoBox | Android | Pending | ✅ (mux: smux / h2mux) |
| v2rayN | Windows | Pending | ✅ (turn Xray mux off) |
| Clash Meta / Mihomo | All | Pending | ✅ (mux: smux / h2mux) |
| sing-box | All | Pending | ✅ (mux: smux / h2mux) |

### Bring `phantom://` to your client

Phantom's wire format is small and documented, with a complete
reference implementation in Go (`internal/protocol`, `internal/transport`).
Adding native support gives your users QUIC (as standard HTTP/3), true
multiplexing and Phantom's full performance — far beyond what the
compatibility mode can offer.

Start with the [Protocol Specification](docs/protocol-spec.md); issues and
pull requests from client developers are very welcome.

---

## Docs

[Design](docs/design.md) · [Protocol](docs/protocol-spec.md) · [Philosophy](docs/philosophy.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service, you
must make its source available to its users.
