# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [3.1.0] - 2026-12-27

Ends cancelled transfers at once instead of minutes later or never, fixes
connections that were cut or misbehaved after five one-sided minutes, never
looks up a destination in plaintext any more, and brings the padding of
the native protocol to the server's side of `trojan://`. The protocol is
unchanged (0.4). Every fix was reproduced against 3.0.0 first and has a
regression test.

### Notice
- **`trojan://` support is temporary and may end at any time.** Its links will
  stop working then. Use `phantom://`.

### Breaking
- **`encrypted_dns` replaces `dns_over_tls` and `dns_tls_name`.** Each server
  is written `"IP#name on its certificate"`. The installer converts the
  config on upgrade; by hand, remove the two old settings to use the built-in
  servers. The server does not start while `dns_over_tls` is present.

### Security & privacy
- **No plaintext DNS, ever.** Destinations are looked up only over encrypted
  DNS. The system resolver is no longer used: not when `encrypted_dns` is not
  set (the built-in servers are) and not when no server answers (the
  connection fails, and the log says why).
- **Three operators, two transports.** Quad9, then Cloudflare, then AdGuard
  (no filtering), each over TLS (port 853) and HTTPS (port 443). The next one
  is asked when the last has failed or has not answered for 1.5 s, always
  another operator over the other transport, so neither one operator nor one
  blocked port can prevent an answer. Normally a name goes to one operator
  only. Before, both servers were Quad9 on port 853: one blocked port took
  out both. At startup the log says which server answered, or that none did.

### Traffic analysis
- **`trojan://` answers no longer show the website's handshake.** The first
  answer of every proxied TCP connection is padded to the size of a typical
  web response (8–64 KB), as `phantom://` does, without any change to the
  app: through TLS 1.3 record padding (plain Trojan), padding frames (smux:
  trojan-go, sing-box, mihomo) or a padded response header (`h2mux`). With a
  sing-box client and a small HTTPS site, every first answer used to be
  3.2 KB on the wire; now they range from about 10 to 64 KB. Limits: what the app
  sends is up to the app, plain Trojan needs TLS 1.3 and is not padded over
  WebSocket. Cost: up to 64 KB more per new connection, about 27 KB on
  average. Tested with sing-box, mihomo and Xray.
- `h2mux` sessions merge small writes into one TLS record, as smux sessions
  already did.

### Fixed
- **Cancelled downloads were not released.** smux ends a stream with one kind
  of frame, whether the client has only finished sending or is gone. When an
  app cancelled a download,
  - `phantom://` over TCP and WebSocket kept the connection to the target,
    with up to 1 MB of data, until the idle timeout minutes later;
  - `trojan://` over smux (trojan-go, sing-box, mihomo) went on sending the
    whole rest of the download to a client that threw it away.

  Both now end within one round trip, and so does an upload whose target has
  gone. phantom-client and phantom-server tell each other when a stream is
  abandoned (see "End of a Stream" in the protocol specification); this works
  with 3.0.0 on the other side as well. QUIC, `h2mux` and plain Trojan were
  not affected.
- **Long one-sided transfers.** The relay extended only the read deadline of
  the side that was sending. After five minutes of a download with nothing
  uploaded (or the reverse), the deadline of the silent side expired:
  - `h2mux`: a download made the server spin at full load until it ended, and
    anything uploaded afterwards was lost; an upload was cut off;
  - WebSocket without mux: the download was cut off.

  Activity in either direction now extends the deadlines of both ends. A
  silent connection is closed after 5 to 7.5 minutes.
- **DNS servers that drop packets.** One unresponsive server used up the time
  for the whole lookup: the second server was never asked, and every new name
  failed after 10 s. Such a server now costs 1.5 s, once: for the next 10
  minutes lookups start with the one that worked. That includes servers that
  accept a query and never answer it. Connecting to the target has a time
  limit of its own.
- If only the A or only the AAAA query succeeds, the answer is kept for at
  most 15 s instead of its full lifetime (up to 30 minutes).
- A read deadline that expired inside a shaped frame lost the position in the
  stream.
- An error returned together with the last data was dropped by the relay.
- phantom-client: a session used only by short streams could be closed as
  idle; a session still being dialled when the pool closed was leaked.
- phantom-client: a UDP association over QUIC could close its stream while a
  datagram was still being written to it.

### Changed
- The tests generate their own certificate: nothing is skipped any more when
  `server.crt` / `server.key` are missing.
- A conformance test runs the same expectations (long one-sided transfers,
  half-close, cancelled transfers, delivery up to the last byte, idle
  timeout, nothing left behind) through the server over every transport and
  `trojan://` mode; another one checks that connections sharing a session do
  not affect one another.

## [3.0.0] - 2026-12-11

Closes the last pre-authentication gap of the native protocol, hides the
TLS handshakes of the websites carried inside the tunnel from rule-based
"TLS in TLS" detection, and makes `trojan://` apps much faster when their
multiplexing is on. Every change has regression tests; Trojan multiplexing
was also tested against the real sing-mux client library (smux and h2mux,
with and without padding, TCP and both UDP modes).

> 3.0.0 was first published on 2026-12-09 and replaced on 2026-12-11 by this
> release, which adds stream shaping to protocol 0.4. Builds from 2026-12-09
> do not work with it: update phantom-server and phantom-client together.

### Breaking
- **Protocol 0.4: phantom-client and phantom-server must both be 3.0.** A
  native session now starts with a session header carrying the password
  (`CMD 0x7F`), and each stream carries only its request (command +
  address). QUIC streams likewise carry only the request. The first three
  writes in each direction of a TCP stream are framed and padded (stream
  shaping, below). `trojan://` apps are not affected.
- The TCP listener offers ALPN `http/1.1` only (see below). A `trojan://` app
  configured to offer *only* `h2` must add `http/1.1`.
- `fallback_h2_addr` is no longer used (and is removed from the config on
  upgrade); the installer's nginx no longer runs an HTTP/2 backend.

### Security & anti-probing
- **No session without a password.** Up to 2.0.x a phantom-client session was
  an smux session that authenticated per stream, so anyone could open one:
  one smux frame (8 bytes) kept a connection open in silence where a web
  server answers "400 Bad Request", and one address could hold any number of
  such sessions (150–190 KiB each in our measurement, so 10,000 of them take
  1.5–1.9 GB).
  Now everything before a valid password goes to the website.
- **No HTTP/2 on the TCP listener.** A real HTTP/2 server sends its SETTINGS
  frame as soon as the handshake completes; a proxy server must first see
  whether the client is one of its own, so a client that negotiated `h2` and
  stayed silent could tell the two apart. With HTTP/1.1 neither speaks first,
  exactly like nginx. (WebSocket mode keeps HTTP/2: there a real HTTP server
  answers visitors. QUIC is unchanged.)

### Traffic analysis
- **The handshakes inside the tunnel no longer show.** Every website opened
  through a proxy makes its own TLS handshake inside the tunnel; its sizes
  and timing (a ~1.8 KB ClientHello, a few-KB answer one round trip later, a
  small Finished) are what published "TLS in TLS" detectors look for. We
  rebuilt such a detector in a lab (sites over HTTP/2 and HTTP/1.1, 100 ms
  round trip, 240 browsing sessions per variant). With the first 3.0.0
  build it flagged 99.6% of sessions (and 0.2% of ordinary HTTPS
  connections); 94% of all inner handshakes were individually visible.
  With this release it flags 2.9% of sessions (other builds of the same
  measures: 1.2–4.6%) and 0.7% of inner handshakes are visible. Cost: about
  17% more traffic in the lab (about 27 KB per new connection on average);
  connection setup time is unchanged, and bulk throughput is unchanged over
  a 2 ms path (within 4% on loopback). Honest limit: a classifier trained on Phantom's own traffic
  still recognises it in the lab, as the published research predicts for
  any multiplexing proxy. The measures:
  - **Stream shaping** (protocol 0.4): the first three writes in each
    direction of every TCP stream are padded, so the server's first answer
    is sized like a web response (8–64 KB) and the client's follow-ups like
    requests.
  - **Coalesced writes**: small frames written within 300 µs leave in one
    TLS record instead of one record each (window updates, which the peer
    may be waiting for, go out at once); the session header no longer goes
    out as a record of fixed size, and its placeholder address now has a
    random length.
  - **The request waits for the first payload** (up to 100 ms, as Xray does),
    so a new connection opens with one record. Protocols where the server
    speaks first (SSH, SMTP) start up to 100 ms later; an app that connects
    and sends nothing no longer opens a stream at all.
  - **Full-size TLS records** from the start, like nginx (Go sent ~1.2 KB
    records for the first 128 KB of every connection).

### Added
- **Multiplexing for `trojan://` apps.** sing-box and mihomo (Clash Meta)
  "multiplex" with `smux` or `h2mux` (the sing-box default), with or without
  padding, including UDP; and trojan-go-style mux. A new connection no longer
  needs its own TCP and TLS handshakes: over an emulated 100 ms path the first
  response arrives after 102 ms instead of 306 ms. Xray's mux and `yamux` are
  refused with a log message saying how to fix the app.

### Changed
- UDP datagrams from the client are read into a per-association buffer
  instead of a new allocation each.
- A UDP association now waits for its reader to stop before returning, so
  nothing is written to a stream after it has been handed back.

## [2.0.1] - 2026-12-09

Security and bug-fix release. Every fix was reproduced against v2.0.0 first;
each has a regression test. No configuration or client changes are needed.

### Security
- **Rebuilt with Go 1.26.12 and golang.org/x/net 0.64.0.** The v2.0.0
  binaries (Go 1.26.11) were affected by GO-2026-7051 and three related
  standard-library issues, reachable without a password through the
  website fallback in WebSocket and QUIC modes: one request with a long
  Unicode host name cost about 200 ms of CPU (8 such requests on one HTTP/2
  connection: 812 ms; now 4 ms). TCP mode was not affected.
- quic-go 0.66.0 (HTTP/3 correctness and AEAD integrity-limit fixes),
  coder/websocket 1.8.16, golang.org/x/crypto 0.60.0, x/sys 0.50.0,
  x/text 0.44.0. `go.mod` now requires Go 1.26.12, so source builds cannot
  use an affected toolchain.

### Privacy & anti-probing
- **Short requests reach the website at once.** The server waited for 59
  bytes before deciding, so a short but complete request (for example
  `GET / HTTP/1.0` + blank line, or an HTTP/2 preface) was answered only
  after 10 seconds — a real web server answers immediately. The header is now
  checked byte by byte and anything else goes to the website without delay.
- A silent connection is closed 60 s after it was accepted, like nginx; it
  was 70 s (10 s handshake timeout + 60 s).
- **WebSocket path is no longer the same everywhere.** The installer writes a
  random `ws_path` (also added on upgrade unless the server already runs in
  WebSocket mode) and shows it; clients in WebSocket mode must use the same
  path. A server still using the old shared default `/api/v1/stream` logs a
  warning with a random suggestion.

### Fixed
- **UDP stopped working after 256 destinations.** A UDP association never
  forgot a destination, so long-lived ones (BitTorrent DHT, games, P2P)
  silently dropped every new peer. When full, destinations idle for 60 s —
  or failing that the least recently used one — are now forgotten.
- A Trojan-compatible client that sends its header late (more than 10 s
  after connecting, e.g. for a server-first application) is served instead of
  being sent to the website; it now has until the 60-second limit.
- Clients with multiplexing ("mux"/"multiplex") enabled failed with an
  obscure DNS error. The server now refuses them at once and logs how to fix
  the client (at most every 10 minutes).

## [2.0.0] - 2026-11-22

Security, privacy and resource overhaul following a full audit of v1.3.1.
Every item below was reproduced or measured before it was changed.

### Breaking
- **QUIC mode now runs over standard HTTP/3.** Each proxied connection is an
  HTTP/3 `CONNECT` request authenticated with `Proxy-Authorization`; ALPN is
  `h3`. phantom-client and phantom-server must both be 2.0 for QUIC. TCP and
  WebSocket modes stay compatible with 1.3.x clients.
- phantom-server runs as the unprivileged `phantom` user (installer and
  sample units). Manual installs must make the config and key readable by
  that user (mode 640, group `phantom`).

### Fixed
- **Legitimate users could be banned by their own computer.** The client
  opened a tunnel stream before the local SOCKS handshake and closed it unused
  when the handshake failed; the server counted every empty stream as a failed
  login. 20 ordinary local port checks or SOCKS4 attempts cut the user off for
  5 minutes (reproduced with the release binaries). The client now opens the
  stream only after a successful handshake, and the server no longer counts
  streams that carry no data. Wrong passwords still count.
- **One IP could lock every user out.** 4,096 idle TLS connections from a
  single address filled the global handshake budget, so the server refused
  all new connections. Unauthenticated connections are now also limited per
  source (64 per IPv4 address / IPv6 /64).

### Privacy & anti-probing
- **No Phantom-specific values on the wire.** The TCP listener advertises
  `h2, http/1.1` like any HTTPS site (an ALPN `phantom` probe used to
  confirm the server with certainty); QUIC uses `h3` (the `phantom` ALPN was
  readable by any on-path observer, since QUIC Initial packets are
  decryptable); WebSocket mode offers `http/1.1` exactly as a browser does
  for WebSockets.
- **Probes get the real website over the protocol they asked for:** HTTP/1.1
  and HTTP/2 (new `fallback_h2_addr`, served by an nginx HTTP/2 backend) on
  TCP, and genuine HTTP/3 responses on QUIC. Previously an `h2` probe got a
  TLS error and a QUIC probe got nothing a web server would send.
- **DNS-over-TLS for relay targets** (`dns_over_tls`, `dns_tls_name`; the
  installer defaults to Quad9). Lookups used to go in plaintext to the
  hosting provider's resolver, which could log every domain every user
  looked up. (Destination IPs and TLS server names remain visible to the
  network, as for any proxy.) Queries are padded (RFC 8467), answers are
  cached for their TTL,
  connections are reused and identical lookups coalesced; if the resolver is
  unreachable the system resolver is used and a warning is logged.
- New self-signed certificates name the server's IP instead of `CN=phantom`
  (existing ones are kept on upgrade so pinned clients keep working).
- nginx no longer reveals its version (`server_tokens off`) and advertises
  HTTP/3 (`Alt-Svc`), consistent with a site that serves QUIC.
- The fallback reverse proxy no longer adds `X-Forwarded-For`.
- Clients close the connection to the server after `session_idle_timeout`
  (default 300 s) instead of keeping it open forever with a 10-second
  heartbeat — a 24/7 traffic signature and a drain on phone batteries.
- Startup warnings for the outdated Firefox 120 / Edge 85 fingerprints, which
  lack post-quantum key exchange.

### Security
- **Least privilege:** a capability-restricted root process could still read
  `/etc/shadow` and SSH host keys (verified). The service now runs as
  `phantom`; certificates are copied to `/etc/phantom/tls` by a certbot
  deploy hook that ignores other certificates on the host.
- **Supply chain:** every GitHub Action is pinned to a commit SHA,
  govulncheck to a fixed version, and releases carry signed SLSA build
  provenance (`gh attestation verify <file> -R phantom-go/phantom`).

### Performance & resources
- Relay buffers start at 2 KiB and grow to 32 KiB only for bulk transfers:
  server memory per idle proxied connection 87.5 KiB → 27.9 KiB (−68%),
  throughput unchanged (−0.8%, within noise).
- UDP associations use one socket for all destinations (was one socket and
  goroutine per destination, up to 256), with endpoint-independent mapping
  (games, WebRTC, P2P) and address-and-port filtering (no open inbound port).
- Happy Eyeballs dialing (IPv6 first, IPv4 after 300 ms or on failure).
- The QUIC server keeps quic-go's default advertised limits so its transport
  parameters match other quic-go HTTP/3 servers.

### Installer
- `[2] Upgrade` migrates 1.x installs: creates the `phantom` user, moves
  Let's Encrypt certificates to `/etc/phantom/tls`, adds the HTTP/2 fallback
  and DNS-over-TLS, fixes permissions. Passwords and links are unchanged.
- nginx gets an HTTP/2 backend on 127.0.0.1:8081 (syntax chosen by nginx
  version; HTTP/1.1-only fallback if unsupported).

### Dependencies & toolchain
- Go 1.26.11 (none of its 12 fixes affected Phantom's runtime; build
  hygiene). Go 1.27.4 was measured and brings no benefit yet (±5 %, +0.6 MB
  binary); planned before Go 1.26 leaves support.
- quic-go's own `http3`/`qpack` packages are now compiled in (same upstream
  project; no new third-party maintainer).
- smux stays at 1.5.58: the 1.5.62 fixes do not apply to how Phantom uses
  smux, and that release adds two new dependencies.
- Removed dead code found by staticcheck.

## [1.3.1] - 2026-11-04

### Fixed
- **UDP through `trojan://` compatibility mode never worked.** UDP frames were
  encoded as `… Length | Payload | CRLF`; the Trojan standard (and our own
  protocol spec) is `… Length | CRLF | Payload`. Real Trojan clients
  (Shadowrocket, v2rayN, NekoBox, Clash, sing-box…) therefore failed on DNS,
  QUIC and any other UDP traffic. phantom-client and phantom-server now both
  use the standard layout (update both sides together).
- **QUIC throughput regression from the v1.3.0 systemd sandbox.** quic-go
  enlarges its UDP buffers to 7 MiB with `SO_RCVBUFFORCE`, which needs
  `CAP_NET_ADMIN`; the hardened unit no longer has it, so QUIC fell back to
  the ~208 KiB kernel default and dropped packets under load. The installer
  now raises `net.core.rmem_max` / `wmem_max` (no extra privilege needed) and
  enables BBR + fq congestion control where the kernel supports it.

### Added
- **Installer `[2] Upgrade`**: installs the latest release, refreshes the
  systemd units and network tuning, and keeps every user, password and
  certificate. Previously the only path was `[1] Install`, which generated a
  new password and certificate and locked every existing user out; `[1]` now
  warns and asks for confirmation when Phantom is already installed.

### Docs
- Protocol spec 0.2: documents the transport layers a native client must
  implement (smux v2 over TLS / WebSocket, one QUIC stream per connection,
  ALPN `phantom`), corrects the UDP frame description, adds `type=ws` /
  `path`. The previous spec described only the Trojan-compatible header, so a
  client built from it would not have been a native Phantom client.

## [1.3.0] - 2026-11-03

Security and performance overhaul.

### Changed
- **phantom-client now always uses smux v2** (per-stream flow control), so
  it needs a v1.3.0+ server. The server still accepts v1 and v2.
- **Clearer guidance to use `phantom://`.** The README, installer output and
  server log now note that `trojan://` is a temporary compatibility option
  (basic proxying only, may be removed in a future release).
- README simplified.

### Security
- **Slowloris fix (server).** A client that completed TLS and then sent
  nothing was held open forever (the first-byte peek had no deadline).
  Silent connections are now closed after 60 s, matching nginx's default
  `client_header_timeout` so timing does not distinguish the server from
  the fallback.
- **Unauthenticated stream flood (server).** One unauthenticated smux/QUIC
  session could open thousands of streams, each costing a goroutine and a
  10 s parse window. Now at most 64 pending handshakes per session and 4096
  process-wide; malformed streams inside a tunnel count towards the IP ban,
  and a session is dropped once its peer is banned.
- **X-Forwarded-For spoofing behind a proxy.** With `trust_proxy_headers`
  the *left-most* XFF entry (client-controlled) was trusted, letting anyone
  pick their rate-limit identity or get innocent IPs banned. Now
  `X-Real-IP`, else the right-most XFF entry. Header values are parsed,
  never DNS-resolved (previously a hostname in the header triggered a
  server-side DNS lookup).
- **SSRF guard hardened.** The address check now runs at connect time on
  the exact socket address (closing DNS rebinding completely) and also
  blocks CGNAT `100.64/10` (incl. Alibaba Cloud metadata `100.100.100.200`),
  `0/8`, `198.18/15`, `240/4`, Teredo, and NAT64 / 6to4 addresses that embed
  a private IPv4 (e.g. `64:ff9b::7f00:1` → 127.0.0.1).
- **Rate limiter.** IPv6 is keyed by /64 (a single host could previously
  rotate through 2^64 addresses and never be banned). Eviction at the
  100 k-entry cap was an O(n) scan per failure under the global lock
  (≈ 8.5 ms each); now amortised (≈ 14 µs).
- **Certificate pinning (client).** New `pinned_cert_sha256` gives MITM
  protection to self-signed deployments, which previously had none.
- **TLS certificate hot reload** on SIGHUP, plus a certbot deploy hook in
  the installer. Previously a renewed Let's Encrypt cert was never loaded
  and clients broke when the old one expired.
- **SOCKS5 UDP hijack (client).** Any local process could inject into, or
  steal replies from, another user's UDP association. The relay socket now
  only accepts the control connection's IP and locks to the first port;
  fragmented datagrams are rejected.
- **Server exited on transient Accept errors** (e.g. EMFILE) with status 0,
  which `Restart=on-failure` does not restart. It now backs off and retries.
- **Data race** on `fallback_addr` during SIGHUP reload removed.
- **Privacy:** every relayed destination was logged at INFO (users'
  browsing history in journald by default). Now DEBUG only.
- **Deployment:** systemd units sandboxed (capabilities reduced to
  `CAP_NET_BIND_SERVICE`, read-only filesystem, syscall filter, …) with
  `ExecReload`; installer uses a private `mktemp` dir (was predictable
  `/tmp` paths run as root) and verifies the release `SHA256SUMS`; config and
  key are created mode 0600 with no world-readable window; self-signed certs
  are ECDSA P-256. CI now runs gofmt, vet, `go test -race` and govulncheck
  before any release, builds with `-trimpath CGO_ENABLED=0`, and publishes
  `SHA256SUMS`.
- Config validation: transport names, `ws_path`, empty/duplicate passwords,
  `server_addr`; warning when the config file is readable by other users.

### Fixed
- **IPv6 targets never worked**: `Address.String()` produced `::1:443`
  instead of `[::1]:443`, which every dial rejected.
- **Long connections cut at exactly 5 minutes**: the server set an absolute
  deadline. Replaced by a 5-minute *idle* timeout shared by both directions.
- **Client pool thundering herd**: N concurrent requests on an empty pool
  opened N TLS sessions at once (64 requests → 64 handshakes) and exceeded
  `session_pool_size`. Now exactly one dial; others wait for it.
- Client: dial/handshake timeouts (a black-holed server hung the pool
  forever), SOCKS handshake deadline, accept-error backoff instead of a
  100 %-CPU log loop, UDP works when the SOCKS listener is on a LAN address.
- Half-close propagated through the rewind wrapper and QUIC streams;
  QUIC stream Close now releases the receive side.

### Performance
- Trojan header and UDP frames written in **one** write instead of five
  (each was a separate smux frame / TLS record): header encode 188 → 41 ns,
  0 allocations; UDP frame encode 0 allocations.
- Header parse 490 → 320 ns, 12 → 4 allocations.
- Relay uses pooled 32 KiB buffers: per-connection garbage 68 KB → 4 KB,
  ~20 % higher pump throughput.
- Rewind buffer released after authentication (−4 KiB per live connection,
  no extra copy of the first 4 KiB).
- smux v2 with 1 MiB per-stream windows removes head-of-line blocking: one
  stalled download no longer freezes every other connection in the session.
  Trade-off: v2 sends one extra flow-control frame when a stream is first
  read, adding roughly 15 µs per new stream on loopback (not a network round
  trip). The smux micro-benchmarks are therefore ~8–20 % below v1.2, in
  exchange for no head-of-line blocking.
- QUIC: larger flow-control windows, idle/handshake timeouts, unidirectional
  streams disabled. Dialer TCP keep-alive tuned.

### Dependencies
- **Go toolchain 1.26.6 → 1.26.10 and golang.org/x/net 0.59.0 → 0.62.0**
  (x/crypto 0.58.0, x/sys 0.49.0). Clears 10 vulnerabilities govulncheck
  found reachable from this project, all in the Go standard library:
  GO-2026-6809 (crypto/x509: distrust compromised intermediates),
  GO-2026-6617, -6613, -6612, -6611, -6610, -6605, -6603 (net/http, HTTP/1
  and HTTP/2 server/transport flaws), GO-2026-6608 (MIME header memory limit
  bypass) and GO-2026-6607 (crypto/tls ECH). CI now tracks the latest 1.26.x
  patch release automatically.
- quic-go 0.59.1 → 0.65.0, smux 1.5.57 → 1.5.58, coder/websocket
  1.8.14 → 1.8.15, klauspost/compress 1.17.4 → 1.20.3, brotli 1.0.6 → 1.2.7.

## [1.2.1] - 2026-06-08

### Security
- **Upgraded the Go toolchain to 1.26.6+ to clear 8 standard-library
  vulnerabilities.** A `govulncheck` scan on the previous toolchain (go1.26.3)
  flagged 8 issues reachable from this project's call paths — all in the Go
  standard library, none in project code or third-party dependencies:
  GO-2026-6218 (`net/url` quadratic `resolvePath`), GO-2026-6090 (`crypto/tls`
  post-handshake message flood), GO-2026-6089 (`net/http` H2C
  `ReadHeaderTimeout`), GO-2026-5972 (`encoding/asn1` recursion depth),
  GO-2026-5856 (`crypto/tls` ECH privacy leak), GO-2026-5039 (`net/textproto`
  unescaped error input), GO-2026-5037 (`crypto/x509` hostname parsing), and
  GO-2026-5026 (`net/http` IDNA Punycode). Rebuilding on the current toolchain
  resolves all of them; `govulncheck ./...` now reports zero affecting the
  project. No code or dependency changes were required.

### Changed
- **CI Go version bumped `1.25` → `1.26`** (`check-latest: true` keeps it on the
  newest 1.26 patch) so release builds match the toolchain the module now
  requires.

## [1.2.0] - 2026-06-08

### Added
- **Configurable client session pool.** New `session_pool_size` (default `1`).
  At `1` the client keeps exactly one session, so the TLS fingerprint appears
  once and there is no multi-connection signature — identical to previous
  behaviour. At `N > 1` the client round-robins new streams across up to `N`
  sessions for higher aggregate throughput and resilience: a single session
  dropping no longer stalls everything.
- **On-demand pool growth.** Sessions are never pre-opened. The pool starts
  empty, opens its first session on the first request, and only opens further
  sessions (up to `session_pool_size`) once the busiest existing session is
  carrying at least `session_growth_threshold` concurrent streams — avoiding
  the signature of `N` simultaneous handshakes at startup.
- **`session_growth_threshold` (default `16`).** The stealth/throughput dial:
  larger packs more streams onto each connection (fewer connections, stealthier);
  smaller opens new sessions sooner (more parallelism). Ignored when
  `session_pool_size == 1`.
- **QUIC keep-alive.** The QUIC dialer and listener now set a keep-alive period
  so an idle tunnel is not silently dropped by NAT/firewall middleboxes between
  requests.

### Fixed
- **Client TLS handshake moved out of the pool lock.** The (possibly slow)
  uTLS/QUIC handshake now runs with the lock released, so re-dialling a dead
  session no longer freezes every other in-flight request behind it.
- **Automatic session recovery.** A background keep-alive loop prunes dead
  sessions and re-establishes one after an idle gap, so the first request after
  a drop does not pay the full reconnect penalty mid-request.
- **`QUICNetConn` now honours the `io.Reader` contract.** Its placeholder
  `Read`/`Write` returned `(0, nil)`, which makes `io.Copy`/`io.ReadFull` spin
  at 100% CPU. They now return an explicit error, turning any accidental
  stream-level misuse into a loud failure instead of a busy-loop.
- **Oversized UDP datagrams no longer tear down the relay.** A datagram whose
  payload exceeds `MaxUDPPayloadLength` is now dropped individually (with a
  warning) instead of returning a fatal error that killed the entire UDP
  session in that direction. Applied on both the client and server relay paths.

### Security
- **Root-caused the SSRF TOCTOU / DNS-rebinding bypass.** The relay previously
  resolved-and-checked the target, then dialled the hostname again, allowing a
  hostile resolver to return a public IP for the check and an internal IP
  (e.g. `169.254.169.254`) for the connection. The target is now resolved
  exactly once, every returned address is verified against the guard, and the
  dial is pinned to the verified IP — the name is never handed to `Dial` a
  second time. Applied to both the TCP and UDP relay paths.
- **Rate-limiter memory bound.** The per-IP failure table now has a hard cap
  (`DefaultMaxEntries`). When full, the least-recently-seen *non-banned* record
  is evicted to make room; active bans are never evicted, so an attacker cannot
  flush a legitimate ban by spraying fresh source IPs. This closes a
  memory-exhaustion vector under a high-cardinality failure flood.

## [1.1.0] - 2026-06-02

### Added
- **TCP + QUIC dual-stack deployment.** `install.sh` now installs two
  independent systemd units, `phantom-server-tcp` (TCP/TLS on 443) and
  `phantom-server-quic` (QUIC on UDP/443), sharing a single config. Previously
  only TCP was served despite QUIC being advertised.
- **QUIC selectable via config.** `transport: "quic"` now enables the QUIC
  transport on both client and server, equivalent to the `--quic` flag, so a
  `phantom://...?type=quic` URI maps onto config without the flag.
- **SSRF guard.** The server refuses by default to relay (TCP or UDP) to
  loopback, link-local, private (RFC 1918 / ULA) and cloud-metadata
  (169.254.169.254) addresses, resolving hostnames first so a domain pointing
  at an internal IP is also blocked. Opt out with `allow_private_targets: true`.
- `--version` flag on both `phantom-server` and `phantom-client`. The version
  string is injected at build time via `-ldflags "-X main.version=..."` and
  wired into the release workflow.
- QUIC client URI shown by the installer alongside the TCP URI.

### Fixed
- `protocol.writeAddress` now returns an error for unknown address types and
  rejects empty domain names, instead of silently emitting a malformed packet.
- SOCKS5 handshake now verifies the client actually offered the no-auth method
  (0x00) and replies with 0xFF ("no acceptable methods") otherwise, per RFC 1928.
- Client UDP relay (`handleUDP`) now closes the tunnel stream on exit so the
  inbound read goroutine cannot linger.
- `install.sh` download now uses `curl -fsSL` and validates the archive and the
  extracted binary, instead of silently saving an HTTP error page.
- The legacy single-mode `phantom-server.service` unit is removed on
  (re)install and uninstall so it cannot double-bind port 443.
- `auth.Verify` now compares the credential hash against every configured
  password hash in constant time (crypto/subtle, no short-circuit) instead of a
  timing-variable map lookup.
- Removed an unused `QUICConnToNet` helper and a no-op `http2 on;` directive
  from the Nginx fallback block.
- `go.mod` toolchain directive aligned to Go 1.25 (1.24 reached EOL), matching CI.

## [1.0.0]
- Initial release: Trojan-compatible encrypted proxy with TCP/TLS and QUIC
  transports, WebSocket option, SOCKS5 front end, UDP relay, multi-user auth,
  rate limiting, hot config reload, and metrics.
