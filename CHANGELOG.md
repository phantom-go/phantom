# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions:
[Semantic Versioning](https://semver.org/).

## [3.5.1] - 2026-12-31

Only the two installers. The programs and the protocol are unchanged, so there is
no need to update them.

### Changed
- New passwords are 32 lowercase letters. Existing ones, also those of one's own
  choice, work as before.

### Fixed
- Both installers: after an update that did not work, they could say that the
  previous version was back when it was not, and delete the copy of it. Now they
  check, and otherwise keep the copy in `/root` and say where.
- Both installers: an update counted as successful when the service could not be
  restarted and the old program was still running.
- Both installers: with `NO_PROXY` set, the request that shows that the proxy works
  did not go through it.
- `docs/client.sh`: a full disk while the link was being changed could damage the
  settings.
- `docs/client.sh`: a client started by something else, like cron, had that service
  restarted in its place.

## [3.5.0] - 2026-12-30

Installing, updating and uninstalling. Protocol unchanged (0.4). In the programs
only one wrong warning is gone, so there is no hurry to update them.

### Added
- `docs/client.sh` installs phantom-client on Linux with systemd: it asks for the
  link, tries it, and starts the client with the machine. Run again, it updates,
  changes the link, checks or uninstalls. It leaves network settings alone.
- `docs/install.sh` shows progress. After an installation or an upgrade it signs in
  to the server and sends a request through it before it reports success.

### Changed
- An upgrade that does not work goes back to the previous version by itself.
- Uninstalling the server gives Nginx its original settings back, closes ports 80
  and 443 where the installer had opened them, and lists what is gone and what
  stays.
- Public addresses are read from the machine itself where possible, instead of
  asking a website.

### Fixed
- phantom-client: with a configuration file from systemd (`LoadCredential=`) it
  warned at every start that others could read it.
- The installer let only one SSH port through the firewall when sshd had several.
- On a server with `transport` `ws`, the QUIC service failed every few seconds. The
  installer now turns it off there.
- Without IPv6 in the kernel, Nginx and with it the installation failed on Debian.

## [3.4.0] - 2026-12-30

Protocol 0.4, with one rule added about when nothing is carried. It works with all
versions since 3.0, in any combination; less battery use needs the new
phantom-server.

### Added
- `client`: `KeepAlive` says how often the server is asked for a sign of life. A
  negative one asks only together with something that is sent anyway, for phones.
- `client`: `NetworkChanged` replaces connections from a network that the device
  has left. What is under way in one that still exists has half a minute to finish.
- `client`: `Lookup` finds the server's addresses in another way than the system.
- `tun`: `Direct` lists names and addresses that do not go through the server.
  `Status` counts the traffic.

### Fixed
- phantom-client: after a computer had been asleep, or when something on the way
  had forgotten the connection, requests failed for up to a minute. Now a new
  connection is made after 1.5 s without an answer, and they wait for it.
- phantom-server: SSRF guard now rejects zoned IPv6 addresses (e.g.
  `64:ff9b::...%eth0`) and additional IANA special-purpose/transition prefixes;
  rate limiter enforces its entry cap strictly when full of active bans; SIGHUP
  revocation now terminates active multiplexed sessions on the next stream;
  WebSocket non-upgrade requests on `ws_path` fall back cleanly to the website;
  invalid command bytes in the TCP handshake prefix fail immediately.
- phantom-client / transport / tun: fixed IPv6 WebSocket dialing and IPv6
  SOCKS5 `UDP ASSOCIATE` replies; validated SOCKS5 UDP headers before locking
  onto a client port; prevented stale private names removed from `tun.Direct`
  from leaking to the server; hardened `docs/install.sh` domain validation,
  fail-closed checksum verification, and atomic password management.

### Changed
- A configuration file with a field that does not exist, for example a misspelled
  one, is refused. Until now it was ignored.
- phantom-server: one connection of a client carries at most 8192 streams, 1024 of
  them UDP.
- phantom-server no longer sends anything while there is nothing to carry. Until
  now it sent a small packet every 10 s, which woke up phones, and so did the
  keep-alive of TCP every 15 s.
- phantom-server keeps the connection of a client that has vanished for up to 10
  minutes after its last stream has ended, instead of 1.

## [3.3.0] - 2026-12-29

Protocol unchanged (0.4). Update phantom-server as well as phantom-client, in any
order: the fix under Security is for both.

### Security
- What a connection sends while it is being ended could be replaced by what
  another connection sends, on the server also one of another user. That took a
  network that lets nothing through just then, over TCP or WebSocket; QUIC is not
  affected. The contents of HTTPS are encrypted in themselves.

### Added
- Package `client`, for other Go programs: `phantom://` over TCP, WebSocket and
  QUIC. phantom-client is now built on it. The API may still change.
- Module `tun`: carries the traffic of a virtual network interface through
  `client`, for apps that cover a whole device. No app uses it yet, and it is not
  part of phantom-server or phantom-client.

### Fixed
- phantom-client: a few downloads that an app had stopped reading, such as
  paused videos, blocked everything else: 5 or 6 over TCP and WebSocket, 2 over
  QUIC. There is now room for more than 60. Over QUIC, new requests go to another
  connection; what already runs beside such downloads may still have to wait.
- phantom-client: a request failed when another connection to the server could
  not be opened, even if there was room on the existing one.
- phantom-client: nothing limited how long a request waited for a connection to
  the server; now it fails after 30 s.
- DNS: closing a connection to an operator that had gone could hold up other
  lookups for 5 s.

### Changed
- phantom-client ends its connections when it is stopped (Ctrl-C, SIGTERM); the
  server kept them for up to a minute.
- phantom-client: at most 4096 connections of apps at a time, and no timers
  while there is no connection to the server.
- phantom-server: uploads that a target does not take may occupy 16 MiB per
  connection, before 4 MiB; that many then no longer block the others.

## [3.2.1] - 2026-12-29

### Privacy
- DNS: an answer that arrives just when a second operator is due is used, and
  the name no longer sent to that operator.

### Fixed
- QUIC: with 100 connections open, further ones waited and failed.
  phantom-client now opens another connection to the server.
- DNS: many new names at once opened two connections each, 80 for 40 names. Now
  at most 32 at a time over TLS, and a few over HTTPS.
- DNS: a site whose name server wrongly answers IPv6 queries with "no such name"
  was not found for 15 s if the IPv4 answer took more than 3 s.
- DNS: if one operator reports a failure and no other can be reached, its other
  addresses are asked too.

## [3.2.0] - 2026-12-29

Protocol unchanged (0.4): works with 3.0 and 3.1.

### Breaking
- phantom-client no longer starts with `verify: false` and no
  `pinned_cert_sha256`. Add the fingerprint, or import a new link: run the
  installer on the server and choose "Show users".

### Added
- `phantom-client --import`: paste a `phantom://` link. It is tried, and the
  configuration file written. Until now no program could open these links.
- Links carry the fingerprint of a self-signed certificate (`pinSHA256`).
  Links without it, from older installers, are refused.
- phantom-client says when the server does not accept the password.

### Privacy
- The server forgets the names it has looked up once they expire; they stayed in
  its memory until 8192 others had been looked up.
- Names of private networks (`.local`, `.lan`, `.internal`, `.home.arpa`,
  names without a dot) and `.onion` are not sent to DNS operators.

### Fixed
- Sites whose name servers wrongly answer IPv6 queries with "no such name"
  could not be opened.
- After the server restarted or the connection was closed, every request over
  TCP and WebSocket failed for up to a minute.
- A request to an unreachable server failed only after up to 40 s, now 10 s.
- A reload (SIGHUP) with an incomplete configuration locked out all users. It
  now takes over the whole file, or nothing if there is an error in it.
- A `ws_path` with a space or a brace ended the server at startup.
- Installer: links for servers in WebSocket mode, for IPv6 addresses and for
  passwords with special characters.
- Less memory traffic for UDP in phantom-client.

## [3.1.1] - 2026-12-27

### Fixed
- Sites whose name servers ignore IPv6 queries took up to 10 s to open.
- `encrypted_dns` with several addresses of one operator: operators now take
  turns, so one that is down no longer keeps the others from being asked.
- Idle DNS over TLS connections are dropped after 30 s; a dead one cost 5 s.

### Privacy
- A DNS server that fails late no longer causes a third operator to be asked.
- Copies of TLS secrets made for record padding are erased at once.

### Changed
- Shorter documentation.

## [3.1.0] - 2026-12-27

`trojan://` support is temporary and may end at any time. Use `phantom://`.

### Breaking
- `encrypted_dns` replaces `dns_over_tls` and `dns_tls_name`. The installer
  converts the config; by hand, remove the old settings. The server does not
  start while `dns_over_tls` is present.

### Privacy
- Destinations are looked up over encrypted DNS only: Quad9, Cloudflare,
  AdGuard, each over TLS and HTTPS. If none answers, the connection fails.
- `trojan://`: the server pads its first answer to 8–64 KB, as `phantom://`
  does. Without mux this needs TLS 1.3, and it does not work over WebSocket.

### Fixed
- Cancelled transfers are released at once (`phantom://` over TCP and
  WebSocket, `trojan://` over smux).
- Transfers in one direction only were cut, or kept the CPU busy, after five
  minutes (`h2mux`, WebSocket without mux).
- One unresponsive DNS server made every lookup fail.
- An answer for only one address family is kept for at most 15 s.
- Smaller fixes in stream shaping, the relay, the client's session pool and UDP
  over QUIC.

## [3.0.0] - 2026-12-11

Replaces the builds of 2026-12-09, which do not work with it.

### Breaking
- Protocol 0.4: phantom-client and phantom-server must both be 3.0.
- The TCP listener offers ALPN `http/1.1` only. An app set to offer only `h2`
  must add it.
- `fallback_h2_addr` is no longer used.

### Security
- Nothing, not even an idle session, is served before the password is checked.

### Privacy
- The TLS handshakes inside the tunnel are hidden: the first three writes in
  each direction are padded, small writes are merged, and TLS records have full
  size. A fixed detection rule flagged 2.9% of lab sessions instead of 99.6%,
  for about 27 KB per connection. A model trained on Phantom's traffic can still
  recognise it.
- No HTTP/2 on the TCP listener: a silent client could tell it from a real one.

### Added
- Multiplexing for `trojan://` apps: `smux` and `h2mux` (sing-box, mihomo) and
  trojan-go. Xray's mux and `yamux` are refused.

## [2.0.1] - 2026-12-09

### Security
- Go 1.26.12 and x/net 0.64.0: fixes GO-2026-7051 and three related issues,
  reachable without a password in WebSocket and QUIC modes.
- quic-go 0.66.0, coder/websocket 1.8.16, x/crypto 0.60.0.

### Privacy
- Short requests reach the website at once instead of after 10 s.
- Silent connections are closed after 60 s, like nginx.
- The installer writes a random `ws_path`.

### Fixed
- UDP stopped working after 256 destinations.
- Trojan clients that send their header late are served.
- Unsupported mux is refused with a clear log message.

## [2.0.0] - 2026-11-22

### Breaking
- QUIC mode uses standard HTTP/3: both sides must be 2.0.
- phantom-server runs as the user `phantom`, which must be able to read the
  config and the key.

### Security
- Certificates are copied to `/etc/phantom/tls` for the unprivileged service.
- GitHub Actions are pinned to commits; releases carry signed provenance.

### Privacy
- No Phantom-specific ALPN or certificate name.
- Probes get the real website over HTTP/1.1, HTTP/2 and HTTP/3.
- DNS over TLS for destinations.
- Unused connections to the server are closed after 5 minutes.

### Fixed
- Failed local SOCKS attempts could get a user banned.
- One address could use up all handshake slots.

### Changed
- 27.9 KiB instead of 87.5 KiB per idle connection.
- One UDP socket per association, with endpoint-independent mapping.
- IPv6 is tried first, IPv4 after 300 ms.
- Installer: `[2] Upgrade` migrates 1.x servers.

## [1.3.1] - 2026-11-04

### Fixed
- UDP frames follow the Trojan standard; UDP never worked with `trojan://`
  apps. Update both sides together.
- QUIC lost throughput in the systemd sandbox.

### Added
- Installer: `[2] Upgrade`, keeps users and certificates.

## [1.3.0] - 2026-11-03

### Security
- Silent connections are closed after 60 s; pending handshakes are limited.
- `X-Forwarded-For` could be forged behind a proxy.
- The guard for private addresses checks the address actually connected to, and
  covers CGNAT, NAT64, 6to4 and Teredo.
- IPv6 bans apply per /64.
- `pinned_cert_sha256` for self-signed servers.
- Other local processes could take over a SOCKS5 UDP association.
- Destinations are logged at debug level only.
- Sandboxed systemd units; downloads are verified.
- Go 1.26.10 and x/net 0.62.0 clear 10 known vulnerabilities.

### Fixed
- IPv6 targets never worked.
- Connections were cut after exactly 5 minutes.
- A cold client opened one TLS connection per request.
- Missing timeouts and half-close handling.

### Changed
- phantom-client uses smux v2 and needs a 1.3.0 server.
- Certificates are reloaded on SIGHUP.
- Fewer writes and allocations per connection.

## [1.2.1] - 2026-06-08

### Security
- Go 1.26.6 clears 8 vulnerabilities in the standard library.

## [1.2.0] - 2026-06-08

### Added
- `session_pool_size` and `session_growth_threshold`.
- QUIC keep-alive.

### Security
- A target is resolved once and dialled by the address that was checked.
- The table of failed logins has a size limit.

### Fixed
- Reconnecting no longer blocks other requests; dead sessions are replaced.
- An oversized UDP datagram no longer ends the association.

## [1.1.0] - 2026-06-02

### Added
- TCP and QUIC side by side; `transport: "quic"`; `--version`.
- Private and metadata addresses are refused as targets
  (`allow_private_targets`).

### Fixed
- Passwords are compared in constant time.
- SOCKS5 method negotiation follows RFC 1928.
- Checks in the installer and the address encoder.

## [1.0.0]

- Initial release.
