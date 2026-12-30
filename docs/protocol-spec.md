# Phantom Protocol Specification

**Version**: 0.4 (Phantom 3.0)
**Status**: Draft
**Last Updated**: 2026-12-29

---

## URI Format

```
phantom://password@host:port?params
```

### Parameters

| Parameter | Values | Description |
|-----------|--------|-------------|
| `type` | `tcp`, `ws`, `quic` | Transport layer mode (see [Transport Layers](#transport-layers)) |
| `path` | string | WebSocket path for `type=ws`; must match the server's `ws_path` (the installer generates a random one) |
| `security` | `tls` | Transport security (always enabled) |
| `sni` | string | TLS SNI (Server Name Indication) hostname |
| `allowInsecure` | `0`, `1` | `1` = do not verify the certificate against a CA; requires `pinSHA256` |
| `pinSHA256` | 64 hex digits | SHA-256 of the server's certificate (the leaf, DER encoded) |
| `fp` | `chrome`, `firefox`, `random` | TLS Client Hello fingerprint mimicking |

Characters with a meaning in URIs are percent-encoded in `password` and in
parameter values. Only `password`, `host` and `port` are required; `type`
defaults to `tcp`. Clients ignore parameters they do not know, and the fragment
(`#name`) is only a label.

**Server authentication.** The client sends its password to whoever completes
the TLS handshake, so a link must let it recognise the server:

- With `pinSHA256`, a client MUST accept only a certificate with this
  fingerprint.
- With `allowInsecure=1` and no `pinSHA256`, a client MUST refuse the link. A
  warning is not enough: the user has nothing to compare the certificate with.
- With `allowInsecure=0` (the default) the certificate is verified against a CA,
  and `pinSHA256`, if present, applies as well. Do not add it for a certificate
  that is renewed automatically: the fingerprint changes with every renewal.

A link contains the password. Clients should not take it as a command-line
argument, write it to a log or repeat it in an error message.

### Examples

**TCP mode with domain name:**
```
phantom://mypassword@example.com:443?type=tcp&security=tls&sni=example.com
```

**QUIC mode with domain name:**
```
phantom://mypassword@example.com:443?type=quic&security=tls&sni=example.com
```

**TCP mode with direct IP (self-signed certificate):**
```
phantom://mypassword@1.2.3.4:443?type=tcp&security=tls&allowInsecure=1&pinSHA256=<64 hex digits>
```

---

## Transport Layers

A native Phantom client carries every proxied connection as a **stream** inside
one long-lived, authenticated session. This is what distinguishes `phantom://`
from the `trojan://` compatibility mode (one TLS connection per proxied
connection).

| `type` | Session | One proxied connection = |
|:---|:---|:---|
| `tcp` | TLS over TCP: [Session Header](#session-header), then an smux session | one smux stream |
| `ws` | TLS → HTTP/1.1 WebSocket upgrade on `path`; binary messages carry the Session Header and the smux byte stream | one smux stream |
| `quic` | QUIC v1 (TLS 1.3) carrying HTTP/3 | one HTTP/3 `CONNECT` request stream |

**TLS.** TLS 1.2+ (QUIC: 1.3). No Phantom-specific value may appear in the
handshake. For `tcp`, clients send a mainstream browser ClientHello (uTLS)
with that browser's own ALPN list (`h2`, `http/1.1`); for `ws`, the same
ClientHello with ALPN `http/1.1` only (what browsers offer for WebSockets);
for `quic`, ALPN `h3`. Servers advertise `http/1.1` on the TCP listener (see
[Anti-Probe Behavior](#anti-probe-behavior)), `h2`, `http/1.1` in WebSocket
mode (where a real HTTP server answers visitors) and `h3` on QUIC. The
negotiated ALPN carries no meaning for the Phantom protocol. Both sides
should send full-size TLS records (up to 16 KiB) from the start, as nginx
does, rather than ramping record sizes up (see
[Traffic Analysis](#traffic-analysis)).

**Session (`tcp`, `ws`).** The client first sends the
[Session Header](#session-header) — the password check — and then runs an
[smux](https://github.com/xtaci/smux) session, **protocol version 2**
(per-stream flow control). Clients should send the Session Header together
with the first smux frame, and both sides should coalesce small writes of
the session (see [Traffic Analysis](#traffic-analysis)). Recommended
settings: 1 MiB per-stream window, a session buffer for the windows of many
streams (Phantom: 64 MiB in the client, 16 MiB in the server; streams that are
not read fill it, and then all of them stop). The server takes the smux version
from the first frame (`0x02`; `0x01` is accepted for trojan-go compatibility).
Nothing is served before the Session Header has been verified: there is no
unauthenticated session.

**Keep-alive.** smux's own, with which both sides send a `NOP` frame every few
seconds, is not used in version 2: it keeps the radio of a phone on and wakes the
device, only to say that all is well. Instead, a side that receives a `NOP` it has
not asked for answers with one, and only the client asks. When it does is up to
it; an idle session that nobody asks about sends nothing at all. The Phantom
client asks together with the first data after 10 s of silence, before it opens a
stream after 30 s, and, unless told otherwise, after every 10 s. It gives up a
server from which nothing at all has come 20 s after the question. The server
closes a session that has had no stream, and from which nothing has come, for
10 minutes. TCP's keep-alive should be off for the same reason. Peers up to
version 3.3 send a `NOP` every 10 s and need something at least every 30 s;
the answers are enough for them.

**QUIC (`quic`).** No smux layer: QUIC already multiplexes, and the
connection is a regular HTTP/3 connection (RFC 9114) — both sides open their
control streams as usual. Each proxied connection is one HTTP/3 request:

```
:method               = CONNECT
:authority            = <server host:port>
proxy-authorization   = Bearer <56-char lowercase hex SHA-224(password)>
```

The server answers `200` and the request stream then carries a
[Stream Request](#stream-request) and payload inside HTTP/3 DATA frames,
exactly as an smux stream does. Clients may send DATA immediately after the
request headers, without waiting for the response. Any other request —
including a `CONNECT` with a missing or wrong `proxy-authorization` — is
served by the fallback website (and a wrong password counts towards the
source's ban). `proxy-authorization` is a hop-by-hop field and must never be
forwarded to the fallback.

A server allows a limited number of concurrent request streams per connection
(`initial_max_streams_bidi`; Phantom's allows 100). A client that needs more
opens another connection rather than letting requests wait.

**Per stream**, the client first writes a [Stream Request](#stream-request),
then relays payload in both directions. For `CONNECT` the payload begins
with [Stream Shaping](#stream-shaping) frames. Clients should send the
request together with the first payload bytes. Closing the write side
(smux FIN / QUIC stream FIN) signals end of data in that direction. An empty
or malformed stream is simply closed.

---

## Wire Format

### Session Header

The first bytes of a `tcp`/`ws` connection. The hash is the lowercase hex
encoding of SHA-224(password); the address is a placeholder that servers
ignore. Clients send a random domain of random length (Phantom: 8 to 247
characters from `a-z0-9`) and port 0, so the header has no fixed size.

```
[56 bytes SHA224(password) hex] CRLF
[CMD 0x7F] [ATYP 0x03] [N] [N bytes placeholder] [0x00 0x00] CRLF
[smux session...]
```

This is the layout of trojan-go's "mux" request, so trojan-go-compatible
clients with mux enabled are served by the same code (with smux version 1).

### Stream Request

The first bytes of every stream of a session (smux stream or HTTP/3 `CONNECT`
stream). The session is already authenticated, so there is no password.

```
[CMD 1 byte] [ATYP 1 byte] [DST.ADDR] [DST.PORT 2 bytes]
[Payload...]
```

### Stream Shaping

The TLS handshake of a website, carried inside the tunnel, has typical
sizes and timing: a ClientHello of about 1.8 KB, a server flight of a few KB
one round trip later, then a small Finished. Encryption hides the content
but not these sizes, and published detectors of proxies are built on them
("TLS in TLS"). The payload of every `CONNECT` stream therefore starts with
**three frames in each direction**:

```
[LEN 2 bytes] [PADLEN 2 bytes] [Data: LEN bytes] [Padding: PADLEN bytes]
```

Both lengths are big-endian. Padding should be zero bytes and is discarded
by the receiver without inspection. Each of the sender's first three writes
becomes one frame (a write larger than 65535 bytes is split, and each piece
counts as a frame); after the third frame in a direction the stream carries
raw bytes. A frame may carry no data. A stream that ends inside a frame is
an error.

How much to pad is the sender's choice; receivers accept any amount. The
aim is that the start of each stream looks like an ordinary request and
response. Phantom pads:

| Frame | Client → server | Server → client |
|:---|:---|:---|
| 1 | data + 0–1200 bytes (uniform) | padded to 8–64 KB in total (log-uniform), like a web response |
| 2, 3 | padded to 350–3200 bytes in total (log-uniform), like requests | data + 0–1200 bytes (uniform) |

Shaping applies to `CONNECT` streams of native sessions: smux version 2
streams and HTTP/3 `CONNECT` streams. It does not apply to `UDP ASSOCIATE`,
to trojan-go mux (smux version 1), to sing-mux or to plain Trojan
connections, whose clients do not know it; see
[Padding for Trojan Clients](#padding-for-trojan-clients).

### End of a Stream

An smux FIN means that the sender has finished sending; it may still be
reading. An endpoint that closes a stream for good before it has read the
peer's FIN should therefore also send a window update (UPD) for that stream
whose `consumed` value is 2^30 above the number of bytes it has received.
That is more than the peer can have sent, so its smux implementation fails
further writes to the stream instead of waiting for a window that will never
open. The session is not affected, and a peer that no longer knows the stream
ignores the frame. HTTP/3 streams use `STOP_SENDING` for the same purpose.

On smux version 1 (Trojan clients) FIN always means that the client has
closed the stream: their implementations have no half-close.

### Trojan Request Header (compatibility)

> Temporary; may be removed at any time. New clients should implement the
> native protocol.

A `trojan://` client sends this once, as the first bytes of the TLS
connection, which then carries a single proxied connection:

```
[56 bytes SHA224(password) hex] CRLF
[CMD 1 byte] [ATYP 1 byte] [DST.ADDR] [DST.PORT 2 bytes] CRLF
[Payload...]
```

Servers also accept the multiplexing of common Trojan clients on top of it:
trojan-go's (`CMD 0x7F`, as the Session Header) and sing-mux (sing-box,
mihomo: `CONNECT` to `sp.mux.sing-box.arpa:444`, protocols `smux` and
`h2mux`, with or without padding).

### Padding for Trojan Clients

Trojan clients know no stream shaping, but the server can hide the size of
its first answer (8–64 KB in total, as in the table above) in ways every
client already discards:

| Connection | Padding |
|:---|:---|
| Plain Trojan `CONNECT` | zero padding inside the first TLS records (RFC 9846, section 5.4), at most one full record each; TLS 1.3 only |
| smux (trojan-go mux, sing-mux) | a data frame for stream 0, which never exists; also after the second and third write (0–1200 bytes) |
| `h2mux` | a `Padding` field in the response header, which waits up to 1 s for the first data and leaves together with it |

UDP is not padded. What the client sends cannot be changed from the server.
Over WebSocket, plain Trojan connections are not padded.

### CMD Values

| Value | Description |
|-------|-------------|
| `0x01` | `CONNECT` — TCP tunnel relay |
| `0x03` | `UDP ASSOCIATE` — UDP packet tunneling |
| `0x7F` | `MUX` — open a multiplexed session (Session Header only) |

### ATYP Values

| Value | Description |
|-------|-------------|
| `0x01` | IPv4 address (4 bytes raw) |
| `0x03` | Domain name (1 byte length prefix + N bytes string) |
| `0x04` | IPv6 address (16 bytes raw) |

### UDP Packet Format

For `UDP ASSOCIATE` the request's address is ignored (clients send
`0.0.0.0:0`); every datagram that follows on the same stream, in either
direction, is framed as:

```
[ATYP 1 byte] [DST.ADDR] [DST.PORT 2 bytes]
[Length 2 bytes, big-endian] CRLF [Payload: Length bytes]
```

A server remembers a bounded number of destinations per association (Phantom:
256). When full it forgets idle (60 s) or least recently used destinations;
replies from a forgotten destination are dropped until the client sends to it
again.

Each frame should be written in a single write. In server → client frames
the address is the datagram's source.

> **Security Note**: The `Length` field is a 16-bit unsigned integer (Big-Endian).
> The protocol's hard upper bound is therefore 65535, but a reference
> implementation should reject packets above a conservative limit
> (Phantom uses 9000 bytes, slightly above standard jumbo frame size)
> to prevent per-packet memory amplification.

---

## Anti-Probe Behavior

An invalid password hash or malformed handshake header triggers an immediate backend
redirection. Servers check the header byte by byte (the hash is lowercase
hex) and redirect at the first byte that cannot belong to a header, so a short
request is answered as quickly as the web server itself would answer it. The incoming connection **MUST NOT** be abruptly reset. Instead, all
subsequent raw bytes are replayed transparently to a preconfigured fallback backend
(e.g., a legitimate web server) to mitigate active-probing detection.

A connection that completes TLS but sends nothing is closed 60 seconds after it
was accepted, the same as nginx's default `client_header_timeout`. Before the
password has been verified nothing but the website is reachable: in
particular no smux session exists, so smux frames from a prober are treated
like any other unexpected bytes.

The TCP listener offers only `http/1.1`, like a site without HTTP/2: a real
HTTP/2 server sends its SETTINGS frame as soon as the handshake completes,
which a server that must first see whether the client is a proxy client
cannot do — so offering `h2` would let a silent client tell the difference.
HTTP/3 requests are reverse-proxied to the website, and in WebSocket mode a
real HTTP server answers every visitor, so those modes behave like ordinary
sites in every protocol they offer.

Servers limit unauthenticated connections per source (IPv4 address or IPv6
/64) as well as globally, so one source cannot exhaust the server.

---

## Traffic Analysis

Besides [Stream Shaping](#stream-shaping), implementations should avoid
record sizes that a website would not produce:

- **Coalesce small writes.** A session interleaves many small frames
  (stream open, request, window updates, inner handshake messages). Written
  one by one, each becomes a TLS record of its own and its size is visible.
  Phantom buffers writes for up to 300 µs or 16 KiB and sends them as one
  record; a large write with nothing buffered goes out directly. Window
  updates are sent at once: the peer may be waiting for them.
- **Send the first payload with the request.** A client waits briefly for
  the application's first bytes (Phantom: up to 100 ms) and sends the stream
  opening, the request and the first frame together. Protocols in which the
  server speaks first (SSH, SMTP) therefore start up to 100 ms later.
- **Full-size records.** Go's TLS stack sends about 1.2 KB records for the
  first 128 KB of a connection; nginx sends 16 KB records from the start.
  Phantom disables Go's dynamic record sizing on both sides.

These measures defeat fixed rules that look for an inner handshake, at the
cost of extra traffic at the start of each stream. They do not defeat a
classifier trained on traffic of this protocol: multiplexing and padding
can blur the signs of TLS in TLS but not remove them, and smux control
frames have record sizes of their own.

---

## Ecosystem Integration Drafts

> These are draft configuration examples intended to assist third-party tool maintainers
> in implementing Phantom protocol support. They are not yet officially supported.

### sing-box

```json
{
 "type": "phantom",
 "server": "example.com",
 "server_port": 443,
 "password": "yourpassword",
 "tls": {
   "enabled": true,
   "server_name": "example.com"
 },
 "transport": {
   "type": "tcp"
 }
}
```

### Xray

```json
{
 "protocol": "phantom",
 "settings": {
   "servers": [
     {
       "address": "example.com",
       "port": 443,
       "password": "yourpassword"
     }
   ]
 },
 "streamSettings": {
   "network": "tcp",
   "security": "tls"
 }
}
```
