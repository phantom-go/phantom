# Design

Experimental. Review it before you rely on it.

```
application -> SOCKS5 -> phantom-client
                              |  TLS, WebSocket or QUIC
                              v
                        phantom-server -> relay -> target
                              |
                              v  no valid password
                        fallback website
```

## Sessions

- **TCP, WebSocket:** the client authenticates the connection once, then opens
  an smux stream per request. Nothing is served before the password is checked.
- **QUIC:** each request is an HTTP/3 `CONNECT` stream with
  `Proxy-Authorization`. No 0-RTT: early data can be replayed.

## Packages

- `client`: connects to a server and carries TCP and UDP through it; the only
  package for other programs. phantom-client adds SOCKS5 and its settings.
- `tun`: carries the traffic of a virtual network interface through `client`, for
  apps that cover a whole device. DNS queries are answered on the device with
  addresses that stand for names, so none leaves it, except for names on a list of
  what is to be reached directly. It is a Go module of its own: its TCP stack
  (gVisor) is not a dependency of the server or of phantom-client.
- `protocol`: wire format, for Phantom and Trojan. Knows nothing of the layers
  around it.
- `auth`: password hashes, reloadable, and the limits on failed logins.
- `transport`:
  - `RewindConn` replays what was read to the fallback website if the visitor is
    not a client.
  - `MuxStream` tells the peer when a stream is abandoned, so a cancelled
    transfer ends at once on both sides.
  - `PulseConn` replaces smux's keep-alive: only the client asks whether the other
    side is still there. An app for phones can turn that off for idle connections,
    which then send nothing.
  - `CoalesceConn` merges small writes within 300 µs into one TLS record.
  - `ShapeConn` pads the first three writes in each direction of a stream.
  - `PadRecords`, `MuxPadConn` pad the server's first answer to Trojan clients,
    with TLS 1.3 record padding or smux data for a stream that does not exist.
- `resolver`: encrypted DNS with several operators, no plaintext fallback.
- `relay`: copies in both directions with a shared idle timeout.
- `socks5`: answers `CONNECT` before the target is reached, which saves a round
  trip. A target that cannot be reached shows up as a closed connection; the
  reason is in the server's log.
- `metrics`: traffic per user, written to the log on SIGHUP and at shutdown.

## Not planned

Routing rules other than that list, panels and billing, multi-node management,
streaming unlock, region-specific evasion.
