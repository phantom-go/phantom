# Phantom Design Document

## Status

Experimental. Not recommended for production use without thorough review.

## Overview

Phantom is a modern encrypted transport framework with its own `phantom://` protocol,
built for performance, security, and clean architecture. It provides Trojan protocol
compatibility as a temporary bridge for existing clients, while establishing its own
independent protocol identity.

## Architecture

<pre><code>Client Side:
[ Application ] -> SOCKS5 -> [ phantom-client ]
                                      |
                            (TLS / QUIC Transport)
                                      v
[ phantom-server ] &lt;- [ Auth ] -> [ TCP/UDP Relay ] -> [ Target ]
        |                (Invalid Auth)
        v
[ Fallback Addr ] (e.g., Nginx)</code></pre>

### Session Lifecycle & Multiplexing

- **TCP Mode**: The client authenticates the TLS connection once (a session header with the password hash), then multiplexes logical streams over it using smux (MuxSession); each stream starts with a short request (command + address). This eliminates the TCP and TLS handshakes for individual connections, and nothing — not even an smux session — is served before the password is checked.
- **QUIC Mode**: QUIC carries standard HTTP/3. Each proxied connection is one HTTP/3 `CONNECT` request stream authenticated with `Proxy-Authorization`, so there is no TCP head-of-line blocking, and to active probers the server is an ordinary HTTP/3 website. (0-RTT is deliberately not used: early data is replayable.)

## Layers

### Protocol Layer (<code>internal/protocol</code>)

- Parses and writes the Phantom wire format (session header, stream request) and the Trojan format it builds on.
- Handles TCP CONNECT and UDP ASSOCIATE commands.
- Completely decoupled from auth and transport layers to allow independent testing.

### Auth Layer (<code>internal/auth</code>)

- Password hashing via SHA224.
- Multi-user support via hash map.
- Thread-safe runtime configuration hot reload via <code>sync.RWMutex</code>.

### Transport Layer (<code>internal/transport</code>)

- **RewindConn**: Buffers the initial read operations during parsing. If the request proves to be an unauthorized active probe, the buffer is rewound, and the raw payload is replayed seamlessly to the fallback address.
- **MuxSession**: smux-based stream multiplexing over a secure TCP connection.
- **CoalesceConn**: Merges the small writes of a session (smux frames, inner handshake messages) that arrive within 300 µs into one TLS record, so record sizes do not mirror the traffic inside. Large writes pass straight through, and window updates go out at once.
- **ShapeConn**: Stream shaping. Frames and pads the first three writes in each direction of a TCP stream so that the TLS handshake of the website inside does not show its sizes (see Traffic Analysis in the protocol specification).
- **MuxStream**: An smux stream that tells the peer when it is abandoned, so a cancelled transfer ends at once on both sides instead of waiting for a window that never opens.
- **PadRecords / MuxPadConn**: The server's half of the same idea for Trojan clients, which know no shaping: the first answer is padded with TLS 1.3 record padding or with smux data for a stream that does not exist. Clients discard both without noticing.
- **QUICListener / DialQUIC / H3ClientConn**: QUIC with ALPN `h3`; proxy sub-connections are authenticated HTTP/3 CONNECT streams, everything else is served by the fallback website.
- **SessionPool**: Manages active connections on the client side with automatic connection state checking and seamless reconnection.

### SOCKS5 Layer (<code>internal/socks5</code>)

- Handles client-side SOCKS5 CONNECT and UDP ASSOCIATE requests.
- Answers CONNECT with success before the target has been reached. The application sends its first bytes only after that answer, and they leave together with the stream's request; waiting for the real result would cost every connection a round trip. A target that cannot be reached therefore shows up as a closed connection, not as a SOCKS error; the reason is in the server's log.
- Parses and encapsulates standard SOCKS5 UDP framing into Trojan UDP packets.

### Metrics Layer (<code>internal/metrics</code>)

- Real-time, per-user traffic accounting tracking sent and received bytes.
- Utilizes lock-free <code>sync/atomic</code> counters to guarantee zero contention under high-throughput concurrency.
- Dumps comprehensive accounting metrics to logs upon receiving SIGHUP and during graceful shutdown.

## Transport Modes

| Mode | Command | Notes |
| :--- | :--- | :--- |
| TCP + smux | ./phantom-server | Default mode. Highly stable, bypasses restrictive UDP firewalls. |
| QUIC + streams | ./phantom-server --quic | Optimized for lossy networks. Zero head-of-line blocking, lower latency. |

## Anti-Probe Design

- **Zero-Footprint Fallback**: When an invalid password or non-Trojan payload is detected, phantom-server immediately rewinds the connection and pipes the raw data directly to <code>FallbackAddr</code> (e.g., a local Nginx server).
- **Behavioral Consistency**: The probe connection is fully handed over to the fallback server without closing or resetting prematurely. To any external scanner, the server behaves identically to a normal HTTPS server.
- **Dynamic Config Reload**: Upon receiving a SIGHUP signal, the server re-reads <code>config.json</code> to apply user credential changes dynamically via <code>Auth.Reload()</code> without breaking active sessions or dropping the listening socket.

## Non-Goals

- Region-specific censorship evasion logic or pluggable obfuscation layers. (Generic resistance to traffic analysis is part of the protocol itself.)
- Built-in traffic routing rules, ACLs, or domain-based switching.
- Commercial panel integrations, user billing APIs, or multi-node cluster management.
- Video streaming unlock optimizations or residential IP proxy routing.
