// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package transport

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

// Plain Trojan has no room for padding: after the request the connection
// carries the website's bytes and nothing else, so the sizes of the website's
// own TLS handshake show. TLS 1.3 itself has room, though: any record may end
// in zero padding (RFC 9846, section 5.4), which every client removes without
// the application noticing. crypto/tls does not offer it, so a recordPadConn
// between crypto/tls and the socket adds it to the first records the server
// sends.
//
// It works on finished records: decrypt one with the connection's own write
// key, append zeros, encrypt it again under the same record number. Records
// are neither added nor removed, so the numbering crypto/tls uses stays valid
// and everything after the padded records passes through untouched and at no
// cost. Decryption authenticates key and record number, and whatever does not
// decrypt, or is not application data, is sent exactly as crypto/tls made it.
//
// Why this is as secure as padding inside crypto/tls: the nonce of a record is
// derived from its number, and an AEAD breaks if two different records with
// the same nonce are ever seen. Each Write here takes one record from
// crypto/tls and passes exactly one on, either the original or the padded
// one, never both. crypto/tls uses a new number for every record it encrypts
// and refuses to write application data after a failed write, so a number is
// never retried. The padded record is a function of the plaintext alone, so
// what leaves is what crypto/tls would send if it could pad. The original
// stays in memory, next to the key: whoever can read the one there has no
// need of the other.
//
// Go cannot promise that memory is erased, and crypto/tls does not erase its
// own keys; the aim here is to add as little as possible to that. Our copies
// of the secret and of the key are erased after use (a cipher cannot be, it
// is left to the garbage collector as in crypto/tls), and none is held longer
// than crypto/tls holds its own: after a key update the old one goes. The
// server announces the update with a write of its own, so the secret goes
// at the first write that is not padded, and the padder at the first record
// that is not application data.

const (
	recordHeader     = 5
	recordAppData    = 23
	maxRecordPayload = 16 << 10
	// maxEarlyRecords bounds the records crypto/tls may have sent with the
	// application key before padding starts (session tickets).
	maxEarlyRecords = 16
)

// ListenTLS is tls.Listen on ListenTCP with record padding available
// (PadRecords). It needs the GetConfigForClient and KeyLogWriter fields of cfg for
// itself.
func ListenTLS(addr string, cfg *tls.Config) (net.Listener, error) {
	if cfg == nil || cfg.GetConfigForClient != nil || cfg.KeyLogWriter != nil {
		return nil, errors.New("transport: ListenTLS needs a config without GetConfigForClient and KeyLogWriter")
	}
	ln, err := ListenTCP(addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(padListener{ln}, padConfig(cfg)), nil
}

// padConfig returns a config for servers whose connections are recordPadConns.
func padConfig(cfg *tls.Config) *tls.Config {
	cfg = cfg.Clone() // the caller's may change
	outer := cfg.Clone()
	outer.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		pc, ok := h.Conn.(*recordPadConn)
		if !ok {
			return nil, nil
		}
		// The key log is crypto/tls's only way to hand out the write key. It
		// goes to this connection's own memory, which holds the key anyway.
		c := cfg.Clone()
		c.KeyLogWriter = keyLog{pc}
		return c, nil
	}
	return outer
}

type padListener struct{ net.Listener }

func (l padListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordPadConn{Conn: c}, nil
}

type recordPadConn struct {
	net.Conn
	padder atomic.Pointer[recordPadder]

	holding atomic.Bool // secret is set
	mu      sync.Mutex
	secret  []byte // server application traffic secret (TLS 1.3)
	flushed bool   // the handshake flight that follows the secret is out
}

// takeSecret returns the secret and forgets it.
func (c *recordPadConn) takeSecret() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.secret
	c.secret = nil
	c.holding.Store(false)
	return s
}

// expireSecret is called for every write while the secret is held. The first
// one is the rest of the handshake; after that nobody asked for padding.
func (c *recordPadConn) expireSecret() {
	c.mu.Lock()
	first := !c.flushed
	c.flushed = true
	c.mu.Unlock()
	if !first {
		clear(c.takeSecret())
	}
}

type keyLog struct{ c *recordPadConn }

func (k keyLog) Write(line []byte) (int, error) {
	// crypto/tls formats a line for every secret of the handshake and drops
	// it after this call. Without this they would all stay in memory until
	// it is used for something else. (fmt may keep the last one in a buffer
	// until it formats the next text.)
	defer clear(line)
	// "SERVER_TRAFFIC_SECRET_0 <client random> <secret>"
	if f := bytes.Fields(line); len(f) == 3 && string(f[0]) == "SERVER_TRAFFIC_SECRET_0" {
		s := make([]byte, hex.DecodedLen(len(f[2])))
		if _, err := hex.Decode(s, f[2]); err == nil {
			k.c.mu.Lock()
			k.c.secret = s
			k.c.holding.Store(true)
			k.c.mu.Unlock()
		}
	}
	return len(line), nil
}

// PadRecords pads the next records written to conn, a connection accepted
// from ListenTLS (possibly inside a RewindConn), to the size of a typical web
// response. It reports false, and changes nothing, if conn cannot do that:
// TLS 1.2, or not such a connection.
func PadRecords(conn net.Conn) bool {
	if rc, ok := conn.(*RewindConn); ok {
		conn = rc.Conn
	}
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return false
	}
	pc, ok := tc.NetConn().(*recordPadConn)
	if !ok {
		return false
	}
	st := tc.ConnectionState()
	if !st.HandshakeComplete || st.Version != tls.VersionTLS13 {
		return false
	}
	secret := pc.takeSecret()
	defer clear(secret)
	p, err := newRecordPadder(st.CipherSuite, secret, responseSize())
	if err != nil {
		return false
	}
	pc.padder.Store(p)
	return true
}

// ClearSecret drops any retained TLS 1.3 application secret on conn without
// enabling record padding (for connections that will not use PadRecords).
func ClearSecret(conn net.Conn) {
	if rc, ok := conn.(*RewindConn); ok {
		conn = rc.Conn
	}
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	if pc, ok := tc.NetConn().(*recordPadConn); ok {
		clear(pc.takeSecret())
	}
}

func (c *recordPadConn) Close() error {
	clear(c.takeSecret())
	if p := c.padder.Swap(nil); p != nil {
		clear(p.iv)
	}
	return c.Conn.Close()
}

// Write receives whole records: crypto/tls writes one at a time, and never
// concurrently.
func (c *recordPadConn) Write(b []byte) (int, error) {
	p := c.padder.Load()
	if p == nil {
		if c.holding.Load() {
			c.expireSecret()
		}
		return c.Conn.Write(b)
	}
	out := p.pad(b)
	if p.budget <= 0 {
		clear(p.iv)
		c.padder.Store(nil)
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

type recordPadder struct {
	aead   cipher.AEAD
	iv     []byte
	seq    uint64
	synced bool // seq is known
	budget int  // bytes, data and padding, left to send; 0 = done
}

func newRecordPadder(suite uint16, secret []byte, budget int) (*recordPadder, error) {
	var h func() hash.Hash
	var keyLen int
	newAEAD := func(key []byte) (cipher.AEAD, error) {
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		h, keyLen = sha256.New, 16
	case tls.TLS_AES_256_GCM_SHA384:
		h, keyLen = sha512.New384, 32
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		h, keyLen, newAEAD = sha256.New, chacha20poly1305.KeySize, chacha20poly1305.New
	}
	if h == nil || len(secret) != h().Size() {
		return nil, errors.New("transport: no record padding for this cipher suite")
	}
	key, err := expandLabel(h, secret, "key", keyLen)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	iv, err := expandLabel(h, secret, "iv", 12)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &recordPadder{aead: aead, iv: iv, budget: budget}, nil
}

// expandLabel is HKDF-Expand-Label (RFC 9846, section 7.1) without context.
func expandLabel(h func() hash.Hash, secret []byte, label string, n int) ([]byte, error) {
	label = "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len(label)))
	info = append(info, label...)
	info = append(info, 0)
	return hkdf.Expand(h, secret, string(info), n)
}

func (p *recordPadder) nonce(seq uint64) []byte {
	n := append([]byte(nil), p.iv...)
	for i := range 8 {
		n[4+i] ^= byte(seq >> (56 - 8*i))
	}
	return n
}

// open decrypts a record and moves on to the next record number. The first
// call finds the current number by trial; authentication makes that exact.
func (p *recordPadder) open(rec []byte) (inner, nonce []byte) {
	last := p.seq
	if !p.synced {
		last = maxEarlyRecords
	}
	for seq := p.seq; seq <= last; seq++ {
		nonce = p.nonce(seq)
		if pt, err := p.aead.Open(nil, nonce, rec[recordHeader:], rec[:recordHeader]); err == nil {
			p.seq, p.synced = seq+1, true
			return pt, nonce
		}
	}
	return nil, nil
}

// pad returns rec with padding, or rec itself. It clears the budget, which
// ends the padding, on anything unexpected.
func (p *recordPadder) pad(rec []byte) []byte {
	if len(rec) < recordHeader || rec[0] != recordAppData ||
		int(binary.BigEndian.Uint16(rec[3:5])) != len(rec)-recordHeader {
		p.budget = 0
		return rec
	}
	inner, nonce := p.open(rec) // data | content type
	if len(inner) == 0 || inner[len(inner)-1] != recordAppData {
		p.budget = 0 // an alert or a key update
		return rec
	}
	n := len(inner) - 1
	size := max(n, min(p.budget, maxRecordPayload))
	p.budget -= size
	if size == n {
		return rec
	}
	out := make([]byte, recordHeader, recordHeader+size+1+p.aead.Overhead())
	copy(out, rec[:3])
	binary.BigEndian.PutUint16(out[3:], uint16(size+1+p.aead.Overhead()))
	padded := make([]byte, size+1)
	copy(padded, inner)
	return p.aead.Seal(out, nonce, padded, out[:recordHeader])
}
