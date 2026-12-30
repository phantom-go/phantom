package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)

const (
	CmdConnect = 0x01
	CmdUDP     = 0x03
	// CmdMux opens a multiplexed session on the connection (Phantom 0.4;
	// the same value and layout as trojan-go's "mux"). The header's address
	// is a placeholder and is ignored: trojan-go sends MuxAddress,
	// phantom-client a random domain so the header length varies.
	CmdMux = 0x7f

	AtypIPv4   = 0x01
	AtypDomain = 0x03
	AtypIPv6   = 0x04
)

type Address struct {
	Type byte
	Host string
	Port uint16
}

// String returns "host:port". IPv6 literals are bracketed ("[::1]:443") so
// the result can be fed straight back into net.SplitHostPort / net.Dial.
// The previous fmt.Sprintf("%s:%d") form produced "::1:443", which
// SplitHostPort rejects — every IPv6 relay target silently failed.
func (a *Address) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

type Request struct {
	Command byte
	Address Address
}

type Header struct {
	PasswordHash string
	Request      Request
}

type UDPPacket struct {
	Address Address
	Payload []byte
}

// HashPassword computes the SHA-224 hash of the password and returns its hex string representation.
func HashPassword(password string) string {
	hash := sha256.Sum224([]byte(password))
	return hex.EncodeToString(hash[:])
}

// ResolveAddress exposes the address resolution logic to determine IPv4, IPv6, or Domain type.
func ResolveAddress(host string, port uint16) (Address, error) {
	return resolveAddress(host, port)
}

// HashLength is the length of the hex-encoded SHA-224 password hash.
const HashLength = 56

var crlf = [2]byte{'\r', '\n'}

var errInvalidCRLF = errors.New("invalid CRLF")

// ErrNotHeader is returned by ParseHeader as soon as a byte arrives that
// cannot be part of a header (the hash is lowercase hex).
var ErrNotHeader = errors.New("not a phantom/trojan header")

// ParseHeader parses the incoming Trojan handshake header from the client (Server side).
//
// The fixed-size prefix (hash + CRLF + command) is validated byte by byte as
// it arrives: the first byte that cannot belong to a header ends the parse
// at once. Waiting for all 59 bytes instead held a short but complete
// request such as "GET / HTTP/1.0\r\n\r\n" until the handshake timeout
// before the website answered it — an easy timing fingerprint.
func ParseHeader(r io.Reader) (*Header, error) {
	sp := scratchPool.Get().(*scratch)
	defer func() {
		clear(sp[:])
		scratchPool.Put(sp)
	}()
	fixed := sp[:HashLength+2+1]
	if err := readHeaderPrefix(r, fixed); err != nil {
		return nil, err
	}
	h := &Header{PasswordHash: string(fixed[:HashLength])}
	h.Request.Command = fixed[HashLength+2]

	addr, err := readAddressScratch(r, sp)
	if err != nil {
		return nil, err
	}
	h.Request.Address = addr

	if err := readCRLFScratch(r, sp); err != nil {
		return nil, err
	}
	return h, nil
}

// readHeaderPrefix fills fixed (hash + CRLF + command), rejecting the first
// invalid byte as soon as it is received. Like io.ReadFull it returns
// io.ErrUnexpectedEOF for a truncated prefix.
func readHeaderPrefix(r io.Reader, fixed []byte) error {
	got := 0
	for got < len(fixed) {
		n, err := r.Read(fixed[got:])
		for i := got; i < got+n; i++ {
			if !validPrefixByte(i, fixed[i]) {
				if i >= HashLength {
					return errInvalidCRLF
				}
				return ErrNotHeader
			}
		}
		got += n
		if got == len(fixed) {
			return nil
		}
		if err != nil {
			if err == io.EOF && got > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

func validPrefixByte(i int, b byte) bool {
	switch {
	case i < HashLength:
		return '0' <= b && b <= '9' || 'a' <= b && b <= 'f'
	case i == HashLength:
		return b == '\r'
	case i == HashLength+1:
		return b == '\n'
	default:
		return b == CmdConnect || b == CmdUDP || b == CmdMux
	}
}

// MuxAddress is the placeholder address trojan-go sends with CmdMux.
var MuxAddress = Address{Type: AtypDomain, Host: "MUX_CONN", Port: 0}

// ParseRequest reads a stream request: CMD | ATYP | DST.ADDR | DST.PORT.
//
// Every stream of an authenticated session (smux stream or HTTP/3 CONNECT
// stream) starts with one; the password was already checked for the
// session, so it is not repeated per stream.
func ParseRequest(r io.Reader) (*Request, error) {
	sp := scratchPool.Get().(*scratch)
	defer scratchPool.Put(sp)
	if _, err := io.ReadFull(r, sp[:1]); err != nil {
		return nil, err
	}
	req := &Request{Command: sp[0]}
	addr, err := readAddressScratch(r, sp)
	if err != nil {
		return nil, err
	}
	req.Address = addr
	return req, nil
}

// AppendRequest appends the wire encoding of a stream request to buf.
func AppendRequest(buf []byte, req *Request) ([]byte, error) {
	buf = append(buf, req.Command)
	return appendAddress(buf, req.Address)
}

// WriteRequest writes a stream request in one Write.
func WriteRequest(w io.Writer, req *Request) error {
	sp := scratchPool.Get().(*scratch)
	buf, err := AppendRequest(sp[:0], req)
	if err != nil {
		return err
	}
	if _, err = w.Write(buf); err == nil {
		scratchPool.Put(sp)
	}
	return err
}

// ReadAddress reads ATYP | DST.ADDR | DST.PORT (the SOCKS5 address layout).
func ReadAddress(r io.Reader) (Address, error) {
	sp := scratchPool.Get().(*scratch)
	defer scratchPool.Put(sp)
	return readAddressScratch(r, sp)
}

// AppendAddress appends ATYP | DST.ADDR | DST.PORT to buf.
func AppendAddress(buf []byte, addr Address) ([]byte, error) { return appendAddress(buf, addr) }

// scratch is a reusable read buffer large enough for any address
// (1 + 1 + 255 + 2) or the fixed header prefix. Pooling it keeps the
// per-handshake reads off the heap (stack arrays escape through io.Reader).
type scratch [512]byte

var scratchPool = sync.Pool{New: func() any { return new(scratch) }}

// AppendHeader appends the wire encoding of h to buf.
func AppendHeader(buf []byte, h *Header) ([]byte, error) {
	buf = append(buf, h.PasswordHash...)
	buf = append(buf, crlf[:]...)
	buf = append(buf, h.Request.Command)
	buf, err := appendAddress(buf, h.Request.Address)
	if err != nil {
		return nil, err
	}
	return append(buf, crlf[:]...), nil
}

// WriteHeader writes the Trojan handshake header to the server (Client side).
//
// The header is encoded into one buffer and emitted with a single Write.
// Previously it was five separate Writes; over smux each Write becomes its
// own frame (8-byte header + scheduling) and over raw TLS its own record,
// so the handshake cost 5 frames/records instead of 1 — and the
// distinctive burst of tiny records was also a traffic-analysis signal.
func WriteHeader(w io.Writer, h *Header) error {
	sp := scratchPool.Get().(*scratch)
	buf, err := AppendHeader(sp[:0], h)
	if err != nil {
		clear(sp[:])
		scratchPool.Put(sp)
		return err
	}
	if _, err = w.Write(buf); err == nil {
		clear(sp[:])
		scratchPool.Put(sp)
	}
	return err
}

// MaxUDPPayloadLength caps individual UDP packet payloads to bound the
// per-packet allocation in ReadUDPPacket. A 16-bit length field can encode
// up to 65535, but a maximally-sized payload is implausible for legitimate
// traffic (Ethernet jumbo frames stop around 9000 bytes; over QUIC/TCP
// transport the encapsulated packet is rarely above 1500). The previous
// "length > 65535" check was a no-op because the length field is uint16.
//
// This bound is conservative enough to never reject real traffic while
// preventing an attacker from amplifying a small Trojan-format stream
// into 64 KB-per-packet allocations.
const MaxUDPPayloadLength = 9000

// ReadUDPPacket parses one UDP frame:
//
//	ATYP | DST.ADDR | DST.PORT | Length (2, big-endian) | CRLF | Payload
//
// This is the Trojan-standard layout. Earlier versions put the CRLF AFTER
// the payload, which no real Trojan client does — so UDP (DNS, QUIC, games)
// through trojan:// compatibility mode never worked.
func ReadUDPPacket(r io.Reader) (*UDPPacket, error) {
	addr, payload, err := readUDPPacket(r, nil)
	if err != nil {
		return nil, err
	}
	return &UDPPacket{Address: addr, Payload: payload}, nil
}

// ReadUDPPacketInto is ReadUDPPacket reading the payload into buf instead of a
// new allocation; the returned payload aliases buf. What does not fit is lost.
func ReadUDPPacketInto(r io.Reader, buf []byte) (Address, []byte, error) {
	if buf == nil {
		buf = []byte{}
	}
	return readUDPPacket(r, buf)
}

func readUDPPacket(r io.Reader, buf []byte) (Address, []byte, error) {
	sp := scratchPool.Get().(*scratch)
	defer scratchPool.Put(sp)

	addr, err := readAddressScratch(r, sp)
	if err != nil {
		return Address{}, nil, err
	}

	// Length + CRLF in one read.
	lc := sp[:4]
	if _, err := io.ReadFull(r, lc); err != nil {
		return Address{}, nil, err
	}
	if lc[2] != '\r' || lc[3] != '\n' {
		return Address{}, nil, errInvalidCRLF
	}
	length := int(binary.BigEndian.Uint16(lc[:2]))

	// Reject implausibly large payloads (see MaxUDPPayloadLength).
	if length > MaxUDPPayloadLength {
		return Address{}, nil, fmt.Errorf("udp packet length too large: %d (max %d)", length, MaxUDPPayloadLength)
	}

	var payload []byte
	if buf != nil {
		payload = buf[:min(length, len(buf))]
	} else {
		payload = make([]byte, length)
	}
	if _, err := io.ReadFull(r, payload); err != nil {
		return Address{}, nil, err
	}
	if _, err := io.CopyN(io.Discard, r, int64(length-len(payload))); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Address{}, nil, err
	}
	return addr, payload, nil
}

// udpBufPool recycles encode buffers for WriteUDPPacket. Sized for the
// largest frame: atyp + len + 255-byte domain + port + length + payload + CRLF.
var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 1+1+255+2+2+MaxUDPPayloadLength+2)
		return &b
	},
}

// WriteUDPPacket encapsulates and writes data into the Trojan UDP format.
//
// The whole frame is assembled in a pooled buffer and written once, so each
// datagram costs exactly one smux frame / TLS record / QUIC STREAM write
// instead of five, and no per-packet allocation.
func WriteUDPPacket(w io.Writer, host string, port uint16, payload []byte) error {
	if len(payload) > MaxUDPPayloadLength {
		return fmt.Errorf("udp payload too large: %d (max %d)", len(payload), MaxUDPPayloadLength)
	}
	addr, err := resolveAddress(host, port)
	if err != nil {
		return err
	}

	bp := udpBufPool.Get().(*[]byte)
	buf, err := appendAddress((*bp)[:0], addr)
	if err != nil {
		return err
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(payload)))
	buf = append(buf, crlf[:]...)
	buf = append(buf, payload...)
	*bp = buf[:0]

	if _, err = w.Write(buf); err == nil { // see scratchPool
		udpBufPool.Put(bp)
	}
	return err
}

func readCRLFScratch(r io.Reader, sp *scratch) error {
	if _, err := io.ReadFull(r, sp[:2]); err != nil {
		return err
	}
	if sp[0] != '\r' || sp[1] != '\n' {
		return errInvalidCRLF
	}
	return nil
}

func readAddressScratch(r io.Reader, sp *scratch) (Address, error) {
	head := sp[:2]
	if _, err := io.ReadFull(r, head[:1]); err != nil {
		return Address{}, err
	}

	addr := Address{Type: head[0]}

	switch head[0] {
	case AtypIPv4:
		b := sp[2 : 2+4+2]
		if _, err := io.ReadFull(r, b); err != nil {
			return Address{}, err
		}
		addr.Host = net.IP(b[:4]).String()
		addr.Port = binary.BigEndian.Uint16(b[4:])

	case AtypIPv6:
		b := sp[2 : 2+16+2]
		if _, err := io.ReadFull(r, b); err != nil {
			return Address{}, err
		}
		addr.Host = net.IP(b[:16]).String()
		addr.Port = binary.BigEndian.Uint16(b[16:])

	case AtypDomain:
		if _, err := io.ReadFull(r, head[1:2]); err != nil {
			return Address{}, err
		}
		n := int(head[1])
		if n == 0 {
			return Address{}, fmt.Errorf("empty domain name")
		}
		b := sp[2 : 2+n+2]
		if _, err := io.ReadFull(r, b); err != nil {
			return Address{}, err
		}
		addr.Host = string(b[:n])
		addr.Port = binary.BigEndian.Uint16(b[n : n+2])

	default:
		return Address{}, fmt.Errorf("unsupported address type: %d", head[0])
	}

	return addr, nil
}

func appendAddress(buf []byte, addr Address) ([]byte, error) {
	buf = append(buf, addr.Type)

	switch addr.Type {
	case AtypIPv4:
		ip := net.ParseIP(addr.Host).To4()
		if ip == nil {
			return nil, fmt.Errorf("invalid ipv4 address")
		}
		buf = append(buf, ip...)
	case AtypIPv6:
		ip := net.ParseIP(addr.Host).To16()
		if ip == nil {
			return nil, fmt.Errorf("invalid ipv6 address")
		}
		buf = append(buf, ip...)
	case AtypDomain:
		if len(addr.Host) == 0 {
			return nil, fmt.Errorf("empty domain name")
		}
		if len(addr.Host) > 255 {
			return nil, fmt.Errorf("domain name too long")
		}
		buf = append(buf, byte(len(addr.Host)))
		buf = append(buf, addr.Host...)
	default:
		return nil, fmt.Errorf("unsupported address type: %d", addr.Type)
	}

	return binary.BigEndian.AppendUint16(buf, addr.Port), nil
}

func resolveAddress(host string, port uint16) (Address, error) {
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.To4() != nil {
			return Address{Type: AtypIPv4, Host: host, Port: port}, nil
		}
		return Address{Type: AtypIPv6, Host: host, Port: port}, nil
	}
	return Address{Type: AtypDomain, Host: host, Port: port}, nil
}
