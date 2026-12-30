package tun

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Generate valid packets from typed fields. Use an independent Internet
// checksum for both the fixtures and the assertions on the tunnel's output.
func internetSum(p []byte) uint16 {
	var sum uint32
	for len(p) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) > 0 {
		sum += uint32(p[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func segmentSum(ip []byte) uint16 {
	var pseudo []byte
	if ip[0]>>4 == 4 {
		if ip[9] == 1 {
			return internetSum(ip[20:])
		}
		pseudo = append(pseudo, ip[12:20]...)
		pseudo = append(pseudo, 0, ip[9])
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(ip)-20))
		return internetSum(append(pseudo, ip[20:]...))
	}
	pseudo = append(pseudo, ip[8:40]...)
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(ip)-40))
	pseudo = append(pseudo, 0, 0, 0, ip[6])
	return internetSum(append(pseudo, ip[40:]...))
}

func fixtureIP(v6 bool, proto byte, body []byte, offset int) []byte {
	var ip []byte
	if v6 {
		ip = make([]byte, 40)
		ip[0], ip[6], ip[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(ip[4:], uint16(len(body)))
		copy(ip[8:], netip.MustParseAddr("fd00::1").AsSlice())
		copy(ip[24:], netip.MustParseAddr("2001:db8::1").AsSlice())
	} else {
		ip = make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(body)))
		copy(ip[12:], Address.Addr().AsSlice())
		copy(ip[16:], []byte{8, 8, 8, 8})
		binary.BigEndian.PutUint16(ip[10:], internetSum(ip))
	}
	at := len(ip) + offset
	ip = append(ip, body...)
	sum := segmentSum(ip)
	if proto == 17 && sum == 0 {
		sum = 65535
	}
	binary.BigEndian.PutUint16(ip[at:], sum)
	return ip
}

type packetFixture struct {
	capture
	in []byte
}

func (d *packetFixture) Read(b []byte) (int, error) {
	if d.in == nil {
		return 0, io.EOF
	}
	n := copy(b, d.in)
	d.in = nil
	return n, nil
}

func runFixture(t *testing.T, p []byte, mtu int, utun bool, expect byte) []byte {
	t.Helper()
	v6 := p[0]>>4 == 6
	family := byte(2)
	if v6 {
		family = 30
	}
	if utun {
		p = append([]byte{0, 0, 0, family}, p...)
	}
	var out [][]byte
	d := &packetFixture{capture{&out}, p}
	l := newLink(d, mtu, utun)
	tun := &Tunnel{link: l, cfg: Config{MTU: mtu, Utun: utun}, names: newNames(), done: make(chan struct{})}
	if err := tun.SetDirect(nil); err != nil {
		t.Fatal(err)
	}
	tun.receive()
	l.close()
	if tun.err != io.EOF {
		t.Fatal(tun.err)
	}
	if expect == 0 {
		if len(out) != 0 {
			t.Fatal("response to an ICMP error")
		}
		return nil
	}
	if len(out) != 1 {
		t.Fatalf("expected one packet, got %d", len(out))
	}
	q := out[0]
	if utun {
		if len(q) < 4 || binary.BigEndian.Uint32(q) != uint32(family) {
			t.Fatal("utun family")
		}
		q = q[4:]
	}
	if len(q) > mtu {
		t.Fatalf("packet length %d exceeds MTU %d", len(q), mtu)
	}
	var body []byte
	if v6 {
		if len(q) < 40 || q[0]>>4 != 6 || int(binary.BigEndian.Uint16(q[4:]))+40 != len(q) || q[6] != expect {
			t.Fatal("IPv6 header")
		}
		body = q[40:]
	} else {
		if len(q) < 20 || q[0] != 0x45 || int(binary.BigEndian.Uint16(q[2:])) != len(q) || q[9] != expect || internetSum(q[:20]) != 0 {
			t.Fatal("IPv4 header")
		}
		body = q[20:]
	}
	if len(body) < 8 || segmentSum(q) != 0 {
		t.Fatal("transport length or checksum")
	}
	switch expect {
	case 1, 58:
		code := byte(3)
		if v6 {
			code = 4
		}
		if body[1] != code || (!v6 && body[0] != 3) || (v6 && body[0] != 1) {
			t.Fatal("ICMP port unreachable")
		}
		quoted := p[l.headroom:]
		if !v6 {
			quoted = quoted[:28]
		} else {
			quoted = quoted[:min(len(quoted), 1232)]
		}
		if !bytes.Equal(body[8:], quoted) {
			t.Fatal("ICMP quote")
		}
	case 6:
		if len(body) != 20 || body[12]>>4 != 5 || body[13] != 0x14 || binary.BigEndian.Uint32(body[8:]) != 1 {
			t.Fatal("TCP reset")
		}
	case 17:
		if int(binary.BigEndian.Uint16(body[4:])) != len(body) || binary.BigEndian.Uint16(body) != 53 || binary.BigEndian.Uint16(body[6:]) == 0 {
			t.Fatal("UDP header")
		}
	}
	return body
}

type dnsPipe struct {
	net.Conn
	in  *bytes.Reader
	out bytes.Buffer
}

func (p *dnsPipe) Read(b []byte) (int, error)  { return p.in.Read(b[:min(1, len(b))]) }
func (p *dnsPipe) Write(b []byte) (int, error) { return p.out.Write(b) }
func (p *dnsPipe) SetDeadline(time.Time) error { return nil }

func FuzzPacketConformance(f *testing.F) {
	for _, n := range []uint16{0, 1, 63, 1232, 1452, 65535} {
		f.Add(n, false)
		f.Add(n, true)
	}
	f.Fuzz(func(t *testing.T, n uint16, utun bool) {
		mtu := 1280 + int(n)%221
		udp := func(port uint16, b []byte) []byte {
			u := binary.BigEndian.AppendUint16(nil, 12345)
			u = binary.BigEndian.AppendUint16(u, port)
			u = binary.BigEndian.AppendUint16(u, uint16(len(b)+8))
			return append(append(u, 0, 0), b...)
		}
		data := bytes.Repeat([]byte{byte(n)}, min(int(n), mtu-48))
		for _, v6 := range []bool{false, true} {
			proto, typ := byte(1), byte(3)
			if v6 {
				proto, typ = 58, 1
			}
			in := fixtureIP(v6, 17, udp(443, data), 6)
			reply := runFixture(t, in, mtu, utun, proto)
			if reply[0] != typ {
				t.Fatal("ICMP type")
			}
			// An error sent back through the device must not elicit another error.
			runFixture(t, fixtureIP(v6, proto, append([]byte{typ, 0, 0, 0, 0, 0, 0, 0}, in[:min(len(in), 56)]...), 2), mtu, utun, 0)
		}
		syn := make([]byte, 20)
		syn[1], syn[3], syn[12], syn[13] = 80, 81, 0x50, 2
		runFixture(t, fixtureIP(true, 6, syn, 16), mtu, utun, 6)
		q := query(t, strings.Repeat("a", 1+int(n)%63)+".example", dnsmessage.TypeA)
		binary.BigEndian.PutUint16(q, n)
		ans := runFixture(t, fixtureIP(false, 17, udp(53, q), 6), mtu, utun, 17)[8:]
		m := unpack(t, ans)
		if !m.Response || m.ID != n || len(m.Answers) != 1 {
			t.Fatal("DNS response")
		}
		frame := func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
		pipe := &dnsPipe{in: bytes.NewReader(bytes.Repeat(frame(q), 2))}
		newNames().serveTCP(pipe, notDirect)
		for range 2 {
			if pipe.out.Len() < 2 {
				t.Fatal("missing TCP answer")
			}
			size := int(binary.BigEndian.Uint16(pipe.out.Next(2)))
			got := pipe.out.Next(size)
			if len(got) != size {
				t.Fatal("short TCP answer")
			}
			a := unpack(t, got)
			if !a.Response || a.ID != n || len(a.Answers) != 1 || len(a.Questions) != 1 || a.Questions[0] != m.Questions[0] {
				t.Fatal("TCP DNS reply")
			}
		}
		if pipe.out.Len() != 0 {
			t.Fatal("extra TCP bytes")
		}
	})
}
