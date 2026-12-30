package socks5

import (
	"bytes"
	"net"
	"testing"
)

func TestSendReplyIPv4AndIPv6(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	go func() {
		_ = SendReply(a, RepSuccess, "::1", 1080)
	}()
	buf := make([]byte, 22)
	if _, err := b.Read(buf); err != nil {
		t.Fatal(err)
	}
	if buf[0] != 0x05 || buf[1] != RepSuccess || buf[2] != 0x00 || buf[3] != 0x04 {
		t.Fatalf("unexpected IPv6 reply header: %x", buf[:4])
	}
	ip := net.IP(buf[4:20])
	if !ip.Equal(net.IPv6loopback) {
		t.Fatalf("unexpected IPv6 addr: %v", ip)
	}
	port := uint16(buf[20])<<8 | uint16(buf[21])
	if port != 1080 {
		t.Fatalf("unexpected port: %d", port)
	}
}

func TestParseUDPHeaderValidation(t *testing.T) {
	// Non-zero RSV rejected.
	if _, err := ParseUDPHeader([]byte{0x01, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0, 53}); err == nil {
		t.Error("expected non-zero RSV to fail")
	}
	// Empty domain rejected.
	if _, err := ParseUDPHeader([]byte{0x00, 0x00, 0x00, 0x03, 0x00, 0, 53}); err == nil {
		t.Error("expected empty domain to fail")
	}
	// Valid packet accepted.
	pkt, err := ParseUDPHeader([]byte{0x00, 0x00, 0x00, 0x03, 0x03, 'a', '.', 'b', 0, 53, 'o', 'k'})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pkt.Host != "a.b" || pkt.Port != 53 || !bytes.Equal(pkt.Payload, []byte("ok")) {
		t.Fatalf("unexpected packet: %+v", pkt)
	}
}
