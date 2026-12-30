package tun

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Keep the app socket open across policy changes. Every datagram has to
// reach the selected echo server and come back from its original destination.
func TestDirectUDPPolicyChanges(t *testing.T) {
	n := newInternet(t)
	s := &server{udp: func(b []byte, host string, _ uint16) ([][]byte, string) {
		return [][]byte{append([]byte("server "), b...)}, host
	}}
	p := newPhone(t, Config{DialDirect: n.dial}, s)
	name := p.lookup("voice.example.com")
	other := p.lookup("voice.example.com.org")
	c, err := gonet.DialUDP(p.Stack, &tcpip.FullAddress{NIC: nic, Addr: phone4}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for round := range 4 {
		enabled := round%2 == 1
		var list []string
		if enabled {
			list = []string{"EXAMPLE.COM.", "192.0.2.0/24"}
		}
		if err := p.tun.SetDirect(list); err != nil {
			t.Fatal(err)
		}
		for i, addr := range []netip.Addr{name, other, netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.3.7")} {
			dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 3478))
			payload := fmt.Sprintf("%d/%d", round, i)
			path := "server "
			if enabled && (i == 0 || i == 2) {
				path = "direct "
			}
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.WriteTo([]byte(payload), dst); err != nil {
				t.Fatal(err)
			}
			var buf [64]byte
			k, from, err := c.ReadFrom(buf[:])
			if err != nil || string(buf[:k]) != path+payload || from.String() != dst.String() {
				t.Fatalf("%v: want %q, got %q from %v (%v)", dst, path+payload, buf[:k], from, err)
			}
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, target := range n.seen {
		if target != "udp voice.example.com:3478" && target != "udp 192.0.2.7:3478" {
			t.Errorf("unexpected direct dial: %s", target)
		}
	}
}
