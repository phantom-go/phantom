// Phantom — encrypted transport framework
// Copyright (C) 2026 The Phantom Authors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. It is distributed WITHOUT ANY WARRANTY; without
// even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
// PURPOSE. See the GNU AGPL <https://www.gnu.org/licenses/> for details.

package tun

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// What is not carried is refused rather than dropped, so that an app turns to
// something else at once instead of after a timeout.

func (t *Tunnel) sendIPv4(from, to netip.Addr, proto tcpip.TransportProtocolNumber, size int, fill func([]byte)) {
	if header.IPv4MinimumSize+size > t.cfg.MTU {
		return
	}
	_ = t.link.send(func(b []byte) []byte {
		at := len(b)
		b = b[:at+header.IPv4MinimumSize+size]
		clear(b[at:])
		ip := header.IPv4(b[at:])
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + size),
			Flags:       header.IPv4FlagDontFragment,
			TTL:         64,
			Protocol:    uint8(proto),
			SrcAddr:     tcpip.AddrFrom4(from.As4()),
			DstAddr:     tcpip.AddrFrom4(to.As4()),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		fill(ip.Payload())
		return b
	})
}

// refuseUDP tells the sender of a datagram that nobody listens for it.
func (t *Tunnel) refuseUDP(ip header.IPv4) {
	maxQuote := t.cfg.MTU - header.IPv4MinimumSize - header.ICMPv4MinimumSize
	if maxQuote <= 0 {
		return
	}
	quote := ip[:min(len(ip), int(ip.HeaderLength())+8, maxQuote)]
	t.sendIPv4(addrOf(ip.DestinationAddress()), addrOf(ip.SourceAddress()), header.ICMPv4ProtocolNumber,
		header.ICMPv4MinimumSize+len(quote), func(b []byte) {
			icmp := header.ICMPv4(b)
			icmp.SetType(header.ICMPv4DstUnreachable)
			icmp.SetCode(header.ICMPv4PortUnreachable)
			copy(icmp.Payload(), quote)
			icmp.SetChecksum(^checksum.Checksum(b, 0))
		})
}

// refuseIPv6 answers a TCP or UDP packet as a host does on which nobody listens.
// The rest of IPv6, mostly the search for neighbors, needs no answer.
func (t *Tunnel) refuseIPv6(p []byte) {
	ip := header.IPv6(p)
	if !ip.IsValid(len(p)) || header.IsV6MulticastAddress(ip.DestinationAddress()) {
		return
	}
	src := netip.AddrFrom16(ip.SourceAddress().As16())
	dst := netip.AddrFrom16(ip.DestinationAddress().As16())
	if src.IsUnspecified() || src.IsLoopback() || src.IsMulticast() || dst.IsUnspecified() || dst.IsLoopback() {
		return
	}
	switch ip.TransportProtocol() {
	case header.TCPProtocolNumber:
		in := header.TCP(ip.Payload())
		if len(in) < header.TCPMinimumSize || in.Flags().Contains(header.TCPFlagRst) {
			return
		}
		f := header.TCPFields{SrcPort: in.DestinationPort(), DstPort: in.SourcePort(), DataOffset: header.TCPMinimumSize}
		if in.Flags().Contains(header.TCPFlagAck) {
			f.Flags, f.SeqNum = header.TCPFlagRst, in.AckNumber()
		} else {
			f.Flags, f.AckNum = header.TCPFlagRst|header.TCPFlagAck, in.SequenceNumber()+uint32(len(in)-min(int(in.DataOffset()), len(in)))
			if in.Flags().Contains(header.TCPFlagSyn) {
				f.AckNum++
			}
		}
		t.sendIPv6(ip, header.TCPProtocolNumber, header.TCPMinimumSize, func(b []byte, sum uint16) {
			out := header.TCP(b)
			out.Encode(&f)
			out.SetChecksum(^checksum.Checksum(b, sum))
		})
	case header.UDPProtocolNumber:
		quote := p[:min(len(p), header.IPv6MinimumMTU-header.IPv6MinimumSize-header.ICMPv6DstUnreachableMinimumSize)]
		t.sendIPv6(ip, header.ICMPv6ProtocolNumber, header.ICMPv6DstUnreachableMinimumSize+len(quote), func(b []byte, sum uint16) {
			icmp := header.ICMPv6(b)
			icmp.SetType(header.ICMPv6DstUnreachable)
			icmp.SetCode(header.ICMPv6PortUnreachable)
			copy(b[header.ICMPv6DstUnreachableMinimumSize:], quote)
			icmp.SetChecksum(^checksum.Checksum(b, sum))
		})
	}
}

// sendIPv6 answers the packet to; fill gets the sum of the pseudo header.
func (t *Tunnel) sendIPv6(to header.IPv6, proto tcpip.TransportProtocolNumber, size int, fill func(b []byte, sum uint16)) {
	if header.IPv6MinimumSize+size > t.cfg.MTU {
		return
	}
	from, app := to.DestinationAddress(), to.SourceAddress()
	_ = t.link.send(func(b []byte) []byte {
		at := len(b)
		b = b[:at+header.IPv6MinimumSize+size]
		clear(b[at:])
		ip := header.IPv6(b[at:])
		ip.Encode(&header.IPv6Fields{PayloadLength: uint16(size), TransportProtocol: proto, HopLimit: 64, SrcAddr: from, DstAddr: app})
		fill(b[at+header.IPv6MinimumSize:], header.PseudoHeaderChecksum(proto, from, app, uint16(size)))
		return b
	})
}
