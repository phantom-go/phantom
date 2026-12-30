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
	"container/list"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/phantom-go/phantom/internal/resolver"
)

const (
	// maxNames is how many names are remembered, those used last. More are only
	// while systems may still remember their addresses, up to mostNames; beyond
	// that, queries for new names fail.
	maxNames  = 4096
	mostNames = 2 * maxNames
	// nameTTL is how many seconds systems may remember an address, long enough for
	// them not to ask for every connection. No address is given to another name
	// before that is over.
	nameTTL = 60
)

// names maps the names that apps have asked for to addresses in Prefix. They are
// kept in memory only: together they say what the device is used for.
type names struct {
	mu     sync.Mutex
	next   uint32    // offset in Prefix
	recent list.List // of *entry, the one used last in front
	byName map[string]*list.Element
	byAddr map[netip.Addr]*list.Element
}

type entry struct {
	name  string
	addr  netip.Addr
	given time.Time // when addr was last given in an answer
}

// firstName and lastName are the offsets in Prefix of the first and the last
// address for a name. Those before are for the interface and for DNS, the one
// after is for broadcasts.
const firstName = 16

var lastName = uint32(1)<<(32-Prefix.Bits()) - 2

// nextName is the offset after the last address given to a name in this process.
var nextName atomic.Uint32

func newNames() *names {
	// A system may still remember addresses from an earlier Tunnel, and they must
	// not lead to other names. This one goes on where the last one has stopped,
	// or if that was in another process, anywhere.
	next := nextName.Load()
	if next == 0 {
		next = firstName + rand.Uint32N(lastName-firstName+1)
	}
	return &names{
		next:   next,
		byName: make(map[string]*list.Element),
		byAddr: make(map[netip.Addr]*list.Element),
	}
}

// address returns the address that stands for name, in lower case, for an answer
// given at now. It fails if there are too many names.
func (n *names) address(name string, now time.Time) (netip.Addr, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.byName[name]; e != nil {
		n.recent.MoveToFront(e)
		e.Value.(*entry).given = now
		return e.Value.(*entry).addr, true
	}
	// Whatever is in front of an entry has been used after it. So if a system may
	// still remember the last one, all the others have been in use since, also
	// those given longer ago, and none is forgotten.
	for n.recent.Len() >= maxNames {
		e := n.recent.Back().Value.(*entry)
		if now.Sub(e.given) <= nameTTL*time.Second {
			if n.recent.Len() >= mostNames {
				return netip.Addr{}, false
			}
			break
		}
		n.recent.Remove(n.recent.Back())
		delete(n.byName, e.name)
		delete(n.byAddr, e.addr)
	}
	base := Prefix.Addr().As4()
	var a netip.Addr
	for {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(base[:])+n.next)
		if n.next++; n.next > lastName {
			n.next = firstName
		}
		nextName.Store(n.next)
		if a = netip.AddrFrom4(b); n.byAddr[a] == nil {
			break
		}
	}
	e := n.recent.PushFront(&entry{name, a, now})
	n.byName[name], n.byAddr[a] = e, e
	return a, true
}

// name returns what a stands for.
func (n *names) name(a netip.Addr) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.byAddr[a]
	if e == nil {
		return "", false
	}
	n.recent.MoveToFront(e)
	return e.Value.(*entry).name, true
}

// answer returns the answer to a DNS query, nil if it is not one.
//
// Only addresses are known here. For any other type the answer is that there is
// none: apps then connect to the name itself, as they do for the many names that
// have no such record. For IPv6 addresses and for HTTPS records, which would lead
// to HTTP/3, that is what is wanted.
//
// Names of private networks mean nothing to the server and do not exist here,
// except those that are direct.
func (n *names) answer(query []byte, direct func(name string) bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	r := dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	var a netip.Addr
	public := resolver.Public(name) && !strings.HasSuffix(name, ".arpa")
	switch known := q.Class == dnsmessage.ClassINET && (public || direct(name)); {
	case !known:
		r.RCode = dnsmessage.RCodeNameError
	case q.Type == dnsmessage.TypeA:
		var ok bool
		if a, ok = n.address(name, time.Now()); !ok {
			r.RCode = dnsmessage.RCodeServerFailure
		}
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), r)
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q) != nil || b.StartAnswers() != nil {
		return nil
	}
	if a.IsValid() {
		err := b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: nameTTL},
			dnsmessage.AResource{A: a.As4()})
		if err != nil {
			return nil
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil
	}
	return msg
}

const (
	tcpDNSIdle     = 15 * time.Second
	maxTCPDNSQuery = 4096
)

// serveTCP answers the queries that come over a connection.
func (n *names) serveTCP(c net.Conn, direct func(name string) bool) {
	var size [2]byte
	for {
		_ = c.SetDeadline(time.Now().Add(tcpDNSIdle))
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		qlen := int(binary.BigEndian.Uint16(size[:]))
		if qlen == 0 || qlen > maxTCPDNSQuery {
			return
		}
		q := make([]byte, qlen)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		a := n.answer(q, direct)
		if a == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...)); err != nil {
			return
		}
	}
}
