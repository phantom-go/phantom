package tun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
	"golang.org/x/net/dns/dnsmessage"
)

var mobileSoak = flag.Duration("mobile-soak", 0, "mixed tunnel traffic duration, e.g. 1h (also set -timeout 75m)")

type mobileRig struct {
	*phone
	cli     *client.Client
	mode    atomic.Int32
	reached chan int32
	wg      sync.WaitGroup
}

func newMobileRig(t *testing.T) *mobileRig {
	cert := testcert.Get(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pin := sha256.Sum256(cert.Certificate[0])
	c, err := client.New(client.Config{Server: ln.Addr().String(), Password: "test", SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(pin[:]), MaxConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	near, far := newWire()
	tun, err := New(near, Config{Client: c, Utun: true, MaxTCP: 8, MaxUDP: 4})
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	r := &mobileRig{phone: phoneOn(t, far, tun), cli: c, reached: make(chan int32, 64)}
	r.wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.wg.Go(func() { r.serve(conn) })
		}
	})
	t.Cleanup(func() {
		within(t, 10*time.Second, "mobile shutdown", func() {
			if err := tun.Close(); err != nil {
				t.Error(err)
			}
			if err := c.Close(); err != nil {
				t.Error(err)
			}
			ln.Close()
			r.wg.Wait()
		})
		if s := tun.Status(); s.TCP != 0 || s.UDP != 0 {
			t.Errorf("after close: %+v", s)
		}
		if s := c.Status(); s.Connections != 0 || s.Streams != 0 {
			t.Errorf("after close: %+v", s)
		}
	})
	return r
}

func (r *mobileRig) serve(conn net.Conn) {
	defer conn.Close()
	if _, err := protocol.ParseHeader(conn); err != nil {
		return
	}
	sess, err := transport.AcceptMuxSession(conn)
	if err != nil {
		return
	}
	defer sess.Close()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		r.wg.Go(func() {
			defer st.Close()
			req, err := protocol.ParseRequest(st)
			if err != nil {
				return
			}
			if req.Command == protocol.CmdUDP {
				// Each datagram is already framed with its destination, also its echo source.
				io.Copy(st, st)
				return
			}
			s := transport.NewShapeConn(st, false)
			epoch := r.mode.Load()
			mode := epoch % 10
			if mode == 0 {
				io.Copy(s, s)
				return
			}
			var b [512]byte
			if _, err := io.ReadFull(s, b[:]); err != nil {
				return
			}
			switch mode {
			case 1: // silent
			case 2: // slow
				if _, err := s.Write(b[:1]); err != nil {
					return
				}
			case 3: // drop the entire transport halfway through a reply
				if _, err := s.Write(b[:256]); err != nil {
					return
				}
				conn.Close()
			}
			select {
			case r.reached <- epoch:
			default:
			}
			if mode == 1 {
				io.Copy(io.Discard, s)
			}
			if mode == 2 {
				for _, v := range b[1:] {
					time.Sleep(10 * time.Millisecond)
					if _, err := s.Write([]byte{v}); err != nil {
						return
					}
				}
			}
		})
	}
}

var mobileTarget = netip.MustParseAddrPort("8.8.8.8:8443")

func (r *mobileRig) exchange(id int, size int, interruptible bool) {
	ctx, cancel := context.WithTimeout(r.t.Context(), 3*time.Second)
	defer cancel()
	c, err := r.dial(ctx, mobileTarget)
	if err != nil {
		if !interruptible {
			r.t.Error(err)
		}
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(id*37 + i*11)
	}
	_, err = c.Write(want)
	if err != nil {
		if !interruptible {
			r.t.Error(err)
		}
		return
	}
	got := make([]byte, size)
	n, err := io.ReadFull(c, got)
	if !bytes.Equal(got[:n], want[:n]) {
		r.t.Errorf("wrong bytes for flow %d at length %d", id, n)
	}
	if err != nil && !interruptible {
		r.t.Errorf("flow %d: %v", id, err)
	}
}

func (r *mobileRig) limits() {
	s, c := r.tun.Status(), r.cli.Status()
	// A retired socket counts until its worker exits (see Tunnel.flow).
	r.tun.mu.Lock()
	active := len(r.tun.flows)
	r.tun.mu.Unlock()
	if s.TCP > 8 || active > 4 || s.UDP > 8 || c.Connections > 2 {
		r.t.Errorf("limits: %+v %+v active UDP=%d", s, c, active)
	}
}

func TestMobileReset(t *testing.T) {
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				b := make([]byte, 1<<20)
				t.Errorf("goroutines before %d after %d: %s", before, runtime.NumGoroutine(), b[:runtime.Stack(b, true)])
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	r := newMobileRig(t)
	rng := rand.New(rand.NewPCG(113, 97))
	for i := range 3 {
		mode := int32(i%3 + 1)
		epoch := int32(i)*10 + mode
		r.mode.Store(epoch)
		var wg sync.WaitGroup
		// More UDP sockets than the active limit. Eviction and reset may drop
		// traffic, but a received packet must belong to its original flow.
		for k := range 6 {
			u := r.socket(mobileTarget)
			wg.Go(func() {
				defer u.Close()
				u.SetDeadline(time.Now().Add(500 * time.Millisecond))
				want := []byte{byte(i), byte(k), 42}
				if _, err := u.Write(want); err != nil {
					return
				}
				var buf [64]byte
				n, err := u.Read(buf[:])
				if (n > 0 || err == nil) && !bytes.Equal(buf[:n], want) {
					t.Errorf("UDP %x, want %x", buf[:n], want)
				}
				r.limits()
			})
		}
		for j := range 10 {
			wg.Go(func() { r.exchange(i*10+j, 512, true); r.limits() })
		}
		timer := time.NewTimer(4 * time.Second)
	wait:
		for {
			select {
			case got := <-r.reached:
				if got == epoch {
					break wait
				}
			case <-timer.C:
				t.Fatalf("mode %d never exercised", mode)
			}
		}
		timer.Stop()
		// Open another flow while existing streams are interrupted.
		delay := time.Duration(rng.IntN(12)) * time.Millisecond
		wg.Go(func() { time.Sleep(delay); r.exchange(150+i, 512, true) })
		time.Sleep(time.Duration(rng.IntN(30)) * time.Millisecond)
		r.limits()
		r.cli.Reset()
		within(t, 5*time.Second, "interrupted flows", wg.Wait)
		r.mode.Store(0)
		r.exchange(100+i, 2048, false)
		u := r.socket(mobileTarget)
		want := []byte{byte(i), 255}
		if _, err := u.Write(want); err != nil {
			t.Fatal(err)
		}
		var b [64]byte
		n, err := u.Read(b[:])
		u.Close()
		if err != nil || !bytes.Equal(b[:n], want) {
			t.Fatalf("UDP after reset %d: %x %v", i, b[:n], err)
		}
		r.limits()
		if t.Failed() {
			return
		}
	}
}

func TestMobileSoak(t *testing.T) {
	if *mobileSoak <= 0 {
		t.Skip("set -mobile-soak=1h")
	}
	r := newMobileRig(t)
	u := r.socket(mobileTarget)
	dns := r.socket(netip.AddrPortFrom(DNS, 53))
	start := time.Now()
	sample := func(i int) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		var pages, rss int64
		if b, err := os.ReadFile("/proc/self/statm"); err == nil {
			fmt.Sscan(string(b), &pages, &rss)
		}
		t.Logf("seconds=%.1f cycles=%d heap=%d go_resident_est=%d rss=%d gc=%d goroutines=%d", time.Since(start).Seconds(), i, m.HeapAlloc, m.Sys-m.HeapReleased, rss*int64(os.Getpagesize()), m.NumGC, runtime.NumGoroutine())
	}
	sample(0)
	next := start.Add(30 * time.Second)
	i := 0
	for time.Since(start) < *mobileSoak {
		i++
		r.exchange(i, 4096*(1+i%8), false)
		if t.Failed() {
			return
		}
		payload := []byte(fmt.Sprintf("udp-%d", i))
		var b [1500]byte
		u.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := u.Write(payload); err != nil {
			t.Fatal(err)
		}
		n, err := u.Read(b[:])
		if err != nil || !bytes.Equal(b[:n], payload) {
			t.Fatalf("UDP cycle %d: %q %v", i, b[:n], err)
		}
		if i%10 == 0 {
			dns.SetDeadline(time.Now().Add(3 * time.Second))
			q := query(t, fmt.Sprintf("sample%d.example", i%10000), dnsmessage.TypeA)
			if _, err := dns.Write(q); err != nil {
				t.Fatal(err)
			}
			n, err := dns.Read(b[:])
			if err != nil {
				t.Fatal(err)
			}
			if m := unpack(t, b[:n]); !m.Response || m.ID != 7 || len(m.Answers) != 1 {
				t.Fatalf("DNS cycle %d: %+v", i, m)
			}
		}
		r.limits()
		if time.Now().After(next) {
			sample(i)
			next = next.Add(30 * time.Second)
		}
		time.Sleep(100 * time.Millisecond)
	}
	sample(i)
}
