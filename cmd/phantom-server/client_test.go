package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phantom-go/phantom/client"
	"github.com/phantom-go/phantom/internal/testcert"
)

// clients returns a client for each transport, connected to a real server.
func clients(t *testing.T) (map[string]*client.Client, *harness) {
	t.Helper()
	h := startServer(t, 1000)
	pin := sha256.Sum256(testcert.Get(t).Certificate[0])
	out := make(map[string]*client.Client)
	for transport, addr := range map[string]string{"tcp": h.addr, "ws": startWS(t), "quic": startH3(t).addr} {
		c, err := client.New(client.Config{Server: addr, Password: testPassword, Transport: transport, WSPath: "/",
			SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(pin[:])})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		out[transport] = c
	}
	return out, h
}

func eachClient(t *testing.T, f func(t *testing.T, c *client.Client, h *harness)) {
	all, h := clients(t)
	for name, c := range all {
		t.Run(name, func(t *testing.T) { f(t, c, h) })
	}
}

func TestClientDial(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		conn, err := c.Dial(context.Background(), fmt.Sprintf("127.0.0.1:%d", h.echoPort))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		msg := randomBytes(300 << 10)
		go func() {
			conn.Write(msg)
			conn.(interface{ CloseWrite() error }).CloseWrite()
		}()
		if got, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%d bytes back, %v; want %d", len(got), err, len(msg))
		}
		if conn.LocalAddr() == nil || conn.RemoteAddr().String() == "" {
			t.Error("no addresses")
		}
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		if _, err := conn.Write(msg); !errors.Is(err, net.ErrClosed) {
			t.Errorf("write after Close: %v", err)
		}
		if st := c.Status(); st.Connections != 1 || st.Streams != 0 || st.Connects != 1 {
			t.Errorf("status %+v", st)
		}
		// A target that cannot be reached shows as the end of the connection.
		conn, err = c.Dial(context.Background(), "127.0.0.1:1")
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Errorf("read %d bytes, %v", n, err)
		}
		conn.Close()
	})
}

func TestClientRelay(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		app, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		local, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- c.Relay(context.Background(), local, fmt.Sprintf("127.0.0.1:%d", h.echoPort))
			local.Close()
		}()
		app.SetDeadline(time.Now().Add(10 * time.Second))
		msg := randomBytes(300 << 10)
		go func() { app.Write(msg); app.(*net.TCPConn).CloseWrite() }()
		if got, err := io.ReadAll(app); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%d bytes back, %v; want %d", len(got), err, len(msg))
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

func TestClientUDP(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := echo.ReadFromUDP(buf)
				if err != nil {
					return
				}
				echo.WriteToUDP(buf[:n], from)
			}
		}()
		port := uint16(echo.LocalAddr().(*net.UDPAddr).Port)
		p, err := c.ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{1, 1200, client.MaxDatagram} {
			msg := randomBytes(size)
			if err := p.WriteTo(msg, "127.0.0.1", port); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, client.MaxDatagram)
			n, host, from, err := p.ReadFrom(b)
			b = b[:n]
			if err != nil || host != "127.0.0.1" || from != port || !bytes.HasSuffix(b, msg) {
				t.Fatalf("%d bytes from %s:%d, %v; sent %d", len(b), host, from, err, size)
			}
		}
		// Close ends a read in progress.
		ended := make(chan struct{})
		go func() { p.ReadFrom(make([]byte, 1)); close(ended) }()
		time.Sleep(20 * time.Millisecond)
		p.Close()
		select {
		case <-ended:
		case <-time.After(3 * time.Second):
			t.Fatal("ReadFrom still waits after Close")
		}
	})
}

func TestClientPing(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		for range 3 {
			if d, err := c.Ping(context.Background()); err != nil || d <= 0 || d > 5*time.Second {
				t.Fatalf("%v, %v", d, err)
			}
		}
	})
}

// More connections at once than one QUIC connection carries.
func TestClientManyStreams(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		const n = 250
		conns := make(chan net.Conn, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				conn, err := c.Dial(context.Background(), fmt.Sprintf("127.0.0.1:%d", h.echoPort))
				if err != nil {
					t.Error(err)
					return
				}
				conns <- conn
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				msg := fmt.Appendf(nil, "stream %d", i)
				conn.Write(msg)
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
					t.Errorf("%q, %v; want %q", got, err, msg)
				}
			})
		}
		wg.Wait()
		close(conns)
		if st := c.Status(); st.Streams != n {
			t.Errorf("%d streams, want %d", st.Streams, n)
		}
		for conn := range conns {
			conn.Close()
		}
		if st := c.Status(); st.Streams != 0 {
			t.Errorf("%d streams left", st.Streams)
		}
	})
}

// What an app has stopped reading does not hold up anything else, however the app
// was connected. (PH-047, PH-053)
//
// The server drops a silent connection after 2 s here, which frees its room: all
// has to happen before.
func TestClientPausedDownloads(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, zeros{}) }()
		}
	}()
	flood, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer flood.Close()
	go func() {
		b := make([]byte, 1200)
		for {
			_, from, err := flood.ReadFrom(b)
			if err != nil {
				return
			}
			go func() {
				for range 2000 { // 2.4 MB
					flood.WriteTo(make([]byte, 1200), from)
					time.Sleep(100 * time.Microsecond)
				}
			}()
		}
	}()

	for name, pause := range map[string]func(*testing.T, *client.Client){
		"Relay": func(t *testing.T, c *client.Client) {
			app, local := net.Pipe()
			t.Cleanup(func() { app.Close() })
			go func() { c.Relay(context.Background(), local, ln.Addr().String()); local.Close() }()
			app.SetDeadline(time.Now().Add(time.Second))
			if _, err := io.ReadFull(app, make([]byte, 100<<10)); err != nil {
				t.Fatalf("a download did not start: %v", err)
			}
		},
		"Dial": func(t *testing.T, c *client.Client) {
			conn, err := c.Dial(context.Background(), ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 100<<10)); err != nil {
				t.Fatalf("a download did not start: %v", err)
			}
		},
		"ListenPacket": func(t *testing.T, c *client.Client) {
			p, err := c.ListenPacket(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { p.Close() })
			if err := p.WriteTo([]byte("x"), "127.0.0.1", uint16(flood.LocalAddr().(*net.UDPAddr).Port)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		all, _ := clients(t)
		for transport, c := range all {
			t.Run(name+"/"+transport, func(t *testing.T) {
				paused := 30
				if transport == "quic" {
					paused = 2 // enough to fill the window of a connection
				}
				for range paused {
					pause(t, c)
				}
				time.Sleep(1300 * time.Millisecond) // the windows fill, and the pause shows
				ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
				defer cancel()
				if _, err := c.Ping(ctx); err != nil {
					t.Errorf("beside %d: %v", paused, err)
				}
			})
		}
	}
}

// A connection goes on after a timeout, which is reported the way net.Conn says.
// (PH-054)
func TestClientTimeout(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		conn, err := c.Dial(context.Background(), fmt.Sprintf("127.0.0.1:%d", h.echoPort))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		b := make([]byte, 4)
		for range 3 {
			conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			var ne net.Error
			if _, err := conn.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("a read without data: %v", err)
			}
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, b); err != nil || string(b) != "ping" {
				t.Fatalf("after a timeout: %q, %v", b, err)
			}
		}
	})
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// Connections to the server that end again and again under load, as on a bad
// network: nothing hangs, no stream stays counted, and all is well afterwards.
func TestClientSurvivesResets(t *testing.T) {
	eachClient(t, func(t *testing.T, c *client.Client, h *harness) {
		target := fmt.Sprintf("127.0.0.1:%d", h.echoPort)
		stop := make(chan struct{})
		var ok, failed atomic.Int64
		var wg sync.WaitGroup
		for range 120 {
			wg.Go(func() {
				msg := randomBytes(20 << 10)
				got := make([]byte, len(msg))
				for {
					select {
					case <-stop:
						return
					default:
					}
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					conn, err := c.Dial(ctx, target)
					cancel()
					if err != nil {
						failed.Add(1)
						if errors.Is(err, context.DeadlineExceeded) {
							t.Error("Dial hung")
						}
						continue
					}
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					go conn.Write(msg)
					if _, err := io.ReadFull(conn, got); err != nil {
						failed.Add(1)
					} else if !bytes.Equal(got, msg) {
						t.Error("wrong data")
					} else {
						ok.Add(1)
					}
					conn.Close()
				}
			})
		}
		for range 15 {
			time.Sleep(50 * time.Millisecond)
			c.Reset()
		}
		time.Sleep(200 * time.Millisecond)
		close(stop)
		within(t, 25*time.Second, "the requests", wg.Wait)
		if ok.Load() == 0 {
			t.Error("nothing succeeded")
		}
		if st := c.Status(); st.Streams != 0 {
			t.Errorf("%d streams left", st.Streams)
		}
		if _, err := c.Ping(context.Background()); err != nil {
			t.Errorf("afterwards: %v", err)
		}
		t.Logf("%d succeeded, %d were cut off", ok.Load(), failed.Load())
	})
}

// The first of the server's addresses does not answer. The next one gets its
// share of the time, instead of a turn after a whole timeout. (PH-071)
func TestQUICSecondAddress(t *testing.T) {
	server := netip.MustParseAddrPort(startH3(t).addr)
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: int(server.Port())})
	if err != nil {
		t.Skip(err) // no other address here
	}
	defer silent.Close()
	pin := sha256.Sum256(testcert.Get(t).Certificate[0])
	c, err := client.New(client.Config{Server: fmt.Sprintf("server.example:%d", server.Port()), Password: testPassword,
		Transport: "quic", SkipVerify: true, PinnedCertSHA256: hex.EncodeToString(pin[:]),
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.2"), server.Addr()}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("connected after %v", d)
	}
}
