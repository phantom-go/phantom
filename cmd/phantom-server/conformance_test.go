package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/auth"
	"github.com/phantom-go/phantom/internal/metrics"
	"github.com/phantom-go/phantom/internal/protocol"
	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

// Every transport must carry a TCP connection with the same observable
// behaviour. Deadlines, end of stream and half-close mean different things to
// TLS, smux, HTTP/2, HTTP/3 and WebSocket connections, so the tests below run
// the same expectations through the server over each of them.

// TestMain lets the parallel tests, which mostly wait for deadlines, run at
// the same time whatever the number of CPUs, but stays below the server's
// limit on unauthenticated connections per source (maxPendingPerSource).
func TestMain(m *testing.M) {
	flag.Parse()
	flag.Set("test.parallel", "40")
	os.Exit(m.Run())
}

// stream is the client's end of one proxied connection.
type stream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// statusStream takes the sing-mux status byte off the start of a stream.
type statusStream struct {
	stream
	seen bool
}

func (s *statusStream) Read(b []byte) (int, error) {
	if !s.seen {
		var st [1]byte
		if _, err := io.ReadFull(s.stream, st[:]); err != nil {
			return 0, err
		}
		s.seen = true
	}
	return s.stream.Read(b)
}

// h2Stream is the client's end of an h2mux stream.
type h2Stream struct{ *h2ClientStream }

func (s h2Stream) CloseWrite() error { return s.w.Close() }

// noHalfClose is a stream that cannot be half-closed.
type noHalfClose struct{ io.ReadWriteCloser }

func (noHalfClose) CloseWrite() error { return errors.ErrUnsupported }

func halfCloses(st stream) bool {
	if s, ok := st.(*statusStream); ok {
		st = s.stream
	}
	_, no := st.(noHalfClose)
	return !no
}

// opener opens one more proxied connection to a target on 127.0.0.1. The
// connections of one opener share a session where the transport has sessions.
type opener func(t *testing.T, port uint16) stream

// startWS runs the server's WebSocket mode.
func startWS(t *testing.T) string {
	a := auth.NewStaticAuth([]string{testPassword})
	lim := auth.NewRateLimiter(1000, time.Minute, time.Minute)
	m := metrics.New()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := transport.AcceptWS(w, r, false); err == nil {
			handleSession(c, a, lim, m)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testcert.Get(t)}}
	srv.StartTLS()
	t.Cleanup(func() { srv.Close(); lim.Close() })
	return srv.Listener.Addr().String()
}

// transports returns, for every transport, a function that connects to the
// server and returns an opener.
func transports(t *testing.T) map[string]func(t *testing.T) opener {
	h := startServer(t, 1000)
	h3 := startH3(t)
	ws := startWS(t)

	overTLS := func(t *testing.T) net.Conn {
		c, err := tls.Dial("tcp", h.addr, h.tlsCli)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	overWS := func(t *testing.T) net.Conn {
		c, err := tls.Dial("tcp", ws, h.tlsCli)
		if err != nil {
			t.Fatal(err)
		}
		nc, err := transport.DialWS(context.Background(), c, ws, "/")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		return nc
	}
	session := func(t *testing.T, c net.Conn, version int) *smux.Session {
		cfg := transport.MuxConfig(version)
		cfg.KeepAliveDisabled = version == 1
		sess, err := smux.Client(c, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sess.Close() })
		return sess
	}
	openStream := func(t *testing.T, sess *smux.Session, req []byte) *smux.Stream {
		st, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(req); err != nil {
			t.Fatal(err)
		}
		return st
	}
	native := func(dial func(*testing.T) net.Conn) func(*testing.T) opener {
		return func(t *testing.T) opener {
			// The same layers as in phantom-client.
			c := transport.NewCoalesceConn(dial(t))
			c.Write(sessionHeader(testPassword))
			sess := session(t, c, 2)
			return func(t *testing.T, port uint16) stream {
				st := openStream(t, sess, request("127.0.0.1", port))
				return transport.NewShapeConn(transport.NewMuxStream(st, c), true)
			}
		}
	}
	// sing starts a sing-mux connection.
	sing := func(t *testing.T, proto byte, padding bool) net.Conn {
		c := overTLS(t)
		b := header(testPassword, singMuxDomain, 444)
		if !padding {
			c.Write(append(b, 0, proto))
			return c
		}
		c.Write(append(b, 1, proto, 1, 0, 4, 0, 0, 0, 0))
		return &singPaddingConn{Conn: c}
	}
	singReq := func(port uint16) []byte { return singStreamRequest(0, "127.0.0.1", port) }
	singSmux := func(padding bool) func(*testing.T) opener {
		return func(t *testing.T) opener {
			sess := session(t, sing(t, singProtoSmux, padding), 1)
			return func(t *testing.T, port uint16) stream {
				return &statusStream{stream: noHalfClose{openStream(t, sess, singReq(port))}}
			}
		}
	}
	singH2 := func(padding bool) func(*testing.T) opener {
		return func(t *testing.T) opener {
			c := sing(t, singProtoH2, padding)
			var protocols http.Protocols
			protocols.SetUnencryptedHTTP2(true)
			tr := &http.Transport{Protocols: &protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }}
			t.Cleanup(tr.CloseIdleConnections)
			return func(t *testing.T, port uint16) stream {
				pr, pw := io.Pipe()
				req, _ := http.NewRequest(http.MethodConnect, "http://localhost", pr)
				st := &h2ClientStream{w: pw, ready: make(chan struct{})}
				go func() {
					defer close(st.ready)
					resp, err := tr.RoundTrip(req)
					if err != nil {
						st.r = io.NopCloser(strings.NewReader(""))
						return
					}
					st.r = resp.Body
				}()
				st.Write(singReq(port))
				return &statusStream{stream: h2Stream{st}}
			}
		}
	}

	return map[string]func(*testing.T) opener{
		"phantom tcp": native(overTLS),
		"phantom ws":  native(overWS),
		"phantom quic": func(t *testing.T) opener {
			cc := transport.NewH3ClientConn(h3Dial(t, h3.addr), h3.addr, protocol.HashPassword(testPassword))
			return func(t *testing.T, port uint16) stream {
				st, err := cc.OpenStream(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				st.Write(request("127.0.0.1", port))
				return transport.NewShapeConn(st, true)
			}
		},
		"trojan tcp": func(*testing.T) opener {
			return func(t *testing.T, port uint16) stream {
				c := overTLS(t)
				c.Write(header(testPassword, "127.0.0.1", port))
				return c.(*tls.Conn)
			}
		},
		"trojan ws": func(*testing.T) opener {
			return func(t *testing.T, port uint16) stream {
				c := overWS(t)
				c.Write(header(testPassword, "127.0.0.1", port))
				return noHalfClose{c}
			}
		},
		"trojan-go mux": func(t *testing.T) opener {
			c := overTLS(t)
			c.Write(header(testPassword, protocol.MuxAddress.Host, 0))
			sess := session(t, c, 1)
			return func(t *testing.T, port uint16) stream {
				return noHalfClose{openStream(t, sess, request("127.0.0.1", port))}
			}
		},
		"sing-mux smux":           singSmux(false),
		"sing-mux smux, padding":  singSmux(true),
		"sing-mux h2mux":          singH2(false),
		"sing-mux h2mux, padding": singH2(true),
	}
}

// proxied opens a connection with open and returns both of its ends.
func proxied(t *testing.T, open opener) (stream, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st := open(t, uint16(ln.Addr().(*net.TCPAddr).Port))
	t.Cleanup(func() { st.Close() })
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	target, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { target.Close() })
	return st, target.(*net.TCPConn)
}

// within fails the test if f takes longer than d.
func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: not done after %v", what, d)
	}
}

// readN reads exactly n bytes; anything less is an error.
func readN(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if k, err := io.ReadFull(r, b); err != nil {
		t.Errorf("read %d of %d bytes: %v", k, n, err)
		return b[:k]
	}
	return b
}

func expect(t *testing.T, r io.Reader, want string) {
	t.Helper()
	if got := readN(t, r, len(want)); string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// flood writes to w until that fails; the channel is closed then.
func flood(w io.Writer) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 64<<10)
		for {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	}()
	return done
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// heavy is called before connecting by tests that move as much data as they
// can. Only a few run at once, or they would slow one another down beyond
// their time limits.
func heavy(t *testing.T) {
	heavySlots <- struct{}{}
	t.Cleanup(func() { <-heavySlots })
}

var heavySlots = make(chan struct{}, 3)

// promptly bounds everything that must not wait for a timeout. The relay's
// idle timeout is 2 s in these tests (startServer).
const promptly = 1500 * time.Millisecond

func TestTransportConformance(t *testing.T) {
	// One-sided transfers last more than three times the idle timeout.
	const ticks = 65
	background := func(w io.Writer) (wait func()) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range ticks {
				if _, err := w.Write([]byte("tick")); err != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		return func() { <-done } // a stream must not be closed during a write
	}

	behaviours := map[string]func(t *testing.T, st stream, target *net.TCPConn){
		"long download, then upload": func(t *testing.T, st stream, target *net.TCPConn) {
			defer background(target)()
			within(t, 20*time.Second, "download", func() { expect(t, st, strings.Repeat("tick", ticks)) })
			st.Write([]byte("late"))
			within(t, promptly, "late upload", func() { expect(t, target, "late") })
		},
		"long upload, then download": func(t *testing.T, st stream, target *net.TCPConn) {
			target.Write([]byte("hello"))
			expect(t, st, "hello")
			defer background(st)()
			within(t, 20*time.Second, "upload", func() { expect(t, target, strings.Repeat("tick", ticks)) })
			target.Write([]byte("late"))
			within(t, promptly, "late download", func() { expect(t, st, "late") })
		},
		"both directions at once": func(t *testing.T, st stream, target *net.TCPConn) {
			up, down := randomBytes(3<<20), randomBytes(3<<20)
			written := make(chan struct{}, 2)
			go func() { st.Write(up); written <- struct{}{} }()
			go func() { target.Write(down); written <- struct{}{} }()
			gotUp := make(chan []byte, 1)
			go func() { gotUp <- readN(t, target, len(up)) }()
			within(t, 10*time.Second, "transfers", func() {
				if !bytes.Equal(readN(t, st, len(down)), down) {
					t.Error("download damaged")
				}
				if !bytes.Equal(<-gotUp, up) {
					t.Error("upload damaged")
				}
				<-written
				<-written
			})
		},
		// The answer to a half-closed request may come late and be long.
		"half-close": func(t *testing.T, st stream, target *net.TCPConn) {
			if !halfCloses(st) {
				t.Skip("this transport has no half-close")
			}
			st.Write([]byte("request"))
			if err := st.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			within(t, promptly, "end of upload", func() {
				if got, err := io.ReadAll(target); string(got) != "request" || err != nil {
					t.Errorf("target got %q, %v", got, err)
				}
			})
			time.Sleep(700 * time.Millisecond)
			response := randomBytes(2 << 20)
			go func() { target.Write(response); target.Close() }()
			within(t, 5*time.Second, "response", func() {
				if got, err := io.ReadAll(st); !bytes.Equal(got, response) || err != nil {
					t.Errorf("client got %d of %d bytes, %v", len(got), len(response), err)
				}
			})
		},
		// What was written before the target closed must all arrive.
		"target closes after data": func(t *testing.T, st stream, target *net.TCPConn) {
			data := randomBytes(300 << 10)
			go func() { target.Write(data); target.Close() }()
			within(t, 5*time.Second, "data", func() {
				if got, _ := io.ReadAll(st); !bytes.Equal(got, data) {
					t.Errorf("got %d of %d bytes", len(got), len(data))
				}
			})
		},
		// Nobody reads any more: the target must be let go at once, not
		// sent to nowhere or held until the idle timeout. The time includes
		// Close itself.
		"client cancels a download": func(t *testing.T, st stream, target *net.TCPConn) {
			released := flood(target)
			within(t, 5*time.Second, "download", func() { readN(t, st, 200<<10) })
			within(t, promptly, "cancelling", func() { st.Close(); <-released })
		},
		// The same when every buffer on the way is full and all writes block.
		"client cancels under backpressure": func(t *testing.T, st stream, target *net.TCPConn) {
			released := flood(target)
			within(t, 5*time.Second, "first bytes", func() { readN(t, st, 1) })
			time.Sleep(500 * time.Millisecond)
			select {
			case <-released:
				t.Fatal("target released before the client cancelled")
			default:
			}
			within(t, promptly, "cancelling", func() { st.Close(); <-released })
		},
		"target goes away during an upload": func(t *testing.T, st stream, target *net.TCPConn) {
			ended := flood(st)
			within(t, 5*time.Second, "upload", func() { readN(t, target, 200<<10) })
			target.Close()
			within(t, promptly, "end at the client", func() { io.Copy(io.Discard, st) })
			if halfCloses(st) { // otherwise the end just read is all there is
				within(t, promptly, "end of the client's writes", func() { <-ended })
			}
			st.Close()
			<-ended
		},
		"client closes": func(t *testing.T, st stream, target *net.TCPConn) {
			target.Write([]byte("hello"))
			expect(t, st, "hello")
			within(t, promptly, "closing", func() {
				st.Close()
				if got, err := io.ReadAll(target); len(got) != 0 || err != nil {
					t.Errorf("target got %q, %v; want a clean end", got, err)
				}
			})
		},
		"idle connection ends": func(t *testing.T, st stream, target *net.TCPConn) {
			target.Write([]byte("hello"))
			expect(t, st, "hello")
			start := time.Now()
			within(t, 5*time.Second, "end at the target", func() {
				if got, err := io.ReadAll(target); len(got) != 0 || err != nil {
					t.Errorf("target got %q, %v; want a clean end", got, err)
				}
			})
			if d := time.Since(start); d < 1900*time.Millisecond {
				t.Errorf("closed after only %v", d)
			}
			within(t, promptly, "end at the client", func() { io.ReadAll(st) })
		},
	}

	// These mostly wait.
	light := map[string]bool{"long download, then upload": true, "long upload, then download": true,
		"half-close": true, "client closes": true, "idle connection ends": true}

	checkGoroutines(t, func(t *testing.T) {
		for name, connect := range transports(t) {
			for what, check := range behaviours {
				t.Run(name+"/"+what, func(t *testing.T) {
					t.Parallel()
					if !light[what] {
						heavy(t)
					}
					st, target := proxied(t, connect(t))
					check(t, st, target)
				})
			}
		}
	})
}

// Connections that share a session must not affect one another. These are
// also the tests an upgrade of smux has to pass (see transport.MuxStream).
func TestSharedSession(t *testing.T) {
	// echo sends data through a proxied connection and back.
	echo := func(t *testing.T, open opener, n int) {
		t.Helper()
		st, target := proxied(t, open)
		go io.Copy(target, target)
		data := randomBytes(n)
		wrote := make(chan struct{})
		go func() { defer close(wrote); st.Write(data) }()
		within(t, 10*time.Second, "echo", func() {
			if !bytes.Equal(readN(t, st, n), data) {
				t.Error("data damaged")
			}
			<-wrote
		})
		st.Close()
	}

	behaviours := map[string]func(t *testing.T, open opener){
		"concurrent transfers": func(t *testing.T, open opener) {
			var wg sync.WaitGroup
			for i := range 8 {
				st, target := proxied(t, open)
				data := randomBytes(1<<20 + i)
				go func() {
					// In parts, so that all of them overlap.
					for part := range slices.Chunk(data, 64<<10) {
						target.Write(part)
						time.Sleep(20 * time.Millisecond)
					}
					target.Close()
				}()
				wg.Go(func() {
					if got, _ := io.ReadAll(st); !bytes.Equal(got, data) {
						t.Errorf("connection %d: got %d of %d bytes, or damaged ones", i, len(got), len(data))
					}
				})
			}
			within(t, 20*time.Second, "transfers", wg.Wait)
		},
		// Neighbours of a cancelled download get every byte, also those
		// waiting for their last ones.
		"cancelling one leaves the others alone": func(t *testing.T, open opener) {
			data := randomBytes(4 << 20)
			st, target := proxied(t, open)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				for part := range slices.Chunk(data, 64<<10) {
					target.Write(part)
					time.Sleep(5 * time.Millisecond)
				}
				target.Close()
			}()
			result := make(chan []byte, 1)
			go func() { got, _ := io.ReadAll(st); result <- got }()
			for {
				other, otherTarget := proxied(t, open)
				released := flood(otherTarget)
				within(t, 5*time.Second, "download", func() { readN(t, other, 100<<10) })
				within(t, 2*promptly, "cancelling", func() { other.Close(); <-released })
				select {
				case <-finished:
					within(t, 10*time.Second, "the other download", func() {
						if got := <-result; !bytes.Equal(got, data) {
							t.Errorf("the other download got %d of %d bytes, or damaged ones", len(got), len(data))
						}
					})
					return
				default:
				}
			}
		},
		"the session is usable right after cancelling": func(t *testing.T, open opener) {
			for range 20 {
				st, target := proxied(t, open)
				released := flood(target)
				within(t, 5*time.Second, "download", func() { readN(t, st, 50<<10) })
				st.Close()
				echo(t, open, 20<<10) // without waiting for the release
				within(t, promptly, "release", func() { <-released })
			}
		},
	}

	checkGoroutines(t, func(t *testing.T) {
		for name, connect := range transports(t) {
			for what, check := range behaviours {
				t.Run(name+"/"+what, func(t *testing.T) {
					t.Parallel()
					heavy(t)
					check(t, connect(t))
				})
			}
		}
	})
}

// checkGoroutines runs tests as a subtest and fails if goroutines are left
// once all their connections are gone.
func checkGoroutines(t *testing.T, tests func(t *testing.T)) {
	before := 0
	t.Run("all", func(t *testing.T) {
		before = runtime.NumGoroutine()
		tests(t)
	})
	var n int
	for range 100 {
		if n = runtime.NumGoroutine(); n <= before {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	buf := make([]byte, 1<<20)
	t.Errorf("%d goroutines left, %d before:\n%s", n, before, buf[:runtime.Stack(buf, true)])
}
