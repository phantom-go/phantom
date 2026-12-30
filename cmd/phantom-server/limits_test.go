package main

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/phantom-go/phantom/internal/transport"
)

// phantom-client serves up to 4096 connections of apps, by default all over one
// session. None of them may have to wait for another one to end. (PH-078)
func TestSessionCarriesAllOfAClient(t *testing.T) {
	const streams = 4096 + 100
	a, b := net.Pipe()
	server, err := transport.AcceptMuxSession(b)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cfg := smux.DefaultConfig()
	cfg.Version, cfg.KeepAliveDisabled = 2, true
	client, err := smux.Client(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var served atomic.Int64
	end := make(chan struct{})
	defer close(end)
	go serveSmuxStreams(server, &user{}, func(st *smux.Stream, _ *user, release func()) {
		release()
		served.Add(1)
		<-end
	})
	for range streams {
		if _, err := client.OpenStream(); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); served.Load() < streams; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d streams are served", served.Load(), streams)
		}
	}
}

// Programs that hand each UDP flow to phantom-client by itself need many
// associations at a time. (PH-078)
func TestManyUDPAssociations(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echo.WriteToUDP(buf[:n], from)
		}
	}()
	port := uint16(echo.LocalAddr().(*net.UDPAddr).Port)
	all, _ := clients(t)
	for i := range 200 {
		p, err := all["tcp"].ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		stop := time.AfterFunc(10*time.Second, func() { p.Close() })
		if err := p.WriteTo([]byte("x"), "127.0.0.1", port); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := p.ReadFrom(make([]byte, 2000)); err != nil {
			t.Fatalf("number %d: %v", i+1, err)
		}
		stop.Stop()
	}
}
