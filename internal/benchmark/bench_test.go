package benchmark

import (
	"crypto/tls"
	"io"
	"net"
	"testing"

	"github.com/phantom-go/phantom/internal/testcert"
	"github.com/phantom-go/phantom/internal/transport"
)

func BenchmarkTCPRelay(b *testing.B) {
	cert := testcert.Get(b)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	server, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()

	go func() {
		conn, err := server.Accept()
		if err != nil {
			return
		}
		session, err := transport.AcceptMuxSession(conn)
		if err != nil {
			return
		}
		for {
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}
			go io.Copy(stream, stream)
		}
	}()

	clientTLS := &tls.Config{InsecureSkipVerify: true}
	conn, err := tls.Dial("tcp", server.Addr().String(), clientTLS)
	if err != nil {
		b.Fatal(err)
	}
	session, err := transport.NewMuxSession(conn, transport.ClientReceiveBuffer)
	if err != nil {
		b.Fatal(err)
	}

	payload := make([]byte, 32*1024) // 32KB

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()

	buf := make([]byte, len(payload))
	for i := 0; i < b.N; i++ {
		stream, err := session.OpenStream()
		if err != nil {
			b.Fatal(err)
		}
		if err := roundTrip(stream, payload, buf); err != nil {
			b.Fatal(err)
		}
		stream.Close()
	}
}

// roundTrip sends out and reads the echo into in.
func roundTrip(s io.ReadWriter, out, in []byte) error {
	if _, err := s.Write(out); err != nil {
		return err
	}
	_, err := io.ReadFull(s, in)
	return err
}

func BenchmarkConcurrentStreams(b *testing.B) {
	cert := testcert.Get(b)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	server, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()

	go func() {
		conn, err := server.Accept()
		if err != nil {
			return
		}
		session, err := transport.AcceptMuxSession(conn)
		if err != nil {
			return
		}
		for {
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}
			go io.Copy(stream, stream)
		}
	}()

	clientTLS := &tls.Config{InsecureSkipVerify: true}
	conn, err := tls.Dial("tcp", server.Addr().String(), clientTLS)
	if err != nil {
		b.Fatal(err)
	}
	session, err := transport.NewMuxSession(conn, transport.ClientReceiveBuffer)
	if err != nil {
		b.Fatal(err)
	}

	payload := make([]byte, 1024) // 1KB

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()

	b.RunParallel(func(pb *testing.PB) {
		buf := make([]byte, len(payload))
		for pb.Next() {
			stream, err := session.OpenStream()
			if err != nil {
				b.Error(err)
				return
			}
			if err := roundTrip(stream, payload, buf); err != nil {
				b.Error(err)
				return
			}
			stream.Close()
		}
	})
}

func BenchmarkLatency(b *testing.B) {
	cert := testcert.Get(b)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	server, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()

	go func() {
		conn, err := server.Accept()
		if err != nil {
			return
		}
		session, err := transport.AcceptMuxSession(conn)
		if err != nil {
			return
		}
		for {
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}
			go func(s net.Conn) {
				buf := make([]byte, 1)
				s.Read(buf)
				s.Write(buf)
				s.Close()
			}(stream)
		}
	}()

	clientTLS := &tls.Config{InsecureSkipVerify: true}
	conn, err := tls.Dial("tcp", server.Addr().String(), clientTLS)
	if err != nil {
		b.Fatal(err)
	}
	session, err := transport.NewMuxSession(conn, transport.ClientReceiveBuffer)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()

	out, in := []byte{1}, make([]byte, 1)
	for i := 0; i < b.N; i++ {
		stream, err := session.OpenStream()
		if err != nil {
			b.Fatal(err)
		}
		if err := roundTrip(stream, out, in); err != nil {
			b.Fatal(err)
		}
		stream.Close()
	}
}
