package relay

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// dataWithErr returns data and an error from one Read, as io.Reader allows,
// and has nothing more to say afterwards.
type dataWithErr struct {
	err   error
	reads int
	block chan struct{}
}

func (d *dataWithErr) Read(p []byte) (int, error) {
	if d.reads++; d.reads == 1 {
		return copy(p, "data"), d.err
	}
	<-d.block
	return 0, io.EOF
}
func (d *dataWithErr) Write(p []byte) (int, error) { return len(p), nil }

func TestPumpKeepsErrorReturnedWithData(t *testing.T) {
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF} {
		src := &dataWithErr{err: err, block: make(chan struct{})}
		done := make(chan int64, 1)
		go func() { done <- pump(src, src, &pipeState{start: time.Now()}) }()
		select {
		case n := <-done:
			if n != 4 {
				t.Errorf("%v: delivered %d bytes, want 4", err, n)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%v: error returned together with data was dropped", err)
		}
		close(src.block)
	}
}

// h2End is the server side of one HTTP/2 request used as a byte stream, like
// an h2mux stream. A deadline that expires ends it for good.
type h2End struct {
	r     io.ReadCloser
	w     http.ResponseWriter
	rc    *http.ResponseController
	reads *atomic.Int64
}

func (e *h2End) Read(b []byte) (int, error) { e.reads.Add(1); return e.r.Read(b) }
func (e *h2End) Write(b []byte) (int, error) {
	n, err := e.w.Write(b)
	if err == nil {
		err = e.rc.Flush()
	}
	return n, err
}
func (e *h2End) SetReadDeadline(t time.Time) error  { return e.rc.SetReadDeadline(t) }
func (e *h2End) SetWriteDeadline(t time.Time) error { return e.rc.SetWriteDeadline(t) }
func (e *h2End) SetDeadline(t time.Time) error {
	e.rc.SetReadDeadline(t)
	return e.rc.SetWriteDeadline(t)
}

const (
	testIdle  = 300 * time.Millisecond
	testTicks = 30 // one every 50 ms: five times the idle window
)

func tick(w io.Writer) {
	for i := 0; i < testTicks; i++ {
		if _, err := w.Write([]byte("tick")); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// startH2 relays one HTTP/2 stream to the returned target connection.
func startH2(t *testing.T) (up *io.PipeWriter, down io.Reader, target io.ReadWriteCloser, reads *atomic.Int64) {
	t.Helper()
	remote, tgt := tcpPair(t)
	reads = new(atomic.Int64)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		w.WriteHeader(http.StatusOK)
		rc.Flush()
		Pipe(context.Background(), &h2End{r.Body, w, rc, reads}, remote, testIdle)
		remote.Close()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, srv.URL, pr)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("got %s, want HTTP/2", resp.Proto)
	}
	t.Cleanup(func() { pw.Close(); tgt.Close(); resp.Body.Close(); srv.Close() })
	return pw, resp.Body, tgt, reads
}

// A long download with a silent upload side must neither spin on the upload
// reader nor lose what is uploaded afterwards.
func TestPipeHTTP2LongDownload(t *testing.T) {
	up, down, target, reads := startH2(t)
	go io.Copy(io.Discard, down)
	tick(target)
	if n := reads.Load(); n > 10 {
		t.Errorf("%d reads on a side that sent nothing", n)
	}
	go func() { up.Write([]byte("late")); up.Close() }()
	if got, _ := io.ReadAll(target); string(got) != "late" {
		t.Errorf("upload after a long download: got %q", got)
	}
}

// A long upload must survive even though nothing is written the other way.
func TestPipeHTTP2LongUpload(t *testing.T) {
	up, down, target, _ := startH2(t)
	go io.Copy(io.Discard, down)
	target.Write([]byte("hello"))
	go func() { tick(up); up.Close() }()
	if got, _ := io.ReadAll(target); len(got) != 4*testTicks {
		t.Errorf("upload cut after %d of %d bytes", len(got), 4*testTicks)
	}
}

func TestPipeWebSocketLongDownload(t *testing.T) {
	remote, target := tcpPair(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		Pipe(context.Background(), nc, remote, testIdle)
		nc.Close()
		remote.Close()
	}))
	defer srv.Close()
	ws, _, err := websocket.Dial(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	go func() { tick(target); target.Close() }()
	got, err := io.ReadAll(websocket.NetConn(context.Background(), ws, websocket.MessageBinary))
	if len(got) != 4*testTicks {
		t.Errorf("download cut after %d of %d bytes: %v", len(got), 4*testTicks, err)
	}
}
