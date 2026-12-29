package transport

import (
	"errors"
	"io"
	"testing"
)

type failingFrame struct {
	rwNop
	calls int
	err   error
}

func (w *failingFrame) Write(b []byte) (int, error) {
	w.calls++
	if w.calls == 2 {
		return 2, w.err
	}
	return len(b), nil
}

func TestFailedFrameStopsOnlyItsWriter(t *testing.T) {
	for _, failure := range []error{errors.New("interrupted frame"), nil} {
		w := &failingFrame{err: failure}
		c := NewShapeConn(w, true)
		want := failure
		if want == nil {
			want = io.ErrShortWrite
		}
		if n, err := c.Write(make([]byte, maxShapeChunk+1)); n != maxShapeChunk || err != want {
			t.Fatalf("first write = %d, %v; want %d, %v", n, err, maxShapeChunk, want)
		}
		if n, err := c.Write([]byte("later")); n != 0 || err != want || w.calls != 2 {
			t.Fatalf("retry = %d, %v; underlying writes = %d", n, err, w.calls)
		}
		other := NewShapeConn(&failingFrame{}, true)
		if n, err := other.Write([]byte("ok")); n != 2 || err != nil {
			t.Fatalf("other stream: %d %v", n, err)
		}
	}
}
