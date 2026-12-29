package transport

import (
	"bytes"
	"io"
	"testing"
)

type finalBytesEOF struct{ *bytes.Reader }

func (r finalBytesEOF) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.Len() == 0 {
		return n, io.EOF
	}
	return n, err
}

func TestFinalDataWithEOF(t *testing.T) {
	for _, pad := range []byte{0, 1} {
		r := finalBytesEOF{bytes.NewReader([]byte{0, 2, 0, pad, 'o', 'k'})}
		b, err := io.ReadAll(NewShapeConn(rwNop{r}, false))
		var want error
		if pad != 0 {
			want = io.ErrUnexpectedEOF
		}
		if string(b) != "ok" || err != want {
			t.Fatalf("padding %d: %q, %v; want ok, %v", pad, b, err, want)
		}
	}
}
