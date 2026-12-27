package backup

import (
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

type discard struct{ io.Writer }

func (discard) Close() error { return nil }

// endless is a server whose folder listing never ends.
type endless struct {
	n, names int
	buf      []byte
}

func (e *endless) Read(p []byte) (int, error) {
	if len(e.buf) == 0 {
		b := appendString([]byte{fxpHandle, 0, 0, 0, 1}, "h")
		if e.n++; e.n > 1 {
			b = binary.BigEndian.AppendUint32([]byte{fxpName, 0, 0, 0, 1}, uint32(e.names))
			for range e.names {
				b = binary.BigEndian.AppendUint32(appendString(appendString(b, strings.Repeat("x", 900)), ""), 0)
			}
		}
		if e.n > 2_000_000 || e.n > 2000 && e.names > 0 { // far above the limit
			return 0, io.EOF
		}
		e.buf = append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
	}
	n := copy(p, e.buf)
	e.buf = e.buf[n:]
	return n, nil
}

// TestListingEnds: a listing is read to a limit, also one of empty answers.
func TestListingEnds(t *testing.T) {
	for _, names := range []int{100, 0} {
		e := &endless{names: names}
		c := &sftpClient{in: discard{io.Discard}, out: e}
		if got, err := c.list("x"); err == nil || !strings.Contains(err.Error(), "too many files") || len(got) != 0 {
			t.Errorf("%d names per answer: %d names, %v", names, len(got), err)
		}
	}
}
