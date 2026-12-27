package logrecv

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestDatagramPanics: one datagram that cannot be read costs only itself.
func TestDatagramPanics(t *testing.T) {
	var out bytes.Buffer
	r := New(nil, slog.New(slog.NewTextHandler(&out, nil)))
	r.SetClock(func() time.Time { panic("clock") })
	r.take(nil, false, netip.MustParseAddr("192.0.2.1"), nil, []byte("<11>x"))
	if !strings.Contains(out.String(), "syslog message or trap") {
		t.Errorf("not logged: %s", &out)
	}
}
