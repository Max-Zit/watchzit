//go:build !windows

package probe

import (
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Echo replies count only with our random token; the 16-bit ID alone can
// be guessed by a forged reply. A quoted request is checked when the
// router quoted enough of it.
func TestTraceToken(t *testing.T) {
	tr := &tracer{p4: &ipv4.PacketConn{}, proto: 1, id: 0x1234, token: []byte("8bytetok")}
	reply := func(data []byte) []byte {
		b, err := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: tr.id, Seq: 2<<8 | 5, Data: data}}).Marshal(nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if r, ok := tr.parse(reply(tr.token), 2); !ok || r.ttl != 5 || !r.final {
		t.Fatalf("own reply: %+v %v", r, ok)
	}
	if _, ok := tr.parse(reply([]byte("guessed!")), 2); ok {
		t.Fatal("reply with a wrong token accepted")
	}
	if _, ok := tr.parse(reply(nil), 2); ok {
		t.Fatal("reply without the token accepted")
	}

	exceeded := func(quote []byte) []byte {
		req, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: tr.id, Seq: 2<<8 | 3, Data: quote}}).Marshal(nil)
		ip := make([]byte, 20)
		ip[0] = 0x45
		b, err := (&icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: append(ip, req...)}}).Marshal(nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if r, ok := tr.parse(exceeded(tr.token), 2); !ok || r.ttl != 3 || r.final {
		t.Fatalf("own quoted request: %+v %v", r, ok)
	}
	if _, ok := tr.parse(exceeded([]byte("guessed!")), 2); ok {
		t.Fatal("quoted request with a wrong token accepted")
	}
	if _, ok := tr.parse(exceeded(nil), 2); !ok {
		t.Fatal("8-byte quote (RFC 792) refused")
	}
}
