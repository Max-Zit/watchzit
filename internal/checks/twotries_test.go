package checks

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/max-zit/watchzit/internal/store"
)

// TestDNSTwice: one lost packet is no server that is down, and an answer
// that is too long for UDP is fetched over TCP.
func TestDNSTwice(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Skip("the UDP port is taken")
	}
	defer pc.Close()
	answer := func(raw []byte, cut bool) []byte {
		var q dnsmessage.Message
		if q.Unpack(raw) != nil {
			return nil
		}
		resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Truncated: cut}, Questions: q.Questions}
		if !cut {
			resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all", strings.Repeat("x", 200), strings.Repeat("y", 200), strings.Repeat("z", 200)}}}}
		}
		out, _ := resp.Pack()
		return out
	}
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if asked.Add(1) > 1 { // the first packet is lost
				_, _ = pc.WriteTo(answer(buf[:n], true), from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var n uint16
			if binary.Read(c, binary.BigEndian, &n) == nil {
				q := make([]byte, n)
				_, _ = io.ReadFull(c, q)
				a := answer(q, false)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			}
			_ = c.Close()
		}
	}()
	r := run(store.CheckDNS, store.CheckParams{Port: port, Query: "example.com", RType: "TXT", Contains: "spf1", TimeoutMS: 2000}, local)
	if !r.Up || asked.Load() != 2 {
		t.Fatalf("asked %d times: %+v", asked.Load(), r)
	}
}
