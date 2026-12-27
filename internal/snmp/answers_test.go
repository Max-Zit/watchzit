package snmp

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// udpServer answers each datagram with what h returns.
func udpServer(t *testing.T, h func([]byte) []byte) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if r := h(append([]byte(nil), buf[:n]...)); r != nil {
				_, _ = c.WriteToUDPAddrPort(r, from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// encryptedAnswer reports an engine, then answers without a digest and with
// the flag of an encrypted message.
func encryptedAnswer(b []byte) []byte {
	m, _ := decV3(b)
	if m == nil {
		return nil
	}
	eng := []byte("\x80\x00\x00\x00\x05abcdef")
	flag := byte(0)
	data := tlv(tagSequence, encOctets(eng), encOctets(nil), tlv(pduReport, encInt(tagInteger, 0), encInt(tagInteger, 0), encInt(tagInteger, 0), tlv(tagSequence)))
	if len(m.engineID) > 0 {
		flag, data = 0x02, encOctets(make([]byte, 64))
	}
	hdr := tlv(tagSequence, encInt(tagInteger, m.msgID), encInt(tagInteger, 65507), encOctets([]byte{flag}), encInt(tagInteger, 3))
	usm := tlv(tagSequence, encOctets(eng), encInt(tagInteger, 1), encInt(tagInteger, 1), encOctets(nil), encOctets(nil), encOctets(make([]byte, 8)))
	return tlv(tagSequence, encInt(tagInteger, 3), hdr, encOctets(usm), data)
}

// TestUnexpectedEncryptedAnswer: an answer marked as encrypted is opened only
// for a user with a privacy key, and only after its digest was right.
func TestUnexpectedEncryptedAnswer(t *testing.T) {
	for name, v := range map[string]V3{"noAuthNoPriv": {User: "u"}, "authNoPriv": {User: "u", AuthProto: AuthSHA, AuthPass: "12345678"},
		"authPriv": {User: "u", AuthProto: AuthSHA, AuthPass: "12345678", PrivProto: PrivAES, PrivPass: "12345678"}} {
		c, err := Dial(udpServer(t, encryptedAnswer), Config{Version: 3, V3: v, Timeout: 500 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Get(context.Background(), MustOID("1.3.6.1.2.1.1.3.0"))
		_ = c.Close()
		if err == nil || !strings.Contains(err.Error(), "unexpected encrypted answer") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestWalkBytes: a table of huge values ends long before its number of rows
// does.
func TestWalkBytes(t *testing.T) {
	root := MustOID("1.3.6.1.2.1.25.3.3.1.2")
	n := uint32(0)
	a := udpServer(t, func(b []byte) []byte {
		ver, comm, p, err := decCommunity(b)
		if err != nil {
			return nil
		}
		n++
		vb := tlv(tagSequence, encOID(root.Append(n)), encOctets(make([]byte, 60000)))
		return tlv(tagSequence, encInt(tagInteger, ver), encOctets(comm), tlv(pduResponse, encInt(tagInteger, int64(p.reqID)), encInt(tagInteger, 0), encInt(tagInteger, 0), tlv(tagSequence, vb)))
	})
	c, err := Dial(a, Config{Version: 2, Community: "x"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	kept := 0
	err = c.Walk(context.Background(), root, func(Variable) error {
		if kept++; kept > 2000 {
			t.Fatal("no end")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "too large") || kept*60000 > maxWalkBytes || kept < 500 {
		t.Fatalf("%d rows, %v", kept, err)
	}
}

func TestFloatFinite(t *testing.T) {
	for s, ok := range map[string]bool{"21.5": true, "nan": false, "NaN": false, "inf": false, "-Infinity": false, "x": false} {
		if _, got := (Variable{Kind: KindOctetString, Bytes: []byte(s)}).Float(); got != ok {
			t.Errorf("%q: %v", s, got)
		}
	}
}
