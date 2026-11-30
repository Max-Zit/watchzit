package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// SampleCapture is a small capture built by hand for tests of the console:
// LLDP and CDP neighbours, spanning tree, ARP, DHCP, mDNS and NetBIOS.
func SampleCapture(pcapng bool) []byte {
	if pcapng {
		return pcapngFile(frames())
	}
	return pcapFile(frames())
}

// frames built by hand: the kinds of packets a capture on an access port
// of a switch holds

func mac(s string) []byte { m, _ := net.ParseMAC(s); return m }

func eth(dst, src string, typ uint16, payload []byte) []byte {
	b := append(append(mac(dst), mac(src)...), byte(typ>>8), byte(typ)) // #nosec G115 -- small values of a test capture
	return append(b, payload...)
}

func tagged(dst, src string, vlan int, typ uint16, payload []byte) []byte {
	b := append(append(mac(dst), mac(src)...), 0x81, 0x00, byte(vlan>>8), byte(vlan), byte(typ>>8), byte(typ)) // #nosec G115 -- small values of a test capture
	return append(b, payload...)
}

func tlv(typ int, v []byte) []byte {
	h := uint16(typ<<9 | len(v))                       // #nosec G115 -- small values of a test capture
	return append([]byte{byte(h >> 8), byte(h)}, v...) // #nosec G115 -- small values of a test capture
}

func lldpFrame() []byte {
	var p []byte
	p = append(p, tlv(1, append([]byte{4}, mac("00:11:22:33:44:55")...))...)
	p = append(p, tlv(2, append([]byte{5}, "Gi1/0/12"...))...)
	p = append(p, tlv(3, []byte{0, 120})...)
	p = append(p, tlv(4, []byte("GigabitEthernet1/0/12"))...)
	p = append(p, tlv(5, []byte("core-sw1"))...)
	p = append(p, tlv(6, []byte("Cisco IOS Software, C9300\nmore"))...)
	p = append(p, tlv(7, []byte{0, 0x14, 0, 0x14})...)
	p = append(p, tlv(8, []byte{5, 1, 10, 0, 0, 2, 2, 0, 0, 0, 1, 0})...)
	p = append(p, tlv(127, []byte{0x00, 0x80, 0xc2, 1, 0, 20})...)
	p = append(p, tlv(0, nil)...)
	return eth("01:80:c2:00:00:0e", "00:11:22:33:44:8c", 0x88cc, p)
}

func cdpFrame() []byte {
	t := func(typ uint16, v []byte) []byte {
		l := uint16(len(v) + 4)                                                       // #nosec G115 -- small values of a test capture
		return append([]byte{byte(typ >> 8), byte(typ), byte(l >> 8), byte(l)}, v...) // #nosec G115 -- small values of a test capture
	}
	addr := []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10, 0, 0, 3}
	p := []byte{2, 180, 0, 0}
	p = append(p, t(1, []byte("dist-sw2.example"))...)
	p = append(p, t(2, addr)...)
	p = append(p, t(3, []byte("TenGigabitEthernet1/1/1"))...)
	p = append(p, t(4, []byte{0, 0, 0, 0x28})...)
	p = append(p, t(6, []byte("cisco WS-C3850"))...)
	p = append(p, t(10, []byte{0, 30})...)
	llc := append([]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}, p...)
	l := len(llc)
	return eth("01:00:0c:cc:cc:cc", "00:aa:bb:cc:dd:01", uint16(l), llc) // #nosec G115 -- small values of a test capture
}

func bpdu(pvstVLAN int) []byte {
	b := []byte{0, 0, 2, 0x02, 0x3c}
	b = append(b, 0x10, 0x00)
	b = append(b, mac("00:11:22:33:44:55")...)
	b = append(b, 0, 0, 0, 4)
	b = append(b, 0x80, 0x00)
	b = append(b, mac("00:11:22:33:44:8c")...)
	b = append(b, 0x80, 0x0c, 0, 0, 0x14, 0, 0x02, 0, 0x0f, 0, 0) // port, ages, version 1 length
	if pvstVLAN == 0 {
		llc := append([]byte{0x42, 0x42, 0x03}, b...)
		return eth("01:80:c2:00:00:00", "00:11:22:33:44:8c", uint16(len(llc)), llc) // #nosec G115 -- small values of a test capture
	}
	b = append(b, 0, 0, 0, 2, byte(pvstVLAN>>8), byte(pvstVLAN)) // #nosec G115 -- small values of a test capture
	llc := append([]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x0b}, b...)
	return eth("01:00:0c:cc:cc:cd", "00:11:22:33:44:8c", uint16(len(llc)), llc) // #nosec G115 -- small values of a test capture
}

func arpFrame(sha, spa, tpa string) []byte {
	p := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	p = append(p, mac(sha)...)
	p = append(p, net.ParseIP(spa).To4()...)
	p = append(p, 0, 0, 0, 0, 0, 0)
	p = append(p, net.ParseIP(tpa).To4()...)
	return eth("ff:ff:ff:ff:ff:ff", sha, 0x0806, p)
}

func udp(src, dst string, sport, dport uint16, payload []byte) []byte {
	u := []byte{byte(sport >> 8), byte(sport), byte(dport >> 8), byte(dport), 0, 0, 0, 0} // #nosec G115 -- small values of a test capture
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))                            // #nosec G115 -- small values of a test capture
	u = append(u, payload...)
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0}
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(u))) // #nosec G115 -- small values of a test capture
	ip = append(ip, net.ParseIP(src).To4()...)
	ip = append(ip, net.ParseIP(dst).To4()...)
	return append(ip, u...)
}

func dhcp(msgType byte, client string, yiaddr string, opts ...[]byte) []byte {
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	if msgType == 5 {
		p[0] = 2
	}
	copy(p[16:20], net.ParseIP(yiaddr).To4())
	copy(p[28:34], mac(client))
	binary.BigEndian.PutUint32(p[236:240], 0x63825363)
	p = append(p, 53, 1, msgType)
	for _, o := range opts {
		p = append(p, o...)
	}
	return append(p, 255)
}

func mdnsAnswer(name string, ip [4]byte) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, Authoritative: true})
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 120}, dnsmessage.AResource{A: ip})
	out, _ := b.Finish()
	return out
}

func nbnsRegistration(name string, ip [4]byte) []byte {
	enc := make([]byte, 0, 32)
	padded := []byte(name + strings.Repeat(" ", 15-len(name)) + "\x00")
	for _, c := range padded {
		enc = append(enc, 'A'+c>>4, 'A'+c&0x0f)
	}
	p := []byte{0x12, 0x34, 0x29, 0x10, 0, 1, 0, 0, 0, 0, 0, 1}
	p = append(p, 32)
	p = append(p, enc...)
	p = append(p, 0, 0, 0x20, 0, 1)
	p = append(p, 0xc0, 0x0c, 0, 0x20, 0, 1, 0, 0, 0x0e, 0x10, 0, 6, 0, 0, ip[0], ip[1], ip[2], ip[3])
	return p
}

func frames() [][]byte {
	return [][]byte{
		lldpFrame(),
		cdpFrame(),
		bpdu(0),
		bpdu(20),
		arpFrame("3c:52:82:00:00:01", "10.0.0.50", "10.0.0.1"),
		arpFrame("3c:52:82:00:00:02", "10.0.0.51", "10.0.0.1"),
		arpFrame("3c:52:82:00:00:03", "10.0.0.52", "10.0.0.1"),
		arpFrame("00:0c:42:aa:bb:cc", "10.0.0.1", "10.0.0.50"),
		eth("ff:ff:ff:ff:ff:ff", "3c:52:82:00:00:01", 0x0800, udp("0.0.0.0", "255.255.255.255", 68, 67,
			dhcp(3, "3c:52:82:00:00:01", "0.0.0.0", []byte{12, 6, 'p', 'c', '-', 'a', 'n', 'a'}, []byte{60, 8, 'M', 'S', 'F', 'T', ' ', '5', '.', '0'}))),
		eth("3c:52:82:00:00:01", "00:0c:42:aa:bb:cc", 0x0800, udp("10.0.0.1", "10.0.0.50", 67, 68,
			dhcp(5, "3c:52:82:00:00:01", "10.0.0.50", []byte{3, 4, 10, 0, 0, 1}))),
		tagged("01:00:5e:00:00:fb", "3c:52:82:00:00:02", 20, 0x0800, udp("10.0.0.51", "224.0.0.251", 5353, 5353, mdnsAnswer("printer-2.local.", [4]byte{10, 0, 0, 51}))),
		eth("ff:ff:ff:ff:ff:ff", "3c:52:82:00:00:03", 0x0800, udp("10.0.0.52", "10.0.0.255", 137, 137, nbnsRegistration("FILESRV", [4]byte{10, 0, 0, 52}))),
	}
}

func pcapFile(fs [][]byte) []byte {
	var b bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], 1)
	b.Write(h)
	for i, f := range fs {
		r := make([]byte, 16)
		binary.LittleEndian.PutUint32(r[0:], uint32(1764500000+i))
		binary.LittleEndian.PutUint32(r[8:], uint32(len(f)))  // #nosec G115 -- small values of a test capture
		binary.LittleEndian.PutUint32(r[12:], uint32(len(f))) // #nosec G115 -- small values of a test capture
		b.Write(r)
		b.Write(f)
	}
	return b.Bytes()
}

func block(typ uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body)) // #nosec G115 -- small values of a test capture
	b := binary.BigEndian.AppendUint32(nil, typ)
	b = binary.BigEndian.AppendUint32(b, n)
	b = append(b, body...)
	return binary.BigEndian.AppendUint32(b, n)
}

// pcapngFile writes a big-endian pcapng with nanosecond time stamps.
func pcapngFile(fs [][]byte) []byte {
	shb := binary.BigEndian.AppendUint32(nil, 0x1a2b3c4d)
	shb = append(shb, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	out := block(0x0a0d0d0a, shb)
	idb := []byte{0, 1, 0, 0, 0, 0, 0xff, 0xff, 0, 9, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0}
	out = append(out, block(1, idb)...)
	for i, f := range fs {
		ts := uint64(1764500000+i) * 1e9
		e := binary.BigEndian.AppendUint32(nil, 0)
		e = binary.BigEndian.AppendUint32(e, uint32(ts>>32))
		e = binary.BigEndian.AppendUint32(e, uint32(ts))     // #nosec G115 -- small values of a test capture
		e = binary.BigEndian.AppendUint32(e, uint32(len(f))) // #nosec G115 -- small values of a test capture
		e = binary.BigEndian.AppendUint32(e, uint32(len(f))) // #nosec G115 -- small values of a test capture
		out = append(out, block(6, append(e, f...))...)
	}
	return out
}
