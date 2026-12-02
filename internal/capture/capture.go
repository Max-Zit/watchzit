// Package capture reads network captures (pcap and pcapng files, as
// Wireshark, tcpdump and dumpcap write them) for what they tell about the
// network around the capture point: the LLDP or CDP neighbour (the switch
// and port the capture was taken on), hosts with their IP and MAC
// addresses and names (ARP, DHCP, mDNS, NetBIOS), the spanning tree root
// bridges and the likely gateway. It is a small parser of its own: the
// file comes from a user and is untrusted, so every length is checked and
// what is kept is bounded.
package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Limits bound what a capture may make the parser keep.
const (
	MaxHosts   = 20000
	maxFrame   = 262144 // a larger record is a broken file
	maxBlock   = 16 << 20
	maxNbrs    = 1000
	maxRoots   = 4096
	maxSources = 6
)

// Finding is what a capture tells.
type Finding struct {
	Packets    int
	First      time.Time
	Last       time.Time
	Neighbours []Neighbour
	Hosts      []Host
	Roots      []STPRoot
	Gateway    string // IP address
	Truncated  bool   // more hosts than kept
	Format     string // pcap or pcapng
}

// Neighbour is a device that announced itself with LLDP or CDP: the switch
// (and port) the capture was taken on, or another device on the segment.
type Neighbour struct {
	Via      string `json:"via"` // LLDP or CDP
	Name     string `json:"name"`
	Port     string `json:"port,omitempty"`
	PortDesc string `json:"port_desc,omitempty"`
	Address  string `json:"address,omitempty"` // management address
	Platform string `json:"platform,omitempty"`
	MAC      string `json:"mac,omitempty"`     // the frame's source
	Chassis  string `json:"chassis,omitempty"` // LLDP chassis ID when it is a MAC address (the bridge address)
	VLAN     int    `json:"vlan,omitempty"`
	Caps     string `json:"caps,omitempty"` // router, switch, phone …
}

// Host is a machine seen on the segment.
type Host struct {
	MAC     string   `json:"mac"`
	IPs     []string `json:"ips,omitempty"`
	Name    string   `json:"name,omitempty"`
	Vendor  string   `json:"vendor,omitempty"`
	VLAN    int      `json:"vlan,omitempty"`
	Sources []string `json:"sources,omitempty"` // ARP, DHCP, mDNS, NetBIOS, LLDP, CDP
}

// STPRoot is a spanning tree root bridge the BPDUs name.
type STPRoot struct {
	VLAN     int    `json:"vlan"` // 0: the single tree
	Root     string `json:"root"` // priority/MAC
	Bridge   string `json:"bridge"`
	Protocol string `json:"protocol"`
}

// ErrFormat means the file is not a capture the parser knows.
var ErrFormat = errors.New("not a pcap or pcapng capture (save it in Wireshark as pcap or pcapng)")

// Read parses a capture from r.
func Read(r io.Reader) (*Finding, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, ErrFormat
	}
	st := newState()
	switch binary.LittleEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		st.f.Format = "pcap"
		err = readPcap(br, st)
	case 0x0a0d0d0a:
		st.f.Format = "pcapng"
		err = readPcapNG(br, st)
	default:
		return nil, ErrFormat
	}
	if err != nil && st.f.Packets == 0 {
		return nil, err
	}
	// a capture cut off at the end (the copy stopped) keeps what was read
	return st.finish(), nil
}

// ---- pcap

func readPcap(r io.Reader, st *state) error {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return ErrFormat
	}
	var bo binary.ByteOrder = binary.LittleEndian
	m := binary.LittleEndian.Uint32(hdr[:4])
	if m == 0xd4c3b2a1 || m == 0x4d3cb2a1 {
		bo = binary.BigEndian
	}
	nano := m == 0xa1b23c4d || m == 0x4d3cb2a1
	link := bo.Uint32(hdr[20:24]) & 0x0fffffff
	var rec [16]byte
	buf := make([]byte, 0, 2048)
	for {
		if _, err := io.ReadFull(r, rec[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return errors.New("the capture ends in the middle of a packet")
		}
		n := bo.Uint32(rec[8:12])
		if n > maxFrame {
			return errors.New("the capture is damaged (a packet longer than 256 KiB)")
		}
		if cap(buf) < int(n) {
			buf = make([]byte, n)
		}
		buf = buf[:n]
		if _, err := io.ReadFull(r, buf); err != nil {
			return errors.New("the capture ends in the middle of a packet")
		}
		sub := int64(bo.Uint32(rec[4:8]))
		if !nano {
			sub *= 1000
		}
		st.packet(link, time.Unix(int64(bo.Uint32(rec[:4])), sub), buf)
	}
}

// ---- pcapng

func readPcapNG(r io.Reader, st *state) error {
	var bo binary.ByteOrder = binary.LittleEndian
	type iface struct {
		link uint32
		res  float64 // seconds per tick
	}
	var ifaces []iface
	var head [8]byte
	first := true
	for {
		if _, err := io.ReadFull(r, head[:]); err != nil {
			if errors.Is(err, io.EOF) && !first {
				return nil
			}
			if first {
				return ErrFormat
			}
			return errors.New("the capture ends in the middle of a block")
		}
		typ := binary.LittleEndian.Uint32(head[:4])
		if typ == 0x0a0d0d0a { // section header: its byte order rules the section
			var bom [4]byte
			if _, err := io.ReadFull(r, bom[:]); err != nil {
				return ErrFormat
			}
			switch binary.LittleEndian.Uint32(bom[:]) {
			case 0x1a2b3c4d:
				bo = binary.LittleEndian
			case 0x4d3c2b1a:
				bo = binary.BigEndian
			default:
				return ErrFormat
			}
			ifaces = ifaces[:0]
			n := bo.Uint32(head[4:8])
			if n < 28 || n%4 != 0 || n > maxBlock {
				return ErrFormat
			}
			if _, err := io.CopyN(io.Discard, r, int64(n)-12); err != nil {
				return errors.New("the capture ends in the middle of a block")
			}
			first = false
			continue
		}
		if first {
			return ErrFormat
		}
		typ = bo.Uint32(head[:4])
		n := bo.Uint32(head[4:8])
		if n < 12 || n%4 != 0 || n > maxBlock {
			return errors.New("the capture is damaged (a block with a wrong length)")
		}
		body := make([]byte, n-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return errors.New("the capture ends in the middle of a block")
		}
		body = body[:len(body)-4] // the trailing length
		switch typ {
		case 1: // interface description
			if len(body) < 8 {
				continue
			}
			ifc := iface{link: uint32(bo.Uint16(body[:2])), res: 1e-6}
			for opts := body[8:]; len(opts) >= 4; {
				code, l := bo.Uint16(opts[:2]), int(bo.Uint16(opts[2:4]))
				if code == 0 || 4+l > len(opts) {
					break
				}
				if code == 9 && l >= 1 { // if_tsresol
					v := opts[4]
					if v&0x80 == 0 {
						ifc.res = pow(10, -int(v&0x7f))
					} else {
						ifc.res = pow(2, -int(v&0x7f))
					}
				}
				opts = opts[4+(l+3)&^3:]
			}
			if len(ifaces) < 256 {
				ifaces = append(ifaces, ifc)
			}
		case 6: // enhanced packet
			if len(body) < 20 {
				continue
			}
			id := bo.Uint32(body[:4])
			capLen := bo.Uint32(body[12:16])
			if int(id) >= len(ifaces) || int64(capLen) > int64(len(body)-20) {
				continue
			}
			ts := uint64(bo.Uint32(body[4:8]))<<32 | uint64(bo.Uint32(body[8:12]))
			ifc := ifaces[id]
			st.packet(ifc.link, tsTime(ts, ifc.res), body[20:20+capLen])
		case 3: // simple packet (interface 0)
			if len(body) < 4 || len(ifaces) == 0 {
				continue
			}
			l := min(int(bo.Uint32(body[:4])), len(body)-4)
			st.packet(ifaces[0].link, time.Time{}, body[4:4+l])
		}
	}
}

func pow(b float64, e int) float64 {
	r := 1.0
	for ; e < 0; e++ {
		r /= b
	}
	return r
}

func tsTime(ticks uint64, res float64) time.Time {
	if res <= 0 || res > 1 {
		return time.Time{}
	}
	sec := float64(ticks) * res
	if sec > 1e11 {
		return time.Time{}
	}
	s := int64(sec)
	return time.Unix(s, int64((sec-float64(s))*1e9))
}

// ---- what is collected

type state struct {
	f        Finding
	hosts    map[string]*Host
	nbrs     map[string]*Neighbour
	roots    map[string]*STPRoot
	arpAsked map[string]map[string]bool // target IP → who asked
	routers  map[string]int             // DHCP router option
	// forwarded: per source MAC the IPv4 source addresses its frames carry;
	// a router forwards packets of many addresses with its own MAC
	forwarded map[string]map[netip.Addr]bool
}

func newState() *state {
	return &state{hosts: map[string]*Host{}, nbrs: map[string]*Neighbour{}, roots: map[string]*STPRoot{},
		arpAsked: map[string]map[string]bool{}, routers: map[string]int{}, forwarded: map[string]map[netip.Addr]bool{}}
}

func (st *state) host(mac net.HardwareAddr) *Host {
	if len(mac) != 6 || mac[0]&1 == 1 || isZero(mac) {
		return nil // multicast, broadcast or empty
	}
	k := mac.String()
	h := st.hosts[k]
	if h == nil {
		if len(st.hosts) >= MaxHosts {
			st.f.Truncated = true
			return nil
		}
		h = &Host{MAC: k, Vendor: Vendor(k)}
		st.hosts[k] = h
	}
	return h
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func (h *Host) addIP(ip netip.Addr) {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || (ip.Is4() && ip.As4()[0] == 255) {
		return
	}
	s := ip.String()
	for _, x := range h.IPs {
		if x == s {
			return
		}
	}
	if len(h.IPs) < 8 {
		h.IPs = append(h.IPs, s)
	}
}

func (h *Host) addSource(s string) {
	for _, x := range h.Sources {
		if x == s {
			return
		}
	}
	if len(h.Sources) < maxSources {
		h.Sources = append(h.Sources, s)
	}
}

func (h *Host) setName(n string, prio bool) {
	n = cleanName(n)
	if n != "" && (h.Name == "" || prio) {
		h.Name = n
	}
}

// cleanName keeps a printable name of at most 100 characters.
func cleanName(s string) string {
	s = strings.TrimSpace(strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(s, "."), ".local"), "\x00"))
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '�' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 100 {
			break
		}
	}
	return b.String()
}

func (st *state) packet(link uint32, ts time.Time, b []byte) {
	st.f.Packets++
	if !ts.IsZero() {
		if st.f.First.IsZero() || ts.Before(st.f.First) {
			st.f.First = ts
		}
		if ts.After(st.f.Last) {
			st.f.Last = ts
		}
	}
	switch link {
	case 1: // Ethernet
		if len(b) < 14 {
			return
		}
		st.ether(net.HardwareAddr(b[6:12]), binary.BigEndian.Uint16(b[12:14]), b[14:], 0)
	case 113: // Linux cooked capture (tcpdump -i any)
		if len(b) < 16 {
			return
		}
		var src net.HardwareAddr
		if binary.BigEndian.Uint16(b[4:6]) == 6 {
			src = net.HardwareAddr(b[6:12])
		}
		st.ether(src, binary.BigEndian.Uint16(b[14:16]), b[16:], 0)
	case 276: // Linux cooked capture v2
		if len(b) < 20 {
			return
		}
		var src net.HardwareAddr
		if b[11] == 6 {
			src = net.HardwareAddr(b[12:18])
		}
		st.ether(src, binary.BigEndian.Uint16(b[0:2]), b[20:], 0)
	}
}

// ether handles a frame after the addresses: an EtherType (with VLAN tags)
// or an 802.3 length with LLC.
func (st *state) ether(src net.HardwareAddr, typ uint16, p []byte, vlan int) {
	for tags := 0; (typ == 0x8100 || typ == 0x88a8 || typ == 0x9100) && tags < 3; tags++ {
		if len(p) < 4 {
			return
		}
		vlan = int(binary.BigEndian.Uint16(p[:2]) & 0x0fff)
		typ = binary.BigEndian.Uint16(p[2:4])
		p = p[4:]
	}
	switch {
	case typ == 0x88cc:
		st.lldp(src, p, vlan)
	case typ == 0x0806:
		st.arp(p, vlan)
	case typ == 0x0800:
		st.ipv4(src, p, vlan)
	case typ <= 1500 || typ == 0x0004: // 802.3 length (or LLC in a cooked capture)
		if typ <= 1500 && int(typ) < len(p) {
			p = p[:typ]
		}
		st.llc(src, p, vlan)
	}
}

func (st *state) llc(src net.HardwareAddr, p []byte, vlan int) {
	if len(p) < 3 {
		return
	}
	switch {
	case p[0] == 0x42 && p[1] == 0x42: // spanning tree
		st.bpdu(p[3:], vlan, false)
	case p[0] == 0xaa && p[1] == 0xaa && p[2] == 0x03 && len(p) >= 8:
		oui, pid := p[3:6], binary.BigEndian.Uint16(p[6:8])
		if oui[0] == 0 && oui[1] == 0 && oui[2] == 0x0c {
			switch pid {
			case 0x2000:
				st.cdp(src, p[8:], vlan)
			case 0x010b:
				st.bpdu(p[8:], vlan, true)
			}
		}
	}
}

// ---- spanning tree

func bridgeID(b []byte) string {
	return fmt.Sprintf("%d/%s", int(b[0])<<8|int(b[1]), net.HardwareAddr(b[2:8]))
}

func (st *state) bpdu(p []byte, vlan int, pvst bool) {
	if len(p) < 35 || p[0] != 0 || p[1] != 0 {
		return
	}
	ver, typ := p[2], p[3]
	if typ != 0x00 && typ != 0x02 {
		return // TCN and others name no root
	}
	proto := map[byte]string{0: "STP", 2: "RSTP", 3: "MSTP"}[ver]
	if proto == "" {
		return
	}
	if pvst {
		proto = map[bool]string{true: "Rapid PVST+", false: "PVST+"}[ver >= 2]
		// the originating VLAN follows the BPDU as a TLV (type 0, length 2)
		off := 35
		if ver >= 2 {
			off = 36 // after the version 1 length
		}
		if len(p) >= off+6 && binary.BigEndian.Uint16(p[off:off+2]) == 0 && binary.BigEndian.Uint16(p[off+2:off+4]) == 2 {
			vlan = int(binary.BigEndian.Uint16(p[off+4:off+6]) & 0x0fff)
		}
	} else {
		vlan = 0
	}
	key := fmt.Sprint(vlan)
	r := st.roots[key]
	if r == nil {
		if len(st.roots) >= maxRoots {
			return
		}
		r = &STPRoot{VLAN: vlan}
		st.roots[key] = r
	}
	r.Root, r.Bridge, r.Protocol = bridgeID(p[5:13]), bridgeID(p[17:25]), proto
}

// ---- LLDP and CDP

var lldpCaps = []string{"other", "repeater", "bridge", "access point", "router", "phone", "DOCSIS", "station", "C-VLAN", "S-VLAN", "TPMR"}

func (st *state) lldp(src net.HardwareAddr, p []byte, vlan int) {
	n := Neighbour{Via: "LLDP", VLAN: vlan}
	if len(src) == 6 {
		n.MAC = src.String()
	}
	var chassis string
	for len(p) >= 2 {
		h := binary.BigEndian.Uint16(p[:2])
		typ, l := int(h>>9), int(h&0x1ff)
		if typ == 0 || 2+l > len(p) {
			break
		}
		v := p[2 : 2+l]
		p = p[2+l:]
		switch typ {
		case 1:
			if len(v) > 1 {
				chassis = idText(v[0], v[1:], 4)
				if v[0] == 4 && len(v) == 7 {
					n.Chassis = net.HardwareAddr(v[1:]).String()
				}
			}
		case 2:
			if len(v) > 1 {
				n.Port = idText(v[0], v[1:], 3)
			}
		case 4:
			n.PortDesc = cleanName(string(v))
		case 5:
			n.Name = cleanName(string(v))
		case 6:
			n.Platform = cleanName(firstLine(string(v)))
		case 7:
			if len(v) >= 4 {
				n.Caps = capsText(binary.BigEndian.Uint16(v[2:4]), lldpCaps)
			}
		case 8:
			if len(v) >= 2 && int(v[0]) >= 2 && 1+int(v[0]) <= len(v) {
				if ip, ok := netip.AddrFromSlice(v[2 : 1+int(v[0])]); ok && n.Address == "" {
					n.Address = ip.Unmap().String()
				}
			}
		case 127:
			if len(v) >= 6 && v[0] == 0x00 && v[1] == 0x80 && v[2] == 0xc2 && v[3] == 1 { // 802.1 port VLAN ID
				if id := int(binary.BigEndian.Uint16(v[4:6])); id > 0 && id < 4095 {
					n.VLAN = id
				}
			}
		}
	}
	named := n.Name != ""
	if !named {
		n.Name = chassis // a shutdown or minimal LLDPDU names only its chassis
	}
	st.neighbour(n, named)
}

// idText writes an LLDP chassis or port ID: MAC addresses and network
// addresses as such, names as text.
func idText(sub byte, v []byte, macSub byte) string {
	switch {
	case sub == macSub && len(v) == 6:
		return net.HardwareAddr(v).String()
	case sub == 5 && len(v) >= 5 && v[0] == 1:
		if ip, ok := netip.AddrFromSlice(v[1:5]); ok {
			return ip.String()
		}
	}
	return cleanName(string(v))
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func capsText(bits uint16, names []string) string {
	var out []string
	for i, n := range names {
		if bits&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}

var cdpCaps = []string{"router", "bridge", "source-route bridge", "switch", "host", "IGMP", "repeater", "phone", "remote", "CVTA", "two-port MAC relay"}

func (st *state) cdp(src net.HardwareAddr, p []byte, vlan int) {
	if len(p) < 4 {
		return
	}
	n := Neighbour{Via: "CDP", VLAN: vlan}
	if len(src) == 6 {
		n.MAC = src.String()
	}
	p = p[4:]
	for len(p) >= 4 {
		typ, l := binary.BigEndian.Uint16(p[:2]), int(binary.BigEndian.Uint16(p[2:4]))
		if l < 4 || l > len(p) {
			break
		}
		v := p[4:l]
		p = p[l:]
		switch typ {
		case 0x0001:
			n.Name = cleanName(string(v))
		case 0x0002, 0x0016:
			if a := cdpAddress(v); a != "" && (n.Address == "" || typ == 0x0016) {
				n.Address = a
			}
		case 0x0003:
			n.Port = cleanName(string(v))
		case 0x0004:
			if len(v) == 4 {
				n.Caps = capsText(uint16(binary.BigEndian.Uint32(v)), cdpCaps) // #nosec G115 -- the low bits name the capabilities
			}
		case 0x0006:
			n.Platform = cleanName(string(v))
		case 0x000a:
			if len(v) == 2 {
				n.VLAN = int(binary.BigEndian.Uint16(v) & 0x0fff)
			}
		}
	}
	st.neighbour(n, n.Name != "")
}

// cdpAddress reads the first IPv4 address of a CDP address list.
func cdpAddress(v []byte) string {
	if len(v) < 4 {
		return ""
	}
	count := binary.BigEndian.Uint32(v[:4])
	v = v[4:]
	for i := uint32(0); i < count && i < 16 && len(v) >= 2; i++ {
		pl := int(v[1])
		if 2+pl+2 > len(v) {
			return ""
		}
		ptype, proto := v[0], v[2:2+pl]
		al := int(binary.BigEndian.Uint16(v[2+pl : 4+pl]))
		if 4+pl+al > len(v) {
			return ""
		}
		addr := v[4+pl : 4+pl+al]
		v = v[4+pl+al:]
		if ptype == 1 && len(proto) == 1 && proto[0] == 0xcc && al == 4 {
			ip, _ := netip.AddrFromSlice(addr)
			return ip.String()
		}
	}
	return ""
}

func (st *state) neighbour(n Neighbour, named bool) {
	if n.Name == "" && n.MAC == "" {
		return
	}
	key := n.Via + "|" + n.Name + "|" + n.Port + "|" + n.MAC
	if old := st.nbrs[key]; old != nil {
		*old = n
		return
	}
	if len(st.nbrs) < maxNbrs {
		st.nbrs[key] = &n
	}
	if h := st.host(macOf(n.MAC)); h != nil {
		h.setName(n.Name, named)
		h.addSource(n.Via)
		if ip, err := netip.ParseAddr(n.Address); err == nil {
			h.addIP(ip)
		}
	}
}

func macOf(s string) net.HardwareAddr {
	m, _ := net.ParseMAC(s)
	return m
}

// ---- ARP

func (st *state) arp(p []byte, vlan int) {
	if len(p) < 28 || binary.BigEndian.Uint16(p[:2]) != 1 || binary.BigEndian.Uint16(p[2:4]) != 0x0800 || p[4] != 6 || p[5] != 4 {
		return
	}
	op := binary.BigEndian.Uint16(p[6:8])
	sha := net.HardwareAddr(p[8:14])
	spa, _ := netip.AddrFromSlice(p[14:18])
	tpa, _ := netip.AddrFromSlice(p[24:28])
	if h := st.host(sha); h != nil && !spa.IsUnspecified() {
		h.addIP(spa)
		h.addSource("ARP")
		if vlan > 0 {
			h.VLAN = vlan
		}
	}
	if op == 1 && tpa != spa && !spa.IsUnspecified() {
		t := tpa.String()
		if st.arpAsked[t] == nil {
			if len(st.arpAsked) >= MaxHosts {
				return
			}
			st.arpAsked[t] = map[string]bool{}
		}
		if len(st.arpAsked[t]) < 64 {
			st.arpAsked[t][spa.String()] = true
		}
	}
}

// ---- IPv4: DHCP, mDNS, NetBIOS

func (st *state) ipv4(src net.HardwareAddr, p []byte, vlan int) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:4]))
	if ihl < 20 || total < ihl || total > len(p) {
		if total > len(p) && ihl >= 20 && ihl <= len(p) {
			total = len(p) // cut by the snap length
		} else {
			return
		}
	}
	sip, _ := netip.AddrFromSlice(p[12:16])
	if len(src) == 6 && src[0]&1 == 0 && sip.IsValid() && !sip.IsUnspecified() {
		k := src.String()
		if st.forwarded[k] == nil && len(st.forwarded) < MaxHosts {
			st.forwarded[k] = map[netip.Addr]bool{}
		}
		if m := st.forwarded[k]; m != nil && len(m) < 64 {
			m[sip] = true
		}
	}
	if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 || p[9] != 17 {
		return // a later fragment, or not UDP
	}
	u := p[ihl:total]
	if len(u) < 8 {
		return
	}
	sport, dport := binary.BigEndian.Uint16(u[:2]), binary.BigEndian.Uint16(u[2:4])
	payload := u[8:]
	h := st.host(src)
	switch {
	case (sport == 67 || sport == 68) && (dport == 67 || dport == 68):
		st.dhcp(payload, vlan)
	case sport == 5353 || dport == 5353:
		if h != nil {
			st.mdns(h, sip, payload)
		}
	case sport == 137 || dport == 137:
		if h != nil {
			st.nbns(h, sip, payload)
		}
	}
}

func (st *state) dhcp(p []byte, vlan int) {
	if len(p) < 240 || p[1] != 1 || p[2] != 6 || binary.BigEndian.Uint32(p[236:240]) != 0x63825363 {
		return
	}
	h := st.host(net.HardwareAddr(p[28:34]))
	if h == nil {
		return
	}
	h.addSource("DHCP")
	if vlan > 0 {
		h.VLAN = vlan
	}
	var msgType byte
	var name, vendor string
	var router netip.Addr
	requested := netip.Addr{}
	for o := p[240:]; len(o) >= 1; {
		code := o[0]
		if code == 255 {
			break
		}
		if code == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || 2+int(o[1]) > len(o) {
			break
		}
		v := o[2 : 2+int(o[1])]
		o = o[2+int(o[1]):]
		switch code {
		case 53:
			if len(v) == 1 {
				msgType = v[0]
			}
		case 12:
			name = string(v)
		case 81:
			if len(v) > 3 && name == "" && v[0]&0x04 == 0 { // ASCII form
				name = string(v[3:])
			}
		case 60:
			vendor = cleanName(string(v))
		case 3:
			if len(v) >= 4 {
				router, _ = netip.AddrFromSlice(v[:4])
			}
		case 50:
			if len(v) == 4 {
				requested, _ = netip.AddrFromSlice(v)
			}
		}
	}
	switch msgType {
	case 1, 3, 8: // discover, request, inform: the client says its name
		h.setName(name, false)
		if vendor != "" && h.Vendor == "" {
			h.Vendor = vendor
		}
		if ci, _ := netip.AddrFromSlice(p[12:16]); ci.IsValid() && !ci.IsUnspecified() {
			h.addIP(ci)
		}
		_ = requested // a wish, not an address the client has
	case 5: // ack: the address the client got
		if yi, _ := netip.AddrFromSlice(p[16:20]); yi.IsValid() {
			h.addIP(yi)
		}
		if router.IsValid() && len(st.routers) < 64 {
			st.routers[router.String()]++
		}
	}
}

// ---- finish

func (st *state) finish() *Finding {
	f := &st.f
	named := map[string]bool{} // source MACs that announced a system name
	for _, n := range st.nbrs {
		if _, err := net.ParseMAC(n.Name); err != nil {
			named[n.MAC] = true
		}
	}
	for _, n := range st.nbrs {
		if _, err := net.ParseMAC(n.Name); err == nil && named[n.MAC] {
			continue // a shutdown or minimal LLDPDU of a device seen with its name
		}
		f.Neighbours = append(f.Neighbours, *n)
	}
	sort.Slice(f.Neighbours, func(i, j int) bool {
		a, b := f.Neighbours[i], f.Neighbours[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Port < b.Port
	})
	for _, h := range st.hosts {
		if len(h.IPs) == 0 && h.Name == "" {
			continue // a MAC that said nothing about itself
		}
		f.Hosts = append(f.Hosts, *h)
	}
	sort.Slice(f.Hosts, func(i, j int) bool { return hostLess(f.Hosts[i], f.Hosts[j]) })
	for _, r := range st.roots {
		f.Roots = append(f.Roots, *r)
	}
	sort.Slice(f.Roots, func(i, j int) bool { return f.Roots[i].VLAN < f.Roots[j].VLAN })
	// the gateway: what DHCP names, else the host whose frames carry packets
	// of many other addresses (it forwards them), else the address most
	// hosts ask for (that one fails on a capture taken on a server that
	// many hosts talk to, such as the monitoring server itself)
	best := 0
	for ip, n := range st.routers {
		if n > best || (n == best && ip < f.Gateway) {
			f.Gateway, best = ip, n
		}
	}
	if f.Gateway == "" {
		for mac, ips := range st.forwarded {
			h := st.hosts[mac]
			if h == nil || len(h.IPs) == 0 {
				continue
			}
			own := map[string]bool{}
			for _, ip := range h.IPs {
				own[ip] = true
			}
			n := 0
			for ip := range ips {
				if !own[ip.String()] {
					n++
				}
			}
			if n >= 3 && (n > best || (n == best && h.IPs[0] < f.Gateway)) {
				f.Gateway, best = h.IPs[0], n
			}
		}
		best = 0
	}
	if f.Gateway == "" {
		for ip, who := range st.arpAsked {
			if len(who) >= 3 && (len(who) > best || (len(who) == best && ip < f.Gateway)) {
				f.Gateway, best = ip, len(who)
			}
		}
	}
	return f
}

func hostLess(a, b Host) bool {
	if len(a.IPs) == 0 || len(b.IPs) == 0 {
		if len(a.IPs) != len(b.IPs) {
			return len(a.IPs) > 0
		}
		return a.MAC < b.MAC
	}
	x, _ := netip.ParseAddr(a.IPs[0])
	y, _ := netip.ParseAddr(b.IPs[0])
	return x.Less(y)
}
