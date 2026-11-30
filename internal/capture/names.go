package capture

import (
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// mdns takes the name a host announces for its own address (multicast DNS,
// RFC 6762: Apple devices, printers, Linux with Avahi, Windows 10+).
func (st *state) mdns(h *Host, src netip.Addr, p []byte) {
	var m dnsmessage.Message
	if err := m.Unpack(p); err != nil || !m.Header.Response {
		return
	}
	for _, rr := range append(m.Answers, m.Additionals...) {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok && netip.AddrFrom4(a.A) == src {
			h.setName(rr.Header.Name.String(), false)
			h.addSource("mDNS")
			return
		}
	}
}

// nbns takes the NetBIOS name a Windows machine registers or announces
// (NetBIOS name service, RFC 1002): only workstation and server names.
func (st *state) nbns(h *Host, src netip.Addr, p []byte) {
	if len(p) < 12 {
		return
	}
	op := (p[2] >> 3) & 0x0f
	response := p[2]&0x80 != 0
	if op != 5 && op != 8 && op != 9 && !(op == 0 && response) {
		return // only registrations, refreshes and answers name a machine
	}
	var m dnsmessage.Message
	if err := m.Unpack(p); err != nil {
		return
	}
	for _, rr := range append(m.Answers, m.Additionals...) {
		if rr.Header.Type != 0x20 { // NB
			continue
		}
		u, ok := rr.Body.(*dnsmessage.UnknownResource)
		if !ok || len(u.Data) < 6 {
			continue
		}
		ip, _ := netip.AddrFromSlice(u.Data[2:6])
		name, suffix, ok := netbiosName(rr.Header.Name.String())
		if !ok || (suffix != 0x00 && suffix != 0x20) || name == "" || strings.HasPrefix(name, "\x01") {
			continue
		}
		if ip == src || op != 0 {
			h.setName(name, false)
			h.addSource("NetBIOS")
			return
		}
	}
}

// netbiosName decodes a first-level encoded NetBIOS name (32 letters A–P).
func netbiosName(s string) (string, byte, bool) {
	label, _, _ := strings.Cut(s, ".")
	if len(label) != 32 {
		return "", 0, false
	}
	b := make([]byte, 16)
	for i := range 16 {
		hi, lo := label[2*i]-'A', label[2*i+1]-'A'
		if hi > 15 || lo > 15 {
			return "", 0, false
		}
		b[i] = hi<<4 | lo
	}
	return cleanName(strings.TrimRight(string(b[:15]), " ")), b[15], true
}

// ouis are a few manufacturers whose address blocks are common in
// networks; most hosts are named by DHCP, LLDP or CDP instead.
var ouis = map[string]string{
	"00:00:0c": "Cisco",
	"00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware",
	"00:15:5d": "Microsoft Hyper-V", "08:00:27": "VirtualBox", "52:54:00": "QEMU / KVM", "00:16:3e": "Xen", "00:1c:42": "Parallels",
	"b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
	"00:0c:42": "MikroTik", "4c:5e:0c": "MikroTik", "6c:3b:6b": "MikroTik", "48:8f:5a": "MikroTik", "2c:c8:1b": "MikroTik",
	"d4:ca:6d": "MikroTik", "e4:8d:8c": "MikroTik", "b8:69:f4": "MikroTik", "74:4d:28": "MikroTik", "cc:2d:e0": "MikroTik", "64:d1:54": "MikroTik", "dc:2c:6e": "MikroTik",
	"00:09:0f": "Fortinet", "90:6c:ac": "Fortinet", "70:4c:a5": "Fortinet", "08:5b:0e": "Fortinet", "e8:1c:ba": "Fortinet",
	"00:11:32": "Synology", "00:08:9b": "QNAP", "24:5e:be": "QNAP",
	"00:1b:17": "Palo Alto Networks", "00:86:9c": "Palo Alto Networks", "b4:0c:25": "Palo Alto Networks",
	"24:a4:3c": "Ubiquiti", "00:27:22": "Ubiquiti", "80:2a:a8": "Ubiquiti", "f0:9f:c2": "Ubiquiti", "78:8a:20": "Ubiquiti", "74:83:c2": "Ubiquiti",
	"fc:ec:da": "Ubiquiti", "18:e8:29": "Ubiquiti", "68:d7:9a": "Ubiquiti", "e0:63:da": "Ubiquiti", "44:d9:e7": "Ubiquiti",
	"00:1a:1e": "Aruba", "00:0b:86": "Aruba", "24:de:c6": "Aruba", "6c:f3:7f": "Aruba", "94:b4:0f": "Aruba",
	"00:1c:73": "Arista", "28:99:3a": "Arista", "44:4c:a8": "Arista",
	"00:04:96": "Extreme Networks", "00:c0:b7": "APC", "00:0d:b9": "PC Engines", "00:17:88": "Philips Hue",
}

// Vendor names the maker of a MAC address when it is in the short list;
// a locally administered address says it is random or virtual.
func Vendor(mac string) string {
	mac = strings.ToLower(mac)
	if len(mac) < 8 {
		return ""
	}
	if v := ouis[mac[:8]]; v != "" {
		return v
	}
	if strings.HasPrefix(mac, "02:42:") {
		return "Docker container"
	}
	if b := mac[1]; b == '2' || b == '6' || b == 'a' || b == 'e' {
		return "random or virtual address"
	}
	return ""
}
