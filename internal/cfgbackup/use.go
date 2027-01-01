package cfgbackup

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// What a port is used for in a saved MikroTik or Cisco IOS configuration,
// and the gateways: network actions refuse to switch off a port that the
// device needs itself.

// PortUse is what the configuration says about a port.
type PortUse struct {
	LAG    bool           // a member of a link aggregation
	Uplink bool           // the way out: DHCP or PPPoE client, or on the WAN list
	Addrs  []netip.Prefix // addresses on the port or on a VLAN over it
	Over   []string       // the VLAN (macvlan, VRRP) interfaces on the port, also VLAN in VLAN
	// WAN: the port is in a bridge or VLAN with the way out on these
	// interfaces (DHCP or PPPoE client, or on the WAN list)
	WAN []string
}

// Route is a static route: over a gateway address, an interface or both;
// with neither (a blackhole) the way is not known.
type Route struct {
	Dst netip.Prefix
	Via netip.Addr
	If  string
}

// Complete tells whether a configuration was read to its end and is no
// error message.
func Complete(method, text string) bool {
	switch method {
	case MikroTik:
		for l := range strings.Lines(text) {
			if strings.HasPrefix(l, "/") && strings.Contains(l, " ") {
				return true
			}
		}
	case Cisco:
		t := strings.TrimSpace(text)
		return strings.HasSuffix(t, "\nend") && strings.Contains("\n"+t, "\ninterface ")
	case PfSense, OPNsense:
		return strings.HasSuffix(strings.TrimSpace(text), "</"+method+">")
	}
	return false
}

// CutShort tells whether a read configuration surely lacks a part: the time
// was over or it was too long, or it lacks its end, which is known only of
// some formats. Many devices are read like Cisco
// without ending like IOS: for them before counts, the last whole
// configuration of the device ("" for none).
func CutShort(method string, r *Result, before string) bool {
	switch method {
	case MikroTik:
		return r.Incomplete || !Complete(MikroTik, r.Text)
	case Cisco:
		return !Complete(Cisco, r.Text) && (r.Cut || Complete(Cisco, before))
	case PfSense, OPNsense:
		return !Complete(method, r.Text)
	}
	return r.Cut
}

// mtItem is an "add" or "set" line of a RouterOS export.
type mtItem struct {
	section string
	add     bool
	f       map[string]string
}

func mtItems(text string) []mtItem {
	var out []mtItem
	section := ""
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "/") {
			i := strings.Index(line, " add ")
			if j := strings.Index(line, " set "); i < 0 || (j >= 0 && j < i) {
				i = j
			}
			if i < 0 {
				section = line
				continue
			}
			section, line = line[:i], line[i+1:]
		}
		if f := fields(line); len(f) > 0 && f["disabled"] != "yes" {
			out = append(out, mtItem{section, strings.HasPrefix(line, "add "), f})
		}
	}
	return out
}

// UseOf reads what a port is used for.
func UseOf(method, text, port string) PortUse {
	switch method {
	case MikroTik:
		return mikrotikUse(text, port)
	case Cisco:
		return ciscoUse(text, port)
	}
	return PortUse{}
}

func mikrotikUse(text, port string) PortUse {
	var u PortUse
	items := mtItems(text)
	names, client := mtOver(items, port)
	u.Uplink, u.Over = client, names[1:]
	// the bridges the port (or a VLAN on it) is in
	for _, it := range items {
		if it.section != "/interface bridge port" || !slices.Contains(names, it.f["interface"]) || it.f["bridge"] == "" {
			continue
		}
		on, client := mtOver(items, it.f["bridge"])
		for _, n := range on {
			if (client || mtWayOut(items, n)) && !slices.Contains(u.WAN, n) {
				u.WAN = append(u.WAN, n)
			}
		}
	}
	for _, it := range items {
		if it.section == "/interface bonding" && slices.Contains(strings.Split(it.f["slaves"], ","), port) {
			u.LAG = true
		}
		if !slices.Contains(names, it.f["interface"]) {
			continue
		}
		if it.section == "/ip address" || it.section == "/ipv6 address" {
			if p, err := netip.ParsePrefix(it.f["address"]); err == nil {
				u.Addrs = append(u.Addrs, p)
			}
		}
	}
	u.Uplink = u.Uplink || slices.ContainsFunc(names, func(n string) bool { return mtWayOut(items, n) })
	return u
}

// mtVLAN are the sections of interfaces that run over another one and
// carry its traffic.
var mtVLAN = []string{"/interface vlan", "/interface macvlan", "/interface vrrp"}

// mtOver lists an interface and those that run over it (VLAN in VLAN too);
// client: a PPPoE, PPTP … client does.
func mtOver(items []mtItem, name string) (names []string, client bool) {
	names = []string{name}
	for i := 0; i < len(names); i++ {
		for _, it := range items {
			n := it.f["name"]
			if n == "" || it.f["interface"] != names[i] || !strings.HasPrefix(it.section, "/interface") || slices.Contains(names, n) {
				continue
			}
			if !slices.Contains(mtVLAN, it.section) {
				client = true
				continue
			}
			names = append(names, n)
		}
	}
	return names, client
}

// mtWayOut: a DHCP client runs on the interface, or it is on the WAN list.
func mtWayOut(items []mtItem, name string) bool {
	return slices.ContainsFunc(items, func(it mtItem) bool {
		return it.f["interface"] == name && (it.section == "/ip dhcp-client" || it.section == "/ipv6 dhcp-client" ||
			it.section == "/interface list member" && strings.EqualFold(it.f["list"], "WAN"))
	})
}

// Parents gives for each VLAN (macvlan, VRRP) interface of a RouterOS
// configuration the interface it runs over. On Cisco the name tells: a
// subinterface is named after its port.
func Parents(method, text string) map[string]string {
	out := map[string]string{}
	if method != MikroTik {
		return out
	}
	for _, it := range mtItems(text) {
		if n, p := it.f["name"], it.f["interface"]; n != "" && p != "" && slices.Contains(mtVLAN, it.section) {
			out[n] = p
		}
	}
	return out
}

// Dynamic tells whether the device learns routes from others (OSPF, BGP,
// RIP, EIGRP, IS-IS): its static routes are then not the whole story.
func Dynamic(method, text string) bool {
	switch method {
	case MikroTik:
		// only what was added: the export has the default BGP template too
		return slices.ContainsFunc(mtItems(text), func(it mtItem) bool {
			p, _, _ := strings.Cut(strings.TrimPrefix(it.section, "/routing "), " ")
			return it.add && strings.HasPrefix(it.section, "/routing ") && slices.Contains([]string{"ospf", "ospf-v3", "bgp", "rip", "ripng", "isis", "eigrp"}, p)
		})
	case Cisco:
		for line := range strings.Lines(text) {
			f := strings.Fields(line)
			if strings.HasPrefix(line, "router ") && len(f) > 1 && slices.Contains([]string{"ospf", "ospfv3", "bgp", "rip", "eigrp", "isis", "iso-igrp", "odr"}, f[1]) {
				return true
			}
		}
	}
	return false
}

// ciscoUse matches the port by its full name or its short one (Gi0/1).
func ciscoUse(text, port string) PortUse {
	var u PortUse
	in := false
	svi := ""             // the VLAN interface being read
	var wan []string      // VLAN interfaces with the way out
	vlans := newVLANSet() // of the port
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, " \r\n")
		if n, ok := strings.CutPrefix(line, "interface "); ok {
			base, _, sub := strings.Cut(n, ".") // a subinterface is on the port too
			in = SameCiscoPort(base, port)
			if in && sub {
				u.Over = append(u.Over, n)
			}
			svi = ""
			if strings.HasPrefix(n, "Vlan") {
				svi = n
			}
			continue
		}
		if !strings.HasPrefix(line, " ") {
			in, svi = false, ""
			continue
		}
		f := strings.Fields(line)
		if svi != "" && (strings.HasPrefix(line, " ip address dhcp") || strings.HasPrefix(line, " pppoe") || strings.HasPrefix(line, " dialer")) {
			wan = append(wan, svi)
		}
		if !in || len(f) < 2 {
			continue
		}
		switch f[0] {
		case "switchport":
			vlans.line(f[1:])
		case "channel-group":
			u.LAG = true
		case "pppoe", "pppoe-client", "dialer":
			u.Uplink = true
		case "ip":
			if f[1] != "address" || len(f) < 3 {
				continue
			}
			if f[2] == "dhcp" {
				u.Uplink = true
			} else if len(f) >= 4 {
				if p, ok := prefixOf(f[2], f[3]); ok {
					u.Addrs = append(u.Addrs, p)
				}
			}
		}
	}
	for _, n := range wan {
		if vlans.has(strings.TrimPrefix(n, "Vlan")) && !slices.Contains(u.WAN, n) {
			u.WAN = append(u.WAN, n)
		}
	}
	return u
}

// vlanSet are the VLANs of an IOS switch port.
type vlanSet struct {
	access  []string // the access VLAN (1 unless set), the voice VLAN
	trunk   bool
	allowed string // of a trunk ("" = all)
}

func newVLANSet() *vlanSet { return &vlanSet{access: []string{"1"}} }

// line reads the words after "switchport".
func (v *vlanSet) line(f []string) {
	switch s := strings.Join(f, " "); {
	case len(f) == 3 && strings.HasPrefix(s, "access vlan "):
		v.access[0] = f[2]
	case len(f) == 3 && strings.HasPrefix(s, "voice vlan "):
		v.access = append(v.access, f[2])
	case strings.HasPrefix(s, "mode ") && s != "mode access":
		v.trunk = true // trunk, dynamic …
	case strings.HasPrefix(s, "trunk allowed vlan "):
		v.allowed += "," + strings.TrimPrefix(strings.TrimPrefix(s, "trunk allowed vlan "), "add ")
	}
}

func (v *vlanSet) has(id string) bool {
	if slices.Contains(v.access, id) {
		return true
	}
	if !v.trunk {
		return false
	}
	if v.allowed == "" {
		return true
	}
	n, err := strconv.Atoi(id)
	for _, r := range strings.Split(v.allowed[1:], ",") {
		a, b, more := strings.Cut(r, "-")
		if !more {
			b = a
		}
		lo, err1 := strconv.Atoi(a)
		hi, err2 := strconv.Atoi(b)
		if err != nil || (err1 != nil || err2 != nil) && r != "none" {
			return true // all, except …: not worked out
		}
		if err1 == nil && lo <= n && n <= hi {
			return true
		}
	}
	return false
}

// SameCiscoPort compares two names of an IOS port: GigabitEthernet0/1 and
// Gi0/1 are the same.
func SameCiscoPort(a, b string) bool {
	an, ad := splitPort(a)
	bn, bd := splitPort(b)
	if ad != bd || ad == "" || len(an) < 2 || len(bn) < 2 {
		return false
	}
	return strings.HasPrefix(an, bn) || strings.HasPrefix(bn, an)
}

func splitPort(s string) (kind, num string) {
	i := strings.IndexAny(s, "0123456789")
	if i < 0 {
		return strings.ToLower(s), ""
	}
	return strings.ToLower(strings.TrimSpace(s[:i])), s[i:]
}

// Gateways lists the static routes.
func Gateways(method, text string) []Route {
	var out []Route
	add := func(dst, via string) {
		p, err := netip.ParsePrefix(dst)
		if err != nil {
			return
		}
		via, _, _ = strings.Cut(via, "@") // the routing table
		a, ifn, _ := strings.Cut(via, "%")
		r := Route{Dst: p.Masked(), If: ifn}
		if g, err := netip.ParseAddr(a); err == nil {
			r.Via = g.Unmap()
		} else {
			r.If = via
		}
		out = append(out, r)
	}
	switch method {
	case MikroTik:
		for _, it := range mtItems(text) {
			if it.section != "/ip route" && it.section != "/ipv6 route" {
				continue
			}
			dst := it.f["dst-address"]
			if dst == "" {
				dst = "0.0.0.0/0"
				if it.section == "/ipv6 route" {
					dst = "::/0"
				}
			}
			for _, g := range strings.Split(it.f["gateway"], ",") {
				add(dst, g)
			}
		}
	case Cisco:
		for line := range strings.Lines(text) {
			f := strings.Fields(line)
			if strings.HasPrefix(line, " ") || len(f) < 3 || f[0] != "ip" {
				continue
			}
			switch {
			case f[1] == "default-gateway":
				add("0.0.0.0/0", f[2])
			case f[1] == "route" && len(f) >= 5:
				p, ok := prefixOf(f[2], f[3])
				if !ok {
					continue // in a VRF: not the way of the management
				}
				via := f[4] // an address, or an interface and maybe an address
				if len(f) > 5 {
					if _, err := netip.ParseAddr(f[5]); err == nil {
						via = f[5] + "%" + f[4]
					}
				}
				add(p.String(), via)
			}
		}
	}
	return out
}
