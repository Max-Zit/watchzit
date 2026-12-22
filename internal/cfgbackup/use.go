package cfgbackup

import (
	"net/netip"
	"slices"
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
}

// Route is a static route with a gateway address.
type Route struct {
	Dst netip.Prefix
	Via netip.Addr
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
	}
	return false
}

// mtItem is an "add" or "set" line of a RouterOS export.
type mtItem struct {
	section string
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
			out = append(out, mtItem{section, f})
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
	// the port and the interfaces that run over it (VLAN in VLAN too)
	names := []string{port}
	for i := 0; i < len(names); i++ {
		for _, it := range items {
			if n := it.f["name"]; n != "" && it.f["interface"] == names[i] && strings.HasPrefix(it.section, "/interface") && !slices.Contains(names, n) {
				names = append(names, n)
				if s := it.section; s != "/interface vlan" && s != "/interface macvlan" && s != "/interface vrrp" {
					u.Uplink = true // a PPPoE, PPTP … client over the port
				}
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
		switch it.section {
		case "/ip dhcp-client", "/ipv6 dhcp-client":
			u.Uplink = true
		case "/interface list member":
			u.Uplink = u.Uplink || strings.EqualFold(it.f["list"], "WAN")
		case "/ip address", "/ipv6 address":
			if p, err := netip.ParsePrefix(it.f["address"]); err == nil {
				u.Addrs = append(u.Addrs, p)
			}
		}
	}
	return u
}

// ciscoUse matches the port by its full name or its short one (Gi0/1).
func ciscoUse(text, port string) PortUse {
	var u PortUse
	in := false
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, " \r\n")
		if n, ok := strings.CutPrefix(line, "interface "); ok {
			base, _, _ := strings.Cut(n, ".") // a subinterface is on the port too
			in = SameCiscoPort(base, port)
			continue
		}
		if !strings.HasPrefix(line, " ") {
			in = false
			continue
		}
		f := strings.Fields(line)
		if !in || len(f) < 2 {
			continue
		}
		switch f[0] {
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
	return u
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

// Gateways lists the static routes that have a gateway address.
func Gateways(method, text string) []Route {
	var out []Route
	add := func(dst, via string) {
		p, err := netip.ParsePrefix(dst)
		via, _, _ = strings.Cut(via, "%")
		if g, err2 := netip.ParseAddr(via); err == nil && err2 == nil {
			out = append(out, Route{p.Masked(), g})
		}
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
				for _, g := range f[4:min(len(f), 6)] { // an interface name may come first
					if _, err := netip.ParseAddr(g); err == nil {
						add(p.String(), g)
						break
					}
				}
			}
		}
	}
	return out
}
