package cfgbackup

import (
	"context"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Port forwards: the destination NAT rules of a saved configuration, i.e.
// what a firewall lets through from outside to an address inside.

// PortForward is one rule. Ports are "443", "8000-8010" or "80,443"; ""
// means all. An empty external address is every address of the device (on
// ExternalInterface, when set).
type PortForward struct {
	ExternalIP        string
	ExternalInterface string
	ExternalPort      string
	InternalIP        string
	InternalPort      string
	Protocol          string // tcp, udp, …; any
	Enabled           bool
	Comment           string // already masked (MaskText)
}

const maxForwards = 5000

// PortForwards reads the rules of a configuration of a method MaskMethod
// gave (nil when ctx ended).
func PortForwards(ctx context.Context, method, text string) []PortForward {
	var out []PortForward
	var known *finder // the secrets of the configuration, read when there is a rule
	add := func(p PortForward) {
		if p.InternalIP == "" || len(out) >= maxForwards {
			return
		}
		if p.Protocol == "" {
			p.Protocol = "any"
		}
		if p.InternalPort == "" {
			p.InternalPort = p.ExternalPort
		}
		if known == nil {
			known = newFinder(maskConfig(ctx, method, text).secrets)
		}
		p.Comment = MaskText(oneLine(p.Comment))
		if known.in(p.Comment) {
			p.Comment = Masked
		}
		if p.ExternalInterface = oneLine(p.ExternalInterface); looksSecret(p.ExternalInterface) || known.in(p.ExternalInterface) {
			p.ExternalInterface = Masked
		}
		out = append(out, p)
	}
	switch method {
	case MikroTik:
		mikrotikForwards(ctx, text, add)
	case FortiGate:
		fortiForwards(ctx, text, add)
	case Cisco:
		ciscoForwards(text, add)
	}
	if ctx.Err() != nil {
		return nil // the secrets were perhaps not all collected
	}
	return out
}

// oneLine drops control and invisible characters, which could also split a
// word the masking looks for.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))), " ")
}

// unquote reads a value: without its quotation marks and escapes. RouterOS
// writes other characters as \D0\9F, line breaks as \r\n.
func unquote(s string) string {
	if len(s) < 2 || s[0] != '"' {
		return s
	}
	s = s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i+1 < len(s) {
			if n, err := strconv.ParseUint(s[i:i+2], 16, 8); err == nil && strings.ToUpper(s[i:i+2]) == s[i:i+2] {
				b.WriteByte(byte(n))
				i++
				continue
			}
		}
		switch s[i] {
		case 'r', 'n', 't':
			b.WriteByte(' ')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// forwardAddr accepts an address, a network or a range ("" for others).
func forwardAddr(s string) string {
	if a, b, ok := strings.Cut(s, "-"); ok {
		x, err1 := netip.ParseAddr(a)
		y, err2 := netip.ParseAddr(b)
		if err1 != nil || err2 != nil || x.Zone() != "" || y.Zone() != "" || y.Less(x) {
			return ""
		}
		if x == y {
			return x.String()
		}
		return x.String() + "-" + y.String()
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		if a.IsUnspecified() {
			return "" // every address
		}
		return a.String()
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.IsSingleIP() {
			return p.Addr().String()
		}
		return p.String()
	}
	return ""
}

// forwardPorts accepts ports and ranges ("" for all and for others).
func forwardPorts(s string) string {
	if s == "" || len(s) > 200 {
		return ""
	}
	parts := strings.Split(s, ",")
	for i, p := range parts {
		a, b, isRange := strings.Cut(p, "-")
		if !isRange {
			b = a
		}
		x, err1 := strconv.ParseUint(a, 10, 16)
		y, err2 := strconv.ParseUint(b, 10, 16)
		if err1 != nil || err2 != nil || y < x || y == 0 {
			return ""
		}
		if x <= 1 && y == 65535 {
			return "" // all ports
		}
		if x == y {
			parts[i] = strconv.FormatUint(x, 10)
		} else {
			parts[i] = strconv.FormatUint(x, 10) + "-" + strconv.FormatUint(y, 10)
		}
	}
	return strings.Join(parts, ",")
}

var reProto = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,20}$`)

func forwardProto(s string) string {
	if s = strings.ToLower(s); reProto.MatchString(s) {
		return s
	}
	return ""
}

// mtArgs reads the key=value pairs of a RouterOS line.
func mtArgs(line string) map[string]string {
	out := map[string]string{}
	for line = strings.TrimLeft(line, " "); line != ""; {
		i := strings.IndexAny(line, "= \"")
		key := ""
		if i >= 0 && line[i] == '=' {
			key, line = line[:i], line[i+1:]
			if line == "" || line[0] == ' ' {
				out[key] = ""
				line = strings.TrimLeft(line, " ")
				continue
			}
		}
		v, rest, ok := word(line)
		if !ok {
			return nil
		}
		if key != "" {
			out[key] = unquote(v)
		}
		line = rest
	}
	return out
}

func mikrotikForwards(ctx context.Context, text string, add func(PortForward)) {
	quotedLines(ctx, text, true, func(_, line string, complete bool) {
		rest, ok := strings.CutPrefix(line, "/ip firewall nat add ")
		if !ok {
			rest, ok = strings.CutPrefix(line, "/ipv6 firewall nat add ")
		}
		if !ok || !complete {
			return
		}
		a := mtArgs(rest)
		// other chains can be reached from dstnat with a jump
		if a["chain"] == "srcnat" || a["chain"] == "output" || a["action"] != "dst-nat" && a["action"] != "netmap" {
			return
		}
		to := a["to-addresses"]
		if to == "" {
			to = a["to-address"] // IPv6
		}
		iface := a["in-interface"]
		if iface == "" {
			iface = a["in-interface-list"]
		}
		add(PortForward{ExternalIP: forwardAddr(a["dst-address"]), ExternalInterface: iface, ExternalPort: forwardPorts(a["dst-port"]),
			InternalIP: forwardAddr(to), InternalPort: forwardPorts(a["to-ports"]), Protocol: forwardProto(a["protocol"]),
			Enabled: a["disabled"] != "yes" && a["disabled"] != "true", Comment: a["comment"]})
	})
}

// fgVIP is a virtual IP while it is read.
type fgVIP struct {
	set     map[string][]string
	servers []map[string][]string // realservers of a load balancer
}

func (v *fgVIP) emit(add func(PortForward)) {
	one := func(m map[string][]string, k string) string {
		if len(m[k]) == 0 {
			return ""
		}
		return m[k][0]
	}
	p := PortForward{ExternalIP: forwardAddr(one(v.set, "extip")), ExternalInterface: one(v.set, "extintf"), Enabled: one(v.set, "status") != "disable", Comment: one(v.set, "comment")}
	if p.ExternalInterface == "any" {
		p.ExternalInterface = ""
	}
	if one(v.set, "type") == "server-load-balance" {
		p.ExternalPort = forwardPorts(one(v.set, "extport"))
		switch t := one(v.set, "server-type"); t {
		case "udp":
			p.Protocol = t
		case "", "ip":
		default: // http, https, tcp, ssl, imaps …
			p.Protocol = "tcp"
		}
		for _, s := range v.servers {
			q := p
			q.InternalIP, q.InternalPort = forwardAddr(one(s, "ip")), forwardPorts(one(s, "port"))
			q.Enabled = q.Enabled && one(s, "status") != "disable"
			add(q)
		}
		return
	}
	ports := ""
	if one(v.set, "portforward") == "enable" {
		p.ExternalPort, ports = forwardPorts(one(v.set, "extport")), forwardPorts(one(v.set, "mappedport"))
		if p.Protocol = forwardProto(one(v.set, "protocol")); p.Protocol == "" {
			p.Protocol = "tcp" // the default, which "show" leaves out
		}
	}
	for _, ip := range v.set["mappedip"] {
		q := p
		q.InternalIP, q.InternalPort = forwardAddr(ip), ports
		add(q)
	}
}

func fortiForwards(ctx context.Context, text string, add func(PortForward)) {
	depth, at := 0, -1 // open config blocks; the depth of "firewall vip"
	servers := false
	var vip *fgVIP
	quotedLines(ctx, text, false, func(_, line string, complete bool) {
		cmd, rest, ok := word(strings.TrimSpace(strings.ReplaceAll(line, "\t", " ")))
		if !ok || !complete {
			return
		}
		switch cmd {
		case "config":
			depth++
			if at < 0 && (rest == "firewall vip" || rest == "firewall vip6") {
				at = depth
			} else if vip != nil && depth == at+1 {
				servers = rest == "realservers"
			}
		case "end":
			depth--
			servers = false
			if at >= 0 && depth < at {
				if vip != nil { // no "next" before the end
					vip.emit(add)
				}
				at, vip = -1, nil
			}
		case "edit":
			if at >= 0 && depth == at {
				vip = &fgVIP{set: map[string][]string{}}
			} else if vip != nil && servers && depth == at+1 && len(vip.servers) < 1000 {
				vip.servers = append(vip.servers, map[string][]string{})
			}
		case "next":
			if vip != nil && depth == at {
				vip.emit(add)
				vip = nil
			}
		case "set":
			if vip == nil {
				return
			}
			key, value, ok := word(rest)
			if !ok {
				return
			}
			var vals []string
			for value != "" {
				var w string
				if w, value, ok = word(value); !ok {
					return
				}
				vals = append(vals, unquote(w))
			}
			switch {
			case depth == at:
				vip.set[key] = vals
			case servers && depth == at+1 && len(vip.servers) > 0:
				vip.servers[len(vip.servers)-1][key] = vals
			}
		}
	})
}

// ciscoForwards reads "ip nat inside source static":
//
//	[tcp|udp] LOCAL PORT GLOBAL|interface NAME PORT …
//	LOCAL GLOBAL|interface NAME …
//	network LOCAL GLOBAL /LEN|MASK …
func ciscoForwards(text string, add func(PortForward)) {
	for line := range strings.SplitSeq(text, "\n") {
		rest, ok := strings.CutPrefix(line, "ip nat inside source static ")
		if !ok {
			if rest, ok = strings.CutPrefix(line, "ip nat source static "); !ok {
				continue
			}
		}
		f := strings.Fields(rest)
		next := func() string {
			if len(f) == 0 {
				return ""
			}
			w := f[0]
			f = f[1:]
			return w
		}
		p := PortForward{Enabled: true}
		if len(f) > 0 && f[0] == "network" {
			next()
			in, out, mask := next(), next(), next()
			bits := strings.TrimPrefix(mask, "/")
			if x, ok := prefixOf(in, mask); ok {
				bits = strconv.Itoa(x.Bits())
			}
			p.InternalIP, p.ExternalIP = forwardAddr(in+"/"+bits), forwardAddr(out+"/"+bits)
			if p.ExternalIP != "" {
				add(p)
			}
			continue
		}
		withPorts := len(f) > 0 && (f[0] == "tcp" || f[0] == "udp")
		if withPorts || len(f) > 0 && f[0] == "esp" {
			p.Protocol = next()
		}
		p.InternalIP = forwardAddr(next())
		if withPorts {
			if p.InternalPort = forwardPorts(next()); p.InternalPort == "" {
				continue
			}
		}
		if g := next(); g == "interface" {
			p.ExternalInterface = next()
		} else if p.ExternalIP = forwardAddr(g); p.ExternalIP == "" {
			continue
		}
		if withPorts {
			if p.ExternalPort = forwardPorts(next()); p.ExternalPort == "" {
				continue
			}
		}
		add(p)
	}
}
