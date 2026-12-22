package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/probe"
	"github.com/max-zit/watchzit/internal/store"
)

// Which ports a network action may switch off. A port is refused unless
// WatchZit knows where it reaches the device and that this port leads
// neither there nor to another device: no data, old data or a link whose
// port is not known are all a no.

// opsTopoAge: older neighbour and MAC tables (read every 15 minutes) and
// interface lists do not count.
const (
	opsTopoAge = 45 * time.Minute
	opsIfAge   = 2 * time.Hour
)

// opRefusal is why an action is not started: an HTTP status, a word for
// programs and a sentence for people.
type opRefusal struct {
	status int
	code   string
	msg    string
}

func (r *opRefusal) Error() string { return r.msg }

func refuse(status int, code, msg string) *opRefusal { return &opRefusal{status, code, msg} }

// opsPort finds an interface by its exact name; only Ethernet ports count.
func opsPort(vendor string, ifs []store.Interface, name string) (*store.Interface, *opRefusal) {
	if !netops.ValidPort(vendor, name) {
		return nil, refuse(http.StatusBadRequest, "port_name", "the port name is not allowed: only the exact name of an Ethernet port (letters, digits, and for MikroTik also spaces and . _ + / -)")
	}
	var found *store.Interface
	for i := range ifs {
		if ifs[i].Name != name && ifs[i].Descr != name {
			continue
		}
		if found != nil {
			return nil, refuse(http.StatusConflict, "port_unknown", "more than one interface of the device has this name")
		}
		found = &ifs[i]
	}
	if found == nil || found.Index <= 0 {
		return nil, refuse(http.StatusBadRequest, "port_unknown", "WatchZit does not know a port with this exact name on the device (it reads the interfaces over SNMP every hour)")
	}
	if !ethernetIf(ifs, found) {
		return nil, refuse(http.StatusBadRequest, "port_kind", "this interface is not a single Ethernet port")
	}
	return found, nil
}

// ethernetIf: a real Ethernet port, no link aggregation or Wi-Fi.
func ethernetIf(ifs []store.Interface, i *store.Interface) bool {
	switch i.Type {
	case 6, 62, 69, 117:
		return true
	case 0:
		return physicalIf(ifs, i.Index)
	}
	return false
}

// localPath is how this server would reach an address: its own address
// there ("" = unknown) and the MACs of its network cards (tests replace it).
var localPath = func(to netip.Addr) (netip.Addr, []string) {
	var macs []string
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if m := store.NormalizeMAC(i.HardwareAddr.String()); m != "" {
				macs = append(macs, m)
			}
		}
	}
	c, err := net.Dial("udp", netip.AddrPortFrom(to, 22).String()) // sends nothing
	if err != nil {
		return netip.Addr{}, macs
	}
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil || ap.Addr().IsLoopback() {
		return netip.Addr{}, macs
	}
	return ap.Addr().Unmap(), macs
}

// portCheck is what is known about a port and its device while deciding.
type portCheck struct {
	s    *Server
	d    *store.Device
	b    *store.DeviceBackup
	p    *store.Interface
	ifs  []store.Interface
	conf string
	// over maps a VLAN (macvlan …) interface to the port it runs on: what is
	// seen on it is on the port
	over map[int]int
	topo *store.Topology
	// times are when the tables of all devices were read
	times  map[int64]store.TopoTimes
	seen   map[string][]int // MAC → its ports
	onPort map[string]bool  // the MACs on the port
	arp    map[netip.Addr]arpEntry
	addr   netip.Addr   // of the device
	self   []netip.Addr // more addresses that need no place: this server's
}

type arpEntry struct {
	mac string
	ifx int
}

func noPort(code, msg string) error { return refuse(http.StatusConflict, code, msg) }

// root is the port an interface runs on, or the interface itself.
func (c *portCheck) root(ifx int) int {
	if r, ok := c.over[ifx]; ok {
		return r
	}
	return ifx
}

// named finds an interface by name (nil: none).
func (c *portCheck) named(name string) *store.Interface {
	for i := range c.ifs {
		x := &c.ifs[i]
		if name != "" && (x.Name == name || x.Descr == name || c.b.Method == cfgbackup.Cisco && (cfgbackup.SameCiscoPort(x.Name, name) || cfgbackup.SameCiscoPort(x.Descr, name))) {
			return x
		}
	}
	return nil
}

// port is the Ethernet port an interface is or runs on (0: none, such as a
// bridge).
func (c *portCheck) port(ifx int) int {
	ifx = c.root(ifx)
	for i := range c.ifs {
		if c.ifs[i].Index == ifx && ethernetIf(c.ifs, &c.ifs[i]) {
			return ifx
		}
	}
	return 0
}

func (c *portCheck) portNamed(name string) int {
	if i := c.named(name); i != nil {
		return c.port(i.Index)
	}
	return 0
}

// findOver works out which interfaces run on which port.
func (c *portCheck) findOver() {
	c.over = map[int]int{}
	parents := cfgbackup.Parents(c.b.Method, c.conf)
	for _, i := range c.ifs {
		for _, name := range []string{i.Name, i.Descr} {
			up := name
			if c.b.Method == cfgbackup.Cisco {
				up, _, _ = strings.Cut(name, ".") // Gi0/1.10
			}
			for n := 0; parents[up] != "" && n < 10; n++ {
				up = parents[up]
			}
			if up == name || up == "" {
				continue
			}
			if x := c.named(up); x != nil && x.Index != i.Index && (x.Type == 161 || ethernetIf(c.ifs, x)) {
				c.over[i.Index] = x.Index
			}
		}
	}
}

// locate: the ports an address on the device's own networks is behind.
func (c *portCheck) locate(a netip.Addr) []int {
	e, ok := c.arp[a]
	if !ok {
		return c.routed(a)
	}
	if ps := c.seen[e.mac]; len(ps) > 0 {
		return ps
	}
	if p := c.port(e.ifx); p != 0 {
		return []int{p}
	}
	return nil
}

// routed is locate without an ARP entry (normal after a restart): by the
// configured network of a routed port. An address that also fits the
// network of a bridge or VLAN is not decided this way.
func (c *portCheck) routed(a netip.Addr) []int {
	best, port := -1, 0
	for _, x := range cfgbackup.Ports(c.b.Method, c.conf) {
		for _, n := range x.Prefixes {
			if !n.Masked().Contains(a) {
				continue
			}
			p := c.portNamed(x.Interface)
			if p == 0 || n.Bits() == best && p != port {
				return nil
			}
			if n.Bits() > best {
				best, port = n.Bits(), p
			}
		}
	}
	if port == 0 {
		return nil
	}
	return []int{port}
}

// onLink: on one of the device's own networks, so not behind a gateway.
func (c *portCheck) onLink(a netip.Addr) bool {
	for _, x := range cfgbackup.Ports(c.b.Method, c.conf) {
		for _, n := range x.Prefixes {
			if n.Masked().Contains(a) {
				return true
			}
		}
	}
	bits := 24 // the network of a DHCP address is not in the configuration
	if c.addr.Is6() {
		bits = 64
	}
	n, err := c.addr.Prefix(bits)
	return err == nil && n.Contains(a)
}

// way is the ports a route leads through (none: not known).
func (c *portCheck) way(r cfgbackup.Route) []int {
	if r.Via.IsValid() {
		if ps := c.locate(r.Via); len(ps) > 0 {
			return ps
		}
	}
	if p := c.portNamed(r.If); p != 0 {
		return []int{p}
	}
	return nil
}

func fresh(at, now time.Time) bool { return !at.IsZero() && now.Sub(at) <= opsTopoAge }

// portMayGoOff checks a port before it is switched off. seen is what the
// device tells about itself; nil: not known yet (the first check, when the
// request comes in), then only what is certain already is refused.
func (s *Server) portMayGoOff(ctx context.Context, d *store.Device, b *store.DeviceBackup, port string, seen *netops.Seen) error {
	c := &portCheck{s: s, d: d, b: b, seen: map[string][]int{}, onPort: map[string]bool{}, arp: map[netip.Addr]arpEntry{}}
	var err error
	if c.ifs, err = s.store.Interfaces(ctx, d.ID); err != nil {
		return err
	}
	p, ref := opsPort(b.Method, c.ifs, port)
	if ref != nil {
		return ref
	}
	c.p = p
	now := s.now()
	if now.Sub(p.Updated) > opsIfAge {
		return noPort("topology_old", "the interface list of the device is old; a port is switched off only when WatchZit reads the device over SNMP or its API")
	}
	if c.times, err = s.store.TopoTableTimes(ctx); err != nil {
		return err
	}
	at := c.times[d.ID]
	if at.Neighbours.IsZero() || at.FDB.IsZero() || at.ARP.IsZero() {
		return noPort("topology_missing", "WatchZit does not know what is plugged into the ports of this device (no neighbour, MAC and ARP tables)")
	}
	if !fresh(at.Neighbours, now) || !fresh(at.FDB, now) || !fresh(at.ARP, now) {
		return noPort("topology_old", "what WatchZit knows about the ports of this device is too old (the neighbour, MAC and ARP tables were not all read lately)")
	}
	if c.topo, err = s.store.LoadTopology(ctx); err != nil {
		return err
	}

	// the saved configuration: link aggregation, uplinks, addresses, routes
	v, err := s.store.LatestConfig(ctx, d.ID)
	if err != nil {
		return err
	}
	if v != nil {
		c.conf = v.Content
	}
	if seen != nil && !cfgbackup.Complete(b.Method, c.conf) {
		return noPort("backup_missing", "there is no complete saved configuration of the device")
	}
	c.findOver()
	var wan []string
	for _, name := range []string{p.Name, p.Descr} {
		if name == "" {
			continue
		}
		u := cfgbackup.UseOf(b.Method, c.conf, name)
		switch {
		case u.LAG:
			return noPort("port_lag", "the port is a member of a link aggregation")
		case u.Uplink:
			return noPort("port_uplink", "the port is an uplink of the device (DHCP or PPPoE client, or on the WAN list)")
		case len(u.Addrs) > 0:
			return noPort("port_address", "the port has an IP address of its own; WatchZit does not switch routed ports off")
		}
		wan = append(wan, u.WAN...)
	}

	// what the device's own tables say
	for _, f := range c.topo.FDB {
		if f.DeviceID != d.ID {
			continue
		}
		on := c.root(f.IfIndex)
		if !slices.Contains(c.seen[f.MAC], on) {
			c.seen[f.MAC] = append(c.seen[f.MAC], on)
		}
		if on == p.Index {
			c.onPort[f.MAC] = true
		}
	}
	for _, a := range c.topo.ARP {
		if a.DeviceID == d.ID {
			c.arp[a.Address.Unmap()] = arpEntry{a.MAC, a.IfIndex}
		}
	}
	if c.addr, err = resolveHost(ctx, d.Address); err != nil {
		return noPort("path_unknown", "the address of the device cannot be resolved")
	}
	if err := c.ownPath(seen); err != nil {
		return err
	}
	if seen != nil {
		if err := c.otherUplink(wan, seen.Gateways); err != nil {
			return err
		}
	}
	return c.leadsNowhere(ctx)
}

// ownPath refuses the port WatchZit reaches the device through, and the
// ports to gateways.
func (c *portCheck) ownPath(seen *netops.Seen) error {
	const own = "WatchZit reaches the device through this port"
	routes := cfgbackup.Gateways(c.b.Method, c.conf)
	if seen != nil {
		for _, g := range seen.Gateways {
			routes = append(routes, cfgbackup.Route{Dst: netip.PrefixFrom(netip.IPv4Unspecified(), 0), Via: g})
		}
	}
	for _, r := range routes {
		if slices.Contains(c.way(r), c.p.Index) {
			return noPort("port_uplink", "the port leads to a gateway of the device")
		}
	}
	me, macs := localPath(c.addr)
	for _, m := range macs {
		if c.onPort[m] {
			return noPort("port_own_path", own)
		}
	}
	var check []netip.Addr
	if me.IsValid() {
		c.self = append(c.self, me)
	}
	if seen != nil {
		check = seen.From
		c.self = append(c.self, seen.From...)
	} else {
		check = c.self
	}
	dynamic := cfgbackup.Dynamic(c.b.Method, c.conf)
	for _, a := range check {
		var ports []int
		known := true
		if _, ok := c.arp[a]; ok || c.onLink(a) {
			ports = c.locate(a)
		} else {
			// behind a gateway: the most exact route decides, and each one
			// that is as exact must be known
			best := -1
			for _, r := range routes {
				if r.Dst.Contains(a) {
					best = max(best, r.Dst.Bits())
				}
			}
			for _, r := range routes {
				if r.Dst.Contains(a) && r.Dst.Bits() == best {
					ps := c.way(r)
					ports = append(ports, ps...)
					known = known && len(ps) > 0
				}
			}
			known = known && !dynamic // routes learnt from others are not here
		}
		if slices.Contains(ports, c.p.Index) {
			return noPort("port_own_path", own)
		}
		if seen != nil && (len(ports) == 0 || !known) {
			return noPort("path_unknown", "WatchZit cannot tell through which port it reaches the device ("+a.String()+")")
		}
	}
	return nil
}

// otherUplink: the port is in a bridge or VLAN that also holds the way out
// (wan are those interfaces). Then the gateway behind each of them must be
// seen on another port.
func (c *portCheck) otherUplink(wan []string, gateways []netip.Addr) error {
	for _, r := range cfgbackup.Gateways(c.b.Method, c.conf) {
		if r.Via.IsValid() {
			gateways = append(slices.Clone(gateways), r.Via)
		}
	}
	for _, name := range wan {
		w := c.named(name)
		found := false
		for _, g := range gateways {
			if e, ok := c.arp[g]; w != nil && ok && e.ifx == w.Index {
				ps := c.locate(g)
				found = found || len(ps) > 0 && !slices.Contains(ps, c.p.Index)
			}
		}
		if !found {
			return noPort("port_uplink", "the port is in the same bridge or VLAN as the uplink "+clipText(name, 60)+", and WatchZit does not see its gateway on another port")
		}
	}
	return nil
}

// leadsNowhere refuses ports that lead to other devices.
func (c *portCheck) leadsNowhere(ctx context.Context) error {
	s, d, p := c.s, c.d, c.p
	names := []string{p.Name, p.Descr} // also of what runs on the port
	for _, i := range c.ifs {
		if c.over[i.Index] == p.Index {
			names = append(names, i.Name, i.Descr)
		}
	}
	for _, n := range c.topo.Neighbours {
		if n.DeviceID != d.ID {
			continue
		}
		name := n.Name
		if name == "" {
			name = n.MAC
		}
		if c.root(n.IfIndex) == p.Index || (n.LocalPort != "" && slices.Contains(names, n.LocalPort)) || (n.MAC != "" && c.onPort[n.MAC]) {
			return noPort("port_link", "a device announces itself on this port ("+n.Via+": "+clipText(name, 60)+")")
		}
	}
	if len(c.onPort) > maxEdgeMACs {
		return noPort("port_uplink", "the port leads to another switch ("+strconv.Itoa(len(c.onPort))+" MAC addresses)")
	}
	trees, err := s.store.DeviceSTP(ctx, d.ID)
	if err != nil {
		return err
	}
	for _, t := range trees {
		if c.root(t.RootPort) == p.Index {
			return noPort("port_uplink", "the port leads to the root bridge of the spanning tree")
		}
		for _, sp := range t.Ports {
			if c.root(sp.IfIndex) == p.Index && (sp.Role == "root" || sp.Role == "alternate" || sp.Role == "backup") {
				return noPort("port_uplink", "spanning tree sees another switch on this port")
			}
		}
	}
	all, err := s.store.Devices(ctx, store.DeviceFilter{})
	if err != nil {
		return err
	}
	devs := slices.DeleteFunc(all, func(x *store.Device) bool { return x.ID == d.ID })
	addrs := deviceAddrs(ctx, devs)
	located, err := c.locateDevices(ctx, devs, addrs)
	if err != nil {
		return err
	}
	if err := c.links(ctx, devs, located); err != nil {
		return err
	}
	if len(c.onPort) == 0 {
		if p.OperUp {
			return noPort("port_unseen", "something is connected to the port, but WatchZit does not see what (no MAC address in the device's table)")
		}
		return nil
	}
	// what is on the port is nothing WatchZit knows: it must not be a
	// monitored device that is not seen anywhere else
	own := []netip.Addr{c.addr}
	for _, x := range cfgbackup.Ports(c.b.Method, c.conf) {
		for _, n := range x.Prefixes {
			own = append(own, n.Addr())
		}
	}
	for _, x := range devs {
		a := addrs[x.ID]
		switch {
		case located[x.ID] || a.IsLoopback() || slices.Contains(own, a) || slices.Contains(c.self, a):
		case !a.IsValid() && x.CollectorID == 0:
			return noPort("link_unknown", "the address of "+x.Name+" ("+clipText(x.Address, 60)+"), which WatchZit monitors, cannot be resolved, so it could be the unknown device on this port")
		case a.IsValid() && c.onLink(a):
			return noPort("link_unknown", "WatchZit monitors "+x.Name+" in the network of this device but does not see on which port it is; it could be the unknown device on this port")
		}
	}
	return nil
}

// locateDevices finds the other devices WatchZit knows by their MACs and
// addresses. It refuses when one is on the port and returns those seen
// elsewhere.
func (c *portCheck) locateDevices(ctx context.Context, devs []*store.Device, addrs map[int64]netip.Addr) (map[int64]bool, error) {
	ifs, err := c.s.store.AllInterfaces(ctx)
	if err != nil {
		return nil, err
	}
	// who has which address: the ARP tables of all devices and of this
	// server. An old table may still say no, but it places nothing.
	type owner struct {
		mac   string
		fresh bool
	}
	macs := map[netip.Addr][]owner{}
	now := c.s.now()
	for _, a := range c.topo.ARP {
		ip := a.Address.Unmap()
		macs[ip] = append(macs[ip], owner{a.MAC, fresh(c.times[a.DeviceID].ARP, now)})
	}
	for ip, m := range localARP() {
		macs[ip] = append(macs[ip], owner{m, true})
	}
	located := map[int64]bool{}
	for _, x := range devs {
		here := noPort("port_link", "the port leads to "+x.Name+", which WatchZit monitors")
		var os []owner
		for _, i := range ifs[x.ID] {
			if m := store.NormalizeMAC(i.MAC); m != "" {
				os = append(os, owner{m, true})
			}
		}
		if a := addrs[x.ID]; a.IsValid() {
			os = append(os, macs[a]...)
			// a routed port has no MAC table: the ARP table or the
			// configuration of the device tells
			ps := c.locate(a)
			if slices.Contains(ps, c.p.Index) {
				return nil, here
			}
			located[x.ID] = len(ps) > 0
		}
		for _, o := range os {
			if c.onPort[o.mac] {
				return nil, here
			}
			located[x.ID] = located[x.ID] || o.fresh && len(c.seen[o.mac]) > 0
		}
	}
	return located, nil
}

// links refuses a port with a link: from the neighbour tables of the other
// side, port descriptions and maps. Devices linked to another port are
// marked as located.
func (c *portCheck) links(ctx context.Context, devs []*store.Device, located map[int64]bool) error {
	names := map[int64]string{}
	for _, x := range devs {
		names[x.ID] = x.Name
	}
	type link struct {
		ifx   int
		other int64
		name  string
		sure  bool // places the other device
	}
	var links []link
	found, err := c.s.findLinks(ctx)
	if err != nil {
		return err
	}
	now := c.s.now()
	for _, l := range found {
		// the MAC table was looked at before (this one may rest on an old
		// ARP table), and the other side may have told it long ago
		other := l.A
		if other == c.d.ID {
			other = l.B
		}
		at := c.times[other].Neighbours
		sure := l.Via != "MAC table" && (at.IsZero() || fresh(at, now))
		if l.A == c.d.ID {
			links = append(links, link{l.AIf, l.B, names[l.B], sure})
		} else if l.B == c.d.ID {
			links = append(links, link{l.BIf, l.A, names[l.A], sure})
		}
	}
	drawn, err := c.s.store.MapPortLinks(ctx, c.d.ID)
	if err != nil {
		return err
	}
	for _, l := range drawn {
		if l.Other != c.d.ID {
			links = append(links, link{l.IfIndex, l.Other, l.Name, true})
		}
	}
	for _, l := range links {
		if c.root(l.ifx) == c.p.Index {
			if l.other == 0 {
				return noPort("port_link", "a map shows a link on this port")
			}
			return noPort("port_link", "the port is the link to "+l.name)
		}
		located[l.other] = located[l.other] || l.ifx != 0 && l.sure
	}
	for _, l := range links {
		if l.ifx == 0 && l.other != 0 && !located[l.other] {
			return noPort("link_unknown", "the device has a link to "+l.name+", but WatchZit does not know on which port; choose the port of that link on the map")
		}
	}
	return nil
}

// resolveHost turns a device address into an IP address (tests replace it).
var resolveHost = probe.Resolve

// opsResolve is the time for resolving the names of all devices together.
const opsResolve = 3 * time.Second

// deviceAddrs are the IP addresses of devices (none: not resolved).
func deviceAddrs(ctx context.Context, devs []*store.Device) map[int64]netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, opsResolve)
	defer cancel()
	out := map[int64]netip.Addr{}
	type answer struct {
		id int64
		a  netip.Addr
	}
	ch := make(chan answer, len(devs))
	sem := make(chan struct{}, 32)
	resolve := resolveHost
	wait := 0
	for _, x := range devs {
		if a, err := netip.ParseAddr(x.Address); err == nil {
			out[x.ID] = a.Unmap()
			continue
		}
		wait++
		go func() {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if a, err := resolve(ctx, x.Address); err == nil {
				ch <- answer{x.ID, a.Unmap()}
			} else {
				ch <- answer{x.ID, netip.Addr{}}
			}
		}()
	}
	for ; wait > 0; wait-- {
		select {
		case r := <-ch:
			out[r.id] = r.a
		case <-ctx.Done(): // the rest counts as not resolved
			return out
		}
	}
	return out
}

// localARP is the ARP table of this server (Linux only; tests replace it).
var localARP = func() map[netip.Addr]string {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	return parseARP(string(b))
}

// parseARP reads /proc/net/arp: address, type, flags (0x0 = no answer), MAC.
func parseARP(text string) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for l := range strings.Lines(text) {
		f := strings.Fields(l)
		if len(f) < 4 || f[2] == "0x0" {
			continue
		}
		if a, err := netip.ParseAddr(f[0]); err == nil {
			if m := store.NormalizeMAC(f[3]); m != "" {
				out[a.Unmap()] = m
			}
		}
	}
	return out
}

// sameHost compares two device addresses.
func sameHost(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }
