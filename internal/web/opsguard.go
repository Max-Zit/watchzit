package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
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

// portMayGoOff checks a port before it is switched off. from is where the
// device sees WatchZit come from; nil: not known yet (the first check, when
// the request comes in), then only what is certain already is refused.
func (s *Server) portMayGoOff(ctx context.Context, d *store.Device, b *store.DeviceBackup, port string, from []netip.Addr) error {
	no := func(code, msg string) error { return refuse(http.StatusConflict, code, msg) }
	ifs, err := s.store.Interfaces(ctx, d.ID)
	if err != nil {
		return err
	}
	p, ref := opsPort(b.Method, ifs, port)
	if ref != nil {
		return ref
	}
	now := s.now()
	if now.Sub(p.Updated) > opsIfAge {
		return no("topology_old", "the interface list of the device is old; a port is switched off only when WatchZit reads the device over SNMP or its API")
	}
	read, err := s.store.TopoReadAt(ctx)
	if err != nil {
		return err
	}
	if at, ok := read[d.ID]; !ok {
		return no("topology_missing", "WatchZit does not know what is plugged into the ports of this device (no neighbour and MAC tables)")
	} else if now.Sub(at) > opsTopoAge {
		return no("topology_old", "what WatchZit knows about the ports of this device is too old (the neighbour and MAC tables were not read lately)")
	}
	topo, err := s.store.LoadTopology(ctx)
	if err != nil {
		return err
	}

	// the saved configuration: link aggregation, uplinks, addresses, routes
	v, err := s.store.LatestConfig(ctx, d.ID)
	if err != nil {
		return err
	}
	conf := ""
	if v != nil {
		conf = v.Content
	} else if from != nil {
		return no("backup_missing", "there is no saved configuration of the device")
	}
	for _, name := range []string{p.Name, p.Descr} {
		if name == "" {
			continue
		}
		u := cfgbackup.UseOf(b.Method, conf, name)
		switch {
		case u.LAG:
			return no("port_lag", "the port is a member of a link aggregation")
		case u.Uplink:
			return no("port_uplink", "the port is an uplink of the device (DHCP or PPPoE client, or on the WAN list)")
		case len(u.Addrs) > 0:
			return no("port_address", "the port has an IP address of its own; WatchZit does not switch routed ports off")
		}
	}

	// what the device's own tables say
	seen := map[string][]int{} // MAC → its ports
	onPort := map[string]bool{}
	for _, f := range topo.FDB {
		if f.DeviceID != d.ID {
			continue
		}
		if !slices.Contains(seen[f.MAC], f.IfIndex) {
			seen[f.MAC] = append(seen[f.MAC], f.IfIndex)
		}
		if f.IfIndex == p.Index {
			onPort[f.MAC] = true
		}
	}
	type entry struct {
		mac string
		ifx int
	}
	arp := map[netip.Addr]entry{}
	for _, a := range topo.ARP {
		if a.DeviceID == d.ID {
			arp[a.Address.Unmap()] = entry{a.MAC, a.IfIndex}
		}
	}
	// locate: the ports an address on the device's own networks is behind
	locate := func(a netip.Addr) []int {
		e, ok := arp[a]
		if !ok {
			return nil
		}
		if ps := seen[e.mac]; len(ps) > 0 {
			return ps
		}
		for i := range ifs {
			if ifs[i].Index == e.ifx && ethernetIf(ifs, &ifs[i]) {
				return []int{e.ifx}
			}
		}
		return nil
	}
	routes := cfgbackup.Gateways(b.Method, conf)
	for _, r := range routes {
		if slices.Contains(locate(r.Via), p.Index) {
			return no("port_uplink", "the port leads to a gateway of the device")
		}
	}
	addr, err := probe.Resolve(ctx, d.Address)
	if err != nil {
		return no("path_unknown", "the address of the device cannot be resolved")
	}
	me, macs := localPath(addr)
	for _, m := range macs {
		if onPort[m] {
			return no("port_own_path", "WatchZit reaches the device through this port")
		}
	}
	check := slices.Clone(from)
	if from == nil && me.IsValid() {
		check = []netip.Addr{me}
	}
	// onLink: on one of the device's own networks, so not behind a gateway
	onLink := func(a netip.Addr) bool {
		for _, x := range cfgbackup.Ports(b.Method, conf) {
			for _, n := range x.Prefixes {
				if n.Masked().Contains(a) {
					return true
				}
			}
		}
		bits := 24 // the network of a DHCP address is not in the configuration
		if addr.Is6() {
			bits = 64
		}
		n, err := addr.Prefix(bits)
		return err == nil && n.Contains(a)
	}
	for _, a := range check {
		var ports []int
		if _, known := arp[a]; known || onLink(a) {
			ports = locate(a)
		} else {
			// behind a gateway: the most exact route decides
			best := -1
			for _, r := range routes {
				if r.Dst.Contains(a) && r.Dst.Bits() >= best {
					if r.Dst.Bits() > best {
						ports = nil
					}
					best = r.Dst.Bits()
					if ps := locate(r.Via); len(ps) > 0 {
						ports = append(ports, ps...)
					}
				}
			}
		}
		if slices.Contains(ports, p.Index) {
			return no("port_own_path", "WatchZit reaches the device through this port")
		}
		if len(ports) == 0 && from != nil {
			return no("path_unknown", "WatchZit cannot tell through which port it reaches the device ("+a.String()+")")
		}
	}

	return s.portLeadsNowhere(ctx, d, p, topo, onPort, seen, locate)
}

// portLeadsNowhere refuses ports that lead to other devices.
func (s *Server) portLeadsNowhere(ctx context.Context, d *store.Device, p *store.Interface, topo *store.Topology, onPort map[string]bool, seen map[string][]int, locate func(netip.Addr) []int) error {
	no := func(code, msg string) error { return refuse(http.StatusConflict, code, msg) }
	for _, n := range topo.Neighbours {
		if n.DeviceID != d.ID {
			continue
		}
		name := n.Name
		if name == "" {
			name = n.MAC
		}
		if n.IfIndex == p.Index || (n.LocalPort != "" && (n.LocalPort == p.Name || n.LocalPort == p.Descr)) || (n.MAC != "" && onPort[n.MAC]) {
			return no("port_link", "a device announces itself on this port ("+n.Via+": "+clipText(name, 60)+")")
		}
	}
	if len(onPort) > maxEdgeMACs {
		return no("port_uplink", "the port leads to another switch ("+strconv.Itoa(len(onPort))+" MAC addresses)")
	}
	trees, err := s.store.DeviceSTP(ctx, d.ID)
	if err != nil {
		return err
	}
	for _, t := range trees {
		if t.RootPort == p.Index {
			return no("port_uplink", "the port leads to the root bridge of the spanning tree")
		}
		for _, sp := range t.Ports {
			if sp.IfIndex == p.Index && (sp.Role == "root" || sp.Role == "alternate" || sp.Role == "backup") {
				return no("port_uplink", "spanning tree sees another switch on this port")
			}
		}
	}
	// the MACs of all other devices WatchZit knows
	devs, err := s.store.Devices(ctx, store.DeviceFilter{})
	if err != nil {
		return err
	}
	all, err := s.store.AllInterfaces(ctx)
	if err != nil {
		return err
	}
	names := map[int64]string{}
	macs := map[int64][]string{}
	byAddr := map[netip.Addr]int64{}
	located := map[int64]bool{} // devices seen behind other ports
	for _, x := range devs {
		if x.ID == d.ID {
			continue
		}
		names[x.ID] = x.Name
		if a, err := netip.ParseAddr(x.Address); err == nil {
			byAddr[a.Unmap()] = x.ID
			// a routed port has no MAC table: the ARP table of the device tells
			switch ps := locate(a.Unmap()); {
			case slices.Contains(ps, p.Index):
				return no("port_link", "the port leads to "+x.Name+", which WatchZit monitors")
			case len(ps) > 0:
				located[x.ID] = true
			}
		}
		for _, i := range all[x.ID] {
			if m := store.NormalizeMAC(i.MAC); m != "" {
				macs[x.ID] = append(macs[x.ID], m)
			}
		}
	}
	for _, a := range topo.ARP {
		if id := byAddr[a.Address.Unmap()]; id != 0 {
			macs[id] = append(macs[id], a.MAC)
		}
	}
	for id, ms := range macs {
		for _, m := range ms {
			if onPort[m] {
				return no("port_link", "the port leads to "+names[id]+", which WatchZit monitors")
			}
			located[id] = located[id] || len(seen[m]) > 0
		}
	}
	// links: neighbour tables of the other side, port descriptions, maps
	type link struct {
		ifx   int
		other int64
		name  string
	}
	var links []link
	found, err := s.findLinks(ctx)
	if err != nil {
		return err
	}
	for _, l := range found {
		if l.A == d.ID {
			links = append(links, link{l.AIf, l.B, names[l.B]})
		} else if l.B == d.ID {
			links = append(links, link{l.BIf, l.A, names[l.A]})
		}
	}
	drawn, err := s.store.MapPortLinks(ctx, d.ID)
	if err != nil {
		return err
	}
	for _, l := range drawn {
		if l.Other != d.ID {
			links = append(links, link{l.IfIndex, l.Other, l.Name})
		}
	}
	for _, l := range links {
		if l.ifx == p.Index {
			if l.other == 0 {
				return no("port_link", "a map shows a link on this port")
			}
			return no("port_link", "the port is the link to "+l.name)
		}
		located[l.other] = located[l.other] || l.ifx != 0
	}
	for _, l := range links {
		if l.ifx == 0 && l.other != 0 && !located[l.other] {
			return no("link_unknown", "the device has a link to "+l.name+", but WatchZit does not know on which port; choose the port of that link on the map")
		}
	}
	if p.OperUp && len(onPort) == 0 {
		return no("port_unseen", "something is connected to the port, but WatchZit does not see what (no MAC address in the device's table)")
	}
	return nil
}

// sameHost compares two device addresses.
func sameHost(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }
