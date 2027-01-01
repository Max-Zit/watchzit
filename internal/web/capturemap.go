package web

import (
	"context"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/max-zit/watchzit/internal/capture"
	"github.com/max-zit/watchzit/internal/store"
)

// The map from a capture draws only what the capture shows, never a cable
// it cannot know:
//   - the capture point (an item for the machine the capture was taken on)
//     linked to the switch that announced itself there with LLDP or CDP,
//     the link named with the switch's port and VLAN;
//   - links from the capture point to the other LLDP / CDP neighbours, each
//     named with the port it announced;
//   - the spanning tree root the BPDUs name, as a note at that switch;
//   - the hosts grouped by VLAN under the capture-point switch, without
//     links (a capture never tells the port of a host, not even a mirrored
//     port does).
// Once the hosts are devices, the map's own links (LLDP and MAC tables over
// SNMP) draw the real cables.

// capturedHost is a device added from (or matched to) a captured host.
type capturedHost struct {
	DeviceID int64
	VLAN     int
}

// captureDrawn tells what the map got.
type captureDrawn struct {
	Placed  int    // devices put on the map
	Links   int    // links drawn
	Missing string // the capture-point switch is not a device
}

const (
	capRowStep  = 150.0 // between the rows of a VLAN group
	capColStep  = 130.0 // between hosts in a row
	capPerRow   = 8
	capNoteText = "Spanning tree root"
)

// captureNeighbourDevices maps the LLDP / CDP neighbours that are devices
// to them: by management address, else by a host of the same MAC that is
// a device.
func captureNeighbourDevices(f *store.Captured, byAddr map[string]*store.Device) []int64 {
	hostIP := map[string]string{}
	for _, h := range f.Hosts {
		if len(h.IPs) > 0 {
			hostIP[h.MAC] = strings.ToLower(h.IPs[0])
		}
	}
	out := make([]int64, len(f.Neighbours))
	for i, n := range f.Neighbours {
		if dv := byAddr[strings.ToLower(n.Address)]; n.Address != "" && dv != nil {
			out[i] = dv.ID
		} else if dv := byAddr[hostIP[n.MAC]]; hostIP[n.MAC] != "" && dv != nil {
			out[i] = dv.ID
		}
	}
	return out
}

// capturePoint picks the neighbour the capture was taken on: a switch that
// sent LLDP (switches do not pass LLDP on, so it is the one the capture
// machine is plugged into), else a switch that sent CDP (switches of other
// makes pass CDP on), else the first LLDP neighbour, else the first one.
func capturePoint(ns []capture.Neighbour) int {
	isSwitch := func(n capture.Neighbour) bool {
		return strings.Contains(n.Caps, "bridge") || strings.Contains(n.Caps, "switch")
	}
	for _, ok := range []func(capture.Neighbour) bool{
		func(n capture.Neighbour) bool { return n.Via == "LLDP" && isSwitch(n) },
		isSwitch,
		func(n capture.Neighbour) bool { return n.Via == "LLDP" },
		func(capture.Neighbour) bool { return true },
	} {
		for i, n := range ns {
			if ok(n) {
				return i
			}
		}
	}
	return -1
}

// neighbourLabel names a link to a neighbour: its port, and the VLAN.
func neighbourLabel(n capture.Neighbour) string {
	l := n.Port
	// a port ID that is a MAC address says less than the description
	if _, err := net.ParseMAC(l); (l == "" || err == nil) && n.PortDesc != "" {
		l = truncateRunes(n.PortDesc, 32)
	}
	if n.VLAN > 0 {
		if l != "" {
			l += " · "
		}
		l += "VLAN " + strconv.Itoa(n.VLAN)
	}
	return l
}

// drawCaptured puts the capture point, the neighbours and the hosts on a
// map. Nodes and links that are there already stay as they are.
func (s *Server) drawCaptured(ctx context.Context, mapID int64, hosts []capturedHost, f *store.Captured, lang string) (res captureDrawn, err error) {
	err = mapAgain(func() error { res, err = s.drawCapturedOnce(ctx, mapID, hosts, f, lang); return err })
	return res, err
}

func (s *Server) drawCapturedOnce(ctx context.Context, mapID int64, hosts []capturedHost, f *store.Captured, lang string) (captureDrawn, error) {
	var res captureDrawn
	l, err := s.store.MapLayout(ctx, mapID)
	if err != nil {
		return res, err
	}
	byAddr, err := s.devicesByAddress(ctx)
	if err != nil {
		return res, err
	}
	next := int64(-1)
	changed := false
	nodeOf := map[int64]*store.MapNode{} // device → its node
	index := func() {
		nodeOf = map[int64]*store.MapNode{}
		for i := range l.Nodes {
			if n := &l.Nodes[i]; n.Kind == store.NodeDevice {
				if _, ok := nodeOf[n.DeviceID]; !ok {
					nodeOf[n.DeviceID] = n
				}
			}
		}
	}
	index()
	add := func(n store.MapNode) *store.MapNode {
		n.ID = next
		n.X, n.Y = math.Round(n.X), math.Round(n.Y)
		next--
		l.Nodes = append(l.Nodes, n)
		changed = true
		index()
		return &l.Nodes[len(l.Nodes)-1]
	}
	byID := func(id int64) *store.MapNode {
		for i := range l.Nodes {
			if l.Nodes[i].ID == id {
				return &l.Nodes[i]
			}
		}
		return nil
	}
	linked := func(a, b int64) bool {
		for _, k := range l.Links {
			if (k.A == a && k.B == b) || (k.A == b && k.B == a) {
				return true
			}
		}
		return false
	}
	// place puts a device on the map at (x, y), or the nearest free spot.
	place := func(dev int64, x, y float64, near *store.MapNode) *store.MapNode {
		if n := nodeOf[dev]; n != nil {
			return n
		}
		if !spotFree(l, x, y) {
			x, y = freeSpotNear(l, &store.MapNode{X: x, Y: y, Parent: near.Parent})
		}
		res.Placed++
		return add(store.MapNode{Kind: store.NodeDevice, DeviceID: dev, X: x, Y: y})
	}

	nbDev := captureNeighbourDevices(f, byAddr)
	cp := capturePoint(f.Neighbours)
	// where it starts: the capture-point switch on the map, else after the
	// last node, else the middle
	start := &store.MapNode{}
	if len(l.Nodes) > 0 {
		last := l.Nodes[len(l.Nodes)-1]
		start.X, start.Y = freeSpotNear(l, &last)
	}
	var sw *store.MapNode
	if cp >= 0 && nbDev[cp] != 0 {
		sw = place(nbDev[cp], start.X, start.Y, start)
	} else if cp >= 0 {
		res.Missing = f.Neighbours[cp].Name
		if res.Missing == "" {
			res.Missing = f.Neighbours[cp].MAC
		}
	}
	anchor := start
	if sw != nil {
		anchor = sw
	}
	anchorID := anchor.ID
	var pointID int64

	// the capture point and its links to the neighbours that are devices
	if cp >= 0 {
		label := translate(lang, "Capture point")
		var point *store.MapNode
		for i := range l.Nodes {
			if n := &l.Nodes[i]; n.Kind == store.NodeItem && (n.Label == label || n.Label == "Capture point") {
				point = n
				break
			}
		}
		if point == nil {
			a := byID(anchorID)
			if a == nil {
				a = anchor
			}
			x, y := a.X-170, a.Y-170
			if !spotFree(l, x, y) {
				x, y = freeSpotNear(l, a)
			}
			point = add(store.MapNode{Kind: store.NodeItem, Icon: "lib:laptop", Label: label, X: x, Y: y})
		}
		pointID = point.ID
		order := []int{cp}
		for i := range f.Neighbours {
			if i != cp {
				order = append(order, i)
			}
		}
		col := 0
		for _, i := range order {
			if nbDev[i] == 0 {
				continue
			}
			p := byID(pointID)
			nn := nodeOf[nbDev[i]]
			if nn == nil {
				col++
				nn = place(nbDev[i], p.X-float64(col)*(capColStep+20), p.Y, p) // a row to the left of the capture point
			}
			if !linked(pointID, nn.ID) {
				l.Links = append(l.Links, store.MapLink{ID: next, A: pointID, B: nn.ID, Kind: "ethernet", Route: "straight", Label: neighbourLabel(f.Neighbours[i])})
				next--
				res.Links++
				changed = true
			}
		}
	}

	// the hosts by VLAN under the capture-point switch (or the start)
	skip := map[int64]bool{}
	for _, d := range nbDev {
		skip[d] = true
	}
	groups := map[int][]int64{}
	seen := map[int64]bool{}
	for _, h := range hosts {
		if skip[h.DeviceID] || seen[h.DeviceID] || nodeOf[h.DeviceID] != nil {
			continue
		}
		seen[h.DeviceID] = true
		groups[h.VLAN] = append(groups[h.VLAN], h.DeviceID)
	}
	var vlanIDs []int
	for v := range groups {
		vlanIDs = append(vlanIDs, v)
	}
	sort.Ints(vlanIDs)
	a := byID(anchorID)
	if a == nil {
		a = anchor
	}
	y := a.Y + 200
	for _, v := range vlanIDs {
		devs := groups[v]
		rows := (len(devs) + capPerRow - 1) / capPerRow
		// a band of free rows below everything near the anchor
		for !bandFree(l, a.X, y, rows) {
			y += capRowStep
		}
		name := translate(lang, "No VLAN tag")
		if v > 0 {
			name = "VLAN " + strconv.Itoa(v)
		}
		width := float64(min(len(devs), capPerRow)-1) * capColStep
		add(store.MapNode{Kind: store.NodeLabel, Label: name, X: a.X - width/2 - 110, Y: y})
		for i, d := range devs {
			x := a.X - width/2 + float64(i%capPerRow)*capColStep
			yy := y + float64(i/capPerRow)*capRowStep
			res.Placed++
			add(store.MapNode{Kind: store.NodeDevice, DeviceID: d, X: x, Y: yy})
		}
		y += float64(rows)*capRowStep + 40
	}
	// The spanning tree roots the BPDUs name, as a note above the root: the
	// capture-point switch when its BPDUs name itself, a device with the
	// root's MAC address, else the capture point with the root's bridge ID.
	macDev := map[string]int64{}
	for _, h := range f.Hosts {
		if len(h.IPs) > 0 {
			if dv := byAddr[strings.ToLower(h.IPs[0])]; dv != nil {
				macDev[h.MAC] = dv.ID
			}
		}
	}
	for i, n := range f.Neighbours {
		if nbDev[i] != 0 {
			for _, m := range []string{n.Chassis, n.MAC} {
				if m != "" && macDev[m] == 0 {
					macDev[m] = nbDev[i]
				}
			}
		}
	}
	type note struct {
		vlans []string
		other []string // bridge IDs of roots that are no device on the map
	}
	notes := map[int64]*note{}
	var order []int64
	for _, r := range f.Roots {
		if r.Root == "" {
			continue
		}
		vlan := ""
		if r.VLAN > 0 {
			vlan = strconv.Itoa(r.VLAN)
		}
		_, mac, _ := strings.Cut(r.Root, "/")
		target, other := int64(0), ""
		switch {
		case sw != nil && r.Root == r.Bridge:
			target = sw.ID
		case macDev[mac] != 0 && nodeOf[macDev[mac]] != nil:
			target = nodeOf[macDev[mac]].ID
		case pointID != 0:
			target, other = pointID, r.Root
		default:
			continue
		}
		if notes[target] == nil {
			notes[target] = &note{}
			order = append(order, target)
		}
		notes[target].vlans = append(notes[target].vlans, vlan)
		if other != "" {
			notes[target].other = append(notes[target].other, other)
		}
	}
	rootText := translate(lang, capNoteText)
	for _, id := range order {
		t := byID(id)
		if t == nil {
			continue
		}
		nt := notes[id]
		text := rootText
		if o := compactStrings(nt.other); len(o) > 0 {
			text += " " + strings.Join(o, ", ")
		}
		if v := compactStrings(nt.vlans); len(v) > 0 {
			if len(v) > 8 {
				v = append(v[:8], "…")
			}
			text += " · VLAN " + strings.Join(v, ", ")
		}
		x, y := t.X, t.Y-75
		has := false
		for _, n := range l.Nodes {
			if n.Kind == store.NodeLabel && strings.HasPrefix(n.Label, rootText) && math.Abs(n.X-x) < 120 && math.Abs(n.Y-y) < 60 {
				has = true
			}
		}
		if !has {
			add(store.MapNode{Kind: store.NodeLabel, Label: text, X: x, Y: y})
		}
	}
	if !changed {
		return res, nil
	}
	l.SeenLink, l.SeenNode = 0, 0 // nothing was removed by hand
	_, err = s.store.SaveMapLayout(ctx, mapID, l)
	return res, err
}

// bandFree reports rows of hosts around x from y on without other nodes.
func bandFree(l *store.MapLayout, x, y float64, rows int) bool {
	half := float64(capPerRow)/2*capColStep + 160
	for _, n := range l.Nodes {
		if n.X > x-half && n.X < x+half && n.Y > y-90 && n.Y < y+float64(rows-1)*capRowStep+90 {
			return false
		}
	}
	return true
}

// compactStrings drops empty and repeated strings, keeping the order.
func compactStrings(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
