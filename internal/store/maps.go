package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Map is a network diagram.
type Map struct {
	ID        int64
	Name      string
	Notes     string
	Devices   int
	Status    string // worst status of its devices (submaps included)
	UpdatedAt time.Time
}

// Map node kinds.
const (
	NodeDevice = "device"
	NodeSubmap = "submap"
	NodeLabel  = "label"
	NodeItem   = "item" // something not monitored: patch panel, internet, building …
	NodeRack   = "rack"
	NodeHost   = "host" // a hypervisor host with its virtual machines inside
)

// LinkKinds are the cable and connection kinds.
var LinkKinds = []string{"ethernet", "fiber", "fiber-sm", "dac", "wireless", "vpn", "vxlan", "ha", "wan", "serial", "power"}

// LinkRoutes are the ways a link is drawn through its bend points.
var LinkRoutes = []string{"straight", "ortho", "diagonal", "curve"}

// MapNode is a device, a submap, a passive item, a rack or a text.
type MapNode struct {
	ID       int64   `json:"id"`
	Kind     string  `json:"kind"`
	DeviceID int64   `json:"device,omitempty"`
	SubmapID int64   `json:"submap,omitempty"`
	Label    string  `json:"label,omitempty"`
	X        float64 `json:"x"`
	Y        float64 `json:"y"`
	Icon     string  `json:"icon,omitempty"`   // "lib:<name>", "asset:<id>" or "" (kind symbol)
	Size     float64 `json:"size,omitempty"`   // shown width (0 = default)
	Parent   int64   `json:"parent,omitempty"` // rack it is mounted in, or hypervisor host it runs on
	U        int     `json:"u,omitempty"`      // rack: height in units; mounted: lowest unit; on a host: its place
	// RackH, RackW and RackX size a mounted node: its height in units (0:
	// the picture's), the parts the rack's width is split into (0, 1: the
	// whole width; 2–4: side by side) and which of them it takes (0 = left).
	RackH int `json:"rack_h,omitempty"`
	RackW int `json:"rack_w,omitempty"`
	RackX int `json:"rack_x,omitempty"`
	// HostDevice is the physical server a hypervisor host (kind host) runs on.
	HostDevice int64 `json:"host_device,omitempty"`
	// HostDevices are more physical servers of a hypervisor cluster.
	HostDevices []int64 `json:"host_devices,omitempty"`
	// AutoVMs: the host shows the machines its hypervisor runs by itself.
	AutoVMs bool `json:"auto_vms,omitempty"`
	// Auto: the map added the device by itself (a link of it was found).
	Auto bool `json:"auto,omitempty"`
}

// MapLink connects two nodes, optionally port to port (ifIndex for the
// traffic, slot for the port on the picture).
type MapLink struct {
	ID     int64        `json:"id"`
	A      int64        `json:"a"`
	B      int64        `json:"b"`
	AIf    int          `json:"a_if,omitempty"`
	BIf    int          `json:"b_if,omitempty"`
	ASlot  int          `json:"a_slot,omitempty"`
	BSlot  int          `json:"b_slot,omitempty"`
	Kind   string       `json:"kind"`
	Label  string       `json:"label,omitempty"`
	Route  string       `json:"route,omitempty"`
	Points [][2]float64 `json:"points,omitempty"`
	VLANs  []PortVLAN   `json:"vlans,omitempty"` // set by hand
	VNI    int          `json:"vni,omitempty"`   // VXLAN VNI set by hand
	Auto   bool         `json:"auto,omitempty"`  // added by the map itself from what the devices report
}

// MapBackground is a picture under the map.
type MapBackground struct {
	Asset   int64   `json:"asset,omitempty"` // 0 = the dotted grid
	X       float64 `json:"x"`
	Y       float64 `json:"y"`
	W       float64 `json:"w"`
	Opacity float64 `json:"opacity"`
}

// MapLayout is what the editor saves: nodes with client ids (new nodes
// have ids ≤ 0) and links that refer to them.
type MapLayout struct {
	Nodes      []MapNode      `json:"nodes"`
	Links      []MapLink      `json:"links"`
	Background *MapBackground `json:"background,omitempty"`
	HA         []MapHA        `json:"ha,omitempty"`
	// SeenLink and SeenNode: the highest ids the editor loaded (what it saves
	// without an automatic link or device of those was removed by hand).
	SeenLink int64 `json:"seen_link,omitempty"`
	SeenNode int64 `json:"seen_node,omitempty"`
	// Rev is the state of the map (how often a person saved it) that was
	// loaded; saving something made from another one is refused (see
	// ErrMapChanged). nil: not compared (an editor from before 1.16).
	Rev *int64 `json:"rev,omitempty"`
}

// ErrMapChanged: somebody else saved the map since it was loaded.
var ErrMapChanged = errors.New("somebody else saved this map in the meantime")

// MapHA is a HA group on a map: nodes that stand in for each other.
type MapHA struct {
	ID    int64   `json:"id"`
	Name  string  `json:"name,omitempty"`
	Kind  string  `json:"kind"`
	Nodes []int64 `json:"nodes"`
}

// HAKinds are the kinds of HA groups.
var HAKinds = []string{"firewall", "router", "switch", "server", "storage", "other"}

// statusRank orders statuses for "worst of" (higher is worse).
var statusRank = map[string]int{StatusPaused: 0, StatusUp: 1, StatusUnknown: 2, StatusWarning: 3, StatusDown: 4}

// Worse returns the worse of two statuses.
func Worse(a, b string) string {
	if statusRank[b] > statusRank[a] {
		return b
	}
	return a
}

// Maps lists the maps with their worst status.
func (s *Store) Maps(ctx context.Context) ([]*Map, error) {
	rows, err := s.db.Query(ctx, `SELECT m.id, m.name, m.notes, m.updated_at,
		(SELECT count(*) FROM map_nodes n WHERE n.map_id=m.id AND n.kind='device') FROM maps m ORDER BY lower(m.name)`)
	if err != nil {
		return nil, err
	}
	var out []*Map
	for rows.Next() {
		m := &Map{}
		if err := rows.Scan(&m.ID, &m.Name, &m.Notes, &m.UpdatedAt, &m.Devices); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	st, err := s.mapStatuses(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range out {
		m.Status = st[m.ID]
	}
	return out, nil
}

// mapStatuses computes the worst device status of every map, following
// submaps (cycles are allowed for navigation and are cut here).
func (s *Store) mapStatuses(ctx context.Context) (map[int64]string, error) {
	rows, err := s.db.Query(ctx, `SELECT n.map_id, n.kind, COALESCE(d.status,''), COALESCE(n.submap_id,0)
		FROM map_nodes n LEFT JOIN devices d ON d.id=n.device_id WHERE n.kind IN ('device','submap')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	direct := map[int64]string{}
	subs := map[int64][]int64{}
	for rows.Next() {
		var mapID, sub int64
		var kind, st string
		if err := rows.Scan(&mapID, &kind, &st, &sub); err != nil {
			return nil, err
		}
		if kind == NodeDevice {
			direct[mapID] = Worse(direct[mapID], st)
		} else {
			subs[mapID] = append(subs[mapID], sub)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[int64]string{}
	var walk func(id int64, seen map[int64]bool) string
	walk = func(id int64, seen map[int64]bool) string {
		if seen[id] {
			return ""
		}
		seen[id] = true
		w := direct[id]
		for _, sub := range subs[id] {
			w = Worse(w, walk(sub, seen))
		}
		return w
	}
	for id := range direct {
		out[id] = walk(id, map[int64]bool{})
	}
	for id := range subs {
		out[id] = walk(id, map[int64]bool{})
	}
	return out, nil
}

// MapByID loads a map.
func (s *Store) MapByID(ctx context.Context, id int64) (*Map, error) {
	ms, err := s.Maps(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.ID == id {
			return m, nil
		}
	}
	return nil, ErrNotFound
}

// CreateMap adds an empty map.
func (s *Store) CreateMap(ctx context.Context, name, notes string) (int64, error) {
	name, err := cleanName(name)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRow(ctx, `INSERT INTO maps(name, notes, created_at, updated_at) VALUES($1,$2,$3,$3) RETURNING id`, name, strings.TrimSpace(notes), s.now()).Scan(&id)
	if isUnique(err) {
		return 0, ErrConflict
	}
	return id, err
}

// UpdateMap renames a map.
func (s *Store) UpdateMap(ctx context.Context, id int64, name, notes string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE maps SET name=$2, notes=$3, updated_at=$4 WHERE id=$1`, id, name, strings.TrimSpace(notes), s.now())
	if isUnique(err) {
		return ErrConflict
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteMap removes a map (devices stay; submap nodes pointing to it go).
func (s *Store) DeleteMap(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM maps WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// MapLayout loads the nodes and links of a map.
func (s *Store) MapLayout(ctx context.Context, id int64) (*MapLayout, error) {
	l := &MapLayout{Nodes: []MapNode{}, Links: []MapLink{}, Background: &MapBackground{}, Rev: new(int64)}
	bg := l.Background
	var asset *int64
	// the state first: a save between the queries is then noticed at the next one
	if err := s.db.QueryRow(ctx, `SELECT bg_asset, bg_x, bg_y, bg_w, bg_opacity, saves FROM maps WHERE id=$1`, id).Scan(&asset, &bg.X, &bg.Y, &bg.W, &bg.Opacity, l.Rev); err != nil {
		return nil, notFound(err)
	}
	if asset != nil {
		bg.Asset = *asset
	}
	rows, err := s.db.Query(ctx, `SELECT id, kind, COALESCE(device_id,0), COALESCE(submap_id,0), label, x, y, icon, size, COALESCE(parent,0), u, COALESCE(host_device,0),
		COALESCE((SELECT array_agg(x) FROM unnest(host_devices) x WHERE EXISTS (SELECT 1 FROM devices WHERE devices.id=x)), '{}'), auto_vms, auto, rack_h, rack_w, rack_x FROM map_nodes WHERE map_id=$1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n MapNode
		if err := rows.Scan(&n.ID, &n.Kind, &n.DeviceID, &n.SubmapID, &n.Label, &n.X, &n.Y, &n.Icon, &n.Size, &n.Parent, &n.U, &n.HostDevice, &n.HostDevices, &n.AutoVMs, &n.Auto, &n.RackH, &n.RackW, &n.RackX); err != nil {
			rows.Close()
			return nil, err
		}
		l.Nodes = append(l.Nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.db.Query(ctx, `SELECT id, a_node, b_node, COALESCE(a_if,0), COALESCE(b_if,0), a_slot, b_slot, kind, label, route, points, vlans, vni, auto FROM map_links WHERE map_id=$1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k MapLink
		var pts, vls []byte
		if err := rows.Scan(&k.ID, &k.A, &k.B, &k.AIf, &k.BIf, &k.ASlot, &k.BSlot, &k.Kind, &k.Label, &k.Route, &pts, &vls, &k.VNI, &k.Auto); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(pts, &k.Points)
		_ = json.Unmarshal(vls, &k.VLANs)
		l.Links = append(l.Links, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// a member whose device was deleted is no member any more
	has, err := s.db.Query(ctx, `SELECT g.id, g.name, g.kind, m.nodes FROM map_ha g CROSS JOIN LATERAL (SELECT array_agg(u.node ORDER BY u.o) AS nodes
		FROM unnest(g.nodes) WITH ORDINALITY AS u(node, o) WHERE EXISTS (SELECT 1 FROM map_nodes n WHERE n.id=u.node AND n.map_id=g.map_id)) m
		WHERE g.map_id=$1 AND m.nodes IS NOT NULL ORDER BY g.id`, id)
	if err != nil {
		return nil, err
	}
	defer has.Close()
	for has.Next() {
		var g MapHA
		if err := has.Scan(&g.ID, &g.Name, &g.Kind, &g.Nodes); err != nil {
			return nil, err
		}
		l.HA = append(l.HA, g)
	}
	return l, has.Err()
}

func cleanLabel(s string, n int) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > n || strings.ContainsAny(s, "\x00\r\n\t") {
		return "", errors.New("labels must be short and on one line")
	}
	return s, nil
}

// coordinates far outside any sensible drawing are refused
const mapLimit = 1e6

func intPtr(i int) *int {
	if i <= 0 {
		return nil
	}
	return &i
}

func badCoord(vs ...float64) bool {
	for _, v := range vs {
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > mapLimit {
			return true
		}
	}
	return false
}

var iconRE = regexp.MustCompile(`^(lib:[a-z0-9-]{1,40}|asset:[0-9]{1,18})?$`)

func oneOf(v string, list []string, def string) string {
	for _, x := range list {
		if x == v {
			return v
		}
	}
	return def
}

// SaveMapLayout replaces the nodes, links and HA groups of a map with the
// editor's state. Those of this map keep their ids (an open problem of a HA
// group, what an open editor has seen); others get new ones. It returns the
// saved layout with the real ids.
func (s *Store) SaveMapLayout(ctx context.Context, mapID int64, in *MapLayout) (*MapLayout, error) {
	return s.saveMap(ctx, mapID, in, true)
}

// SaveAutoMap is SaveMapLayout for what the map adds by itself: an open
// editor does not take it for the work of another person.
func (s *Store) SaveAutoMap(ctx context.Context, mapID int64, in *MapLayout) (*MapLayout, error) {
	return s.saveMap(ctx, mapID, in, false)
}

func (s *Store) saveMap(ctx context.Context, mapID int64, in *MapLayout, person bool) (out *MapLayout, err error) {
	err = again(func() error { out, err = s.saveMapOnce(ctx, mapID, in, person); return err })
	return out, err
}

func (s *Store) saveMapOnce(ctx context.Context, mapID int64, in *MapLayout, person bool) (*MapLayout, error) {
	if len(in.Nodes) > 2000 || len(in.Links) > 5000 {
		return nil, errors.New("the map is too large (at most 2000 nodes and 5000 links)")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var rev int64
	if err := tx.QueryRow(ctx, `SELECT saves FROM maps WHERE id=$1 FOR UPDATE`, mapID).Scan(&rev); err != nil {
		return nil, notFound(err)
	}
	if in.Rev != nil && *in.Rev != rev {
		return &MapLayout{Rev: &rev}, ErrMapChanged
	}
	oldAutoLinks, oldAutoNodes, err := autoBefore(ctx, tx, mapID, in.SeenLink, in.SeenNode)
	if err != nil {
		return nil, err
	}
	// nodes that belong to this map now
	old, err := mapIDs(ctx, tx, `SELECT id FROM map_nodes WHERE map_id=$1`, mapID)
	if err != nil {
		return nil, err
	}
	// parents are set in a second pass, after every node has its real id
	if _, err := tx.Exec(ctx, `UPDATE map_nodes SET parent=NULL WHERE map_id=$1`, mapID); err != nil {
		return nil, err
	}
	kinds := map[int64]string{}
	stay, stayDev := []int64{}, []int64{}
	for _, n := range in.Nodes {
		kinds[n.ID] = n.Kind
		if n.Kind != NodeDevice {
			n.DeviceID = 0
		}
		stay, stayDev = append(stay, n.ID), append(stayDev, n.DeviceID)
	}
	// what is gone goes first, and a node gives its device free before
	// another one takes it: a device is on a map only once
	if _, err := tx.Exec(ctx, `DELETE FROM map_nodes WHERE map_id=$1 AND id <> ALL($2)`, mapID, stay); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE map_nodes n SET kind='item', device_id=NULL FROM unnest($2::bigint[], $3::bigint[]) AS m(id, dev)
		WHERE n.map_id=$1 AND n.id=m.id AND n.device_id <> m.dev`, mapID, stay, stayDev); err != nil {
		return nil, err
	}
	ids := map[int64]int64{} // client id → real id
	keep := map[int64]bool{}
	out := &MapLayout{Nodes: []MapNode{}, Links: []MapLink{}}
	devices := map[int64]bool{}
	for _, n := range in.Nodes {
		if badCoord(n.X, n.Y, n.Size) || n.Size < 0 || n.Size > 5000 {
			return nil, errors.New("a node lies outside the map")
		}
		if n.Label, err = cleanLabel(n.Label, 200); err != nil {
			return nil, err
		}
		if !iconRE.MatchString(n.Icon) {
			return nil, errors.New("unknown picture")
		}
		var dev, sub, hostDev *int64
		if n.Kind != NodeHost {
			n.HostDevice, n.HostDevices, n.AutoVMs = 0, nil, false
		}
		switch n.Kind {
		case NodeDevice:
			if devices[n.DeviceID] {
				return nil, errors.New("a device can be on a map only once")
			}
			devices[n.DeviceID] = true
			dev, n.SubmapID = &n.DeviceID, 0
		case NodeSubmap:
			sub, n.DeviceID = &n.SubmapID, 0
		case NodeLabel:
			n.DeviceID, n.SubmapID, n.Icon = 0, 0, ""
			if n.Label == "" {
				continue
			}
		case NodeItem:
			n.DeviceID, n.SubmapID = 0, 0
		case NodeRack:
			n.DeviceID, n.SubmapID, n.Icon, n.Parent = 0, 0, "", 0
			if n.U < 1 || n.U > 60 {
				return nil, errors.New("a rack has 1–60 units")
			}
		case NodeHost:
			n.DeviceID, n.SubmapID, n.Parent, n.U = 0, 0, 0, 0
			if n.HostDevice <= 0 {
				return nil, errors.New("choose the physical server of each hypervisor")
			}
			hostDev = &n.HostDevice
			// more servers of a cluster: each once, not the first, at most 32
			var more []int64
			for _, d := range n.HostDevices {
				if d > 0 && d != n.HostDevice && !slices.Contains(more, d) && len(more) < 32 {
					more = append(more, d)
				}
			}
			n.HostDevices = more
		default:
			return nil, errors.New("unknown node kind")
		}
		if n.Parent != 0 {
			switch {
			case kinds[n.Parent] == NodeHost:
				if n.Kind != NodeDevice && n.Kind != NodeItem || n.U < 0 || n.U > 1000 {
					return nil, errors.New("only devices and items run on a hypervisor host")
				}
			case kinds[n.Parent] != NodeRack || n.U < 1 || n.U > 60:
				return nil, errors.New("a mounted device needs a rack and a unit")
			}
		} else if n.Kind != NodeRack {
			n.U = 0
		}
		if n.Parent == 0 || kinds[n.Parent] != NodeRack {
			n.RackH, n.RackW, n.RackX = 0, 0, 0
		} else {
			if n.RackW <= 1 {
				n.RackW = 0
			}
			if n.RackH < 0 || n.RackH > 20 || n.RackW > 4 || n.RackX < 0 || n.RackX >= max(n.RackW, 1) {
				return nil, errors.New("a device in a rack takes 1–20 units and a quarter to all of its width")
			}
		}
		var real int64
		if old[n.ID] && !keep[n.ID] {
			_, err = tx.Exec(ctx, `UPDATE map_nodes SET kind=$2, device_id=$3, submap_id=$4, label=$5, x=$6, y=$7, icon=$8, size=$9, u=$10, host_device=$11, host_devices=$12, auto_vms=$13, auto=$14, rack_h=$15, rack_w=$16, rack_x=$17 WHERE id=$1`,
				n.ID, n.Kind, dev, sub, n.Label, n.X, n.Y, n.Icon, n.Size, n.U, hostDev, hostDevs(n.HostDevices), n.AutoVMs, n.Auto, n.RackH, n.RackW, n.RackX)
			real = n.ID
		} else {
			err = tx.QueryRow(ctx, `INSERT INTO map_nodes(map_id, kind, device_id, submap_id, label, x, y, icon, size, u, host_device, host_devices, auto_vms, auto, rack_h, rack_w, rack_x) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
				mapID, n.Kind, dev, sub, n.Label, n.X, n.Y, n.Icon, n.Size, n.U, hostDev, hostDevs(n.HostDevices), n.AutoVMs, n.Auto, n.RackH, n.RackW, n.RackX).Scan(&real)
		}
		if isFK(err) {
			return nil, errors.New("a device or map on the map no longer exists")
		}
		if err != nil {
			return nil, err
		}
		ids[n.ID] = real
		keep[real] = true
		n.ID = real
		out.Nodes = append(out.Nodes, n)
	}
	for i := range out.Nodes {
		n := &out.Nodes[i]
		if n.Parent == 0 {
			continue
		}
		p, ok := ids[n.Parent]
		if !ok {
			return nil, errors.New("a mounted device needs a rack and a unit")
		}
		n.Parent = p
		if _, err := tx.Exec(ctx, `UPDATE map_nodes SET parent=$2 WHERE id=$1`, n.ID, p); err != nil {
			return nil, err
		}
	}
	for id := range old {
		if !keep[id] {
			if _, err := tx.Exec(ctx, `DELETE FROM map_nodes WHERE id=$1`, id); err != nil {
				return nil, err
			}
		}
	}
	// links of this map that are still there (those of deleted nodes are not)
	oldLinks, err := mapIDs(ctx, tx, `SELECT id FROM map_links WHERE map_id=$1`, mapID)
	if err != nil {
		return nil, err
	}
	stay = []int64{}
	for _, k := range in.Links {
		stay = append(stay, k.ID)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM map_links WHERE map_id=$1 AND id <> ALL($2)`, mapID, stay); err != nil {
		return nil, err
	}
	for _, k := range in.Links {
		a, okA := ids[k.A]
		b, okB := ids[k.B]
		if !okA || !okB || a == b {
			return nil, errors.New("a link must connect two nodes of the map")
		}
		k.Kind = oneOf(k.Kind, LinkKinds, "ethernet")
		k.Route = oneOf(k.Route, LinkRoutes, "straight")
		if k.Label, err = cleanLabel(k.Label, 100); err != nil {
			return nil, err
		}
		if k.AIf < 0 || k.BIf < 0 || k.ASlot < 0 || k.BSlot < 0 || k.ASlot > 1000 || k.BSlot > 1000 {
			return nil, errors.New("invalid interface")
		}
		if len(k.Points) > 50 {
			return nil, errors.New("a link can have at most 50 bends")
		}
		if k.VLANs, err = cleanLinkVLANs(k.VLANs); err != nil {
			return nil, err
		}
		if k.VNI < 0 || k.VNI > MaxVNI {
			return nil, errors.New("a VXLAN VNI is a number from 1 to 16777215")
		}
		vls, _ := json.Marshal(k.VLANs)
		for _, p := range k.Points {
			if badCoord(p[0], p[1]) {
				return nil, errors.New("a node lies outside the map")
			}
		}
		pts := []byte("[]")
		if len(k.Points) > 0 {
			pts, _ = json.Marshal(k.Points)
		}
		k.A, k.B = a, b
		args := []any{a, b, intPtr(k.AIf), intPtr(k.BIf), k.ASlot, k.BSlot, k.Kind, k.Label, k.Route, pts, vls, k.VNI, k.Auto}
		if oldLinks[k.ID] {
			delete(oldLinks, k.ID) // an id sent twice is used once
			_, err = tx.Exec(ctx, `UPDATE map_links SET a_node=$2, b_node=$3, a_if=$4, b_if=$5, a_slot=$6, b_slot=$7, kind=$8, label=$9, route=$10, points=$11, vlans=$12, vni=$13, auto=$14 WHERE id=$1`, append([]any{k.ID}, args...)...)
		} else {
			err = tx.QueryRow(ctx, `INSERT INTO map_links(map_id, a_node, b_node, a_if, b_if, a_slot, b_slot, kind, label, route, points, vlans, vni, auto) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`,
				append([]any{mapID}, args...)...).Scan(&k.ID)
		}
		if err != nil {
			return nil, err
		}
		out.Links = append(out.Links, k)
	}
	if err := rememberRemoved(ctx, tx, mapID, oldAutoLinks, oldAutoNodes, out); err != nil {
		return nil, err
	}
	// HA groups: two or more devices, items or hypervisors, each in one group
	if len(in.HA) > 100 {
		return nil, errors.New("a map can have at most 100 HA groups")
	}
	stay = []int64{}
	for _, g := range in.HA {
		stay = append(stay, g.ID)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM map_ha WHERE map_id=$1 AND id <> ALL($2)`, mapID, stay); err != nil {
		return nil, err
	}
	oldHA, err := mapIDs(ctx, tx, `SELECT id FROM map_ha WHERE map_id=$1`, mapID)
	if err != nil {
		return nil, err
	}
	inGroup := map[int64]bool{}
	for _, g := range in.HA {
		if g.Name, err = cleanLabel(g.Name, 100); err != nil {
			return nil, err
		}
		if !slices.Contains(HAKinds, g.Kind) {
			return nil, errors.New("unknown kind of HA group")
		}
		var nodes []int64
		for _, c := range g.Nodes {
			real, ok := ids[c]
			k := kinds[c]
			if !ok || (k != NodeDevice && k != NodeItem && k != NodeHost) {
				return nil, errors.New("a HA group holds devices, items or hypervisors of the map")
			}
			if inGroup[real] {
				return nil, errors.New("a device can be in one HA group only")
			}
			inGroup[real] = true
			nodes = append(nodes, real)
		}
		// one whose other members were deleted does not keep the map from
		// being saved; the editor leaves it out at its next save
		if len(nodes) < 2 && (len(nodes) == 0 || !oldHA[g.ID]) || len(nodes) > 16 {
			return nil, errors.New("a HA group has 2–16 members")
		}
		g.Nodes = nodes
		if oldHA[g.ID] {
			delete(oldHA, g.ID)
			_, err = tx.Exec(ctx, `UPDATE map_ha SET name=$2, kind=$3, nodes=$4 WHERE id=$1`, g.ID, g.Name, g.Kind, nodes)
		} else {
			err = tx.QueryRow(ctx, `INSERT INTO map_ha(map_id, name, kind, nodes) VALUES($1,$2,$3,$4) RETURNING id`, mapID, g.Name, g.Kind, nodes).Scan(&g.ID)
		}
		if err != nil {
			return nil, err
		}
		out.HA = append(out.HA, g)
	}
	if bg := in.Background; bg != nil {
		if badCoord(bg.X, bg.Y, bg.W) || bg.W < 10 || bg.Opacity < 0 || bg.Opacity > 1 {
			return nil, errors.New("invalid background")
		}
		var asset *int64
		if bg.Asset > 0 {
			asset = &bg.Asset
		}
		_, err := tx.Exec(ctx, `UPDATE maps SET bg_asset=$2, bg_x=$3, bg_y=$4, bg_w=$5, bg_opacity=$6 WHERE id=$1`, mapID, asset, bg.X, bg.Y, bg.W, bg.Opacity)
		if isFK(err) {
			return nil, errors.New("unknown picture")
		}
		if err != nil {
			return nil, err
		}
		out.Background = bg
	}
	if person {
		rev++
	}
	out.Rev = &rev
	if _, err := tx.Exec(ctx, `UPDATE maps SET updated_at=$2, saves=$3 WHERE id=$1`, mapID, s.now(), rev); err != nil {
		return nil, err
	}
	return out, tx.Commit(ctx)
}

// mapIDs reads the ids of what belongs to a map: an id an editor sends
// counts only when it is one of them.
func mapIDs(ctx context.Context, tx pgx.Tx, q string, mapID int64) (map[int64]bool, error) {
	rows, err := tx.Query(ctx, q, mapID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

// ---- live data for the map

// LiveDevice is what the map shows about a device.
type LiveDevice struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Address    string     `json:"address"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	WebURL     string     `json:"web,omitempty"`
	WebName    string     `json:"web_name,omitempty"`
	WebLinks   []WebLink  `json:"links,omitempty"`
	ChecksDown int        `json:"down"`
	Checks     int        `json:"checks"`
	Vendor     string     `json:"vendor,omitempty"`
	Tools      []LiveTool `json:"tools,omitempty"` // filled by the console, not for kiosks
	HAState    string     `json:"ha,omitempty"`    // master or backup (VRRP), when the device reports it
	HASince    *time.Time `json:"ha_since,omitempty"`
	// Unreachable: down while a device it depends on is down too (the
	// problem is above it); the map shows it grey.
	Unreachable bool `json:"unreachable,omitempty"`
	// STPRoot: the spanning trees (VLANs; 0 = the only tree) this switch is
	// the root bridge of, of STPTrees it takes part in
	STPRoot  []int `json:"stp_root,omitempty"`
	STPTrees int   `json:"stp_trees,omitempty"`
}

// LiveTool is a tool that opens a device from the map.
type LiveTool struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`           // built-in tool or "custom"
	Port int    `json:"port,omitempty"` // the device's port for it
	User string `json:"user,omitempty"` // the device's sign-in user (never a password)
}

// LivePort is an interface with its latest traffic.
type LivePort struct {
	Name   string     `json:"name"`
	Alias  string     `json:"alias,omitempty"`
	Speed  int64      `json:"speed,omitempty"`
	Up     bool       `json:"up"`
	Admin  bool       `json:"admin"`
	In     *float64   `json:"in,omitempty"`  // bit/s
	Out    *float64   `json:"out,omitempty"` // bit/s
	Check  int64      `json:"check,omitempty"`
	SIn    int32      `json:"sin,omitempty"` // series of in_bps (history in the map panel)
	SOut   int32      `json:"sout,omitempty"`
	Status string     `json:"status,omitempty"` // of the interface check
	VLANs  []PortVLAN `json:"vlans,omitempty"`
	// spanning tree blocks the port: in these trees (0 = the only one), in all it is in
	STP    []int `json:"stp,omitempty"`
	STPAll bool  `json:"stp_all,omitempty"`
	// the role and state of the port in each tree it takes part in
	STPRoles []LiveSTP `json:"stp_roles,omitempty"`
}

// LiveSTP is the role and state of a port in one spanning tree (VLAN 0: the only tree).
type LiveSTP struct {
	VLAN  int    `json:"vlan"`
	Role  string `json:"role"`
	State string `json:"state,omitempty"`
}

// MapLive is the state of everything on a map, refreshed by the browser.
type MapLive struct {
	Devices map[int64]*LiveDevice       `json:"devices"`
	Ports   map[int64]map[int]*LivePort `json:"ports"`             // device → ifIndex → port
	Maps    map[int64]string            `json:"maps"`              // submap → worst status
	VLANs   map[int]string              `json:"vlans,omitempty"`   // VLAN → name (may be empty)
	Tunnels []LiveTunnel                `json:"tunnels,omitempty"` // VXLAN tunnels between devices of the map
	VMs     map[int64][]LiveVM          `json:"vms,omitempty"`     // hypervisor host node → the machines it runs
}

// DevicePorts lists the interfaces of devices with their latest traffic.
func (s *Store) DevicePorts(ctx context.Context, ids []int64) (map[int64]map[int]*LivePort, error) {
	out := map[int64]map[int]*LivePort{}
	rows, err := s.db.Query(ctx, `SELECT device_id, if_index, name, alias, descr, speed_bps, oper_up, admin_up FROM device_interfaces WHERE device_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var dev int64
		var idx int
		var name, descr string
		p := &LivePort{}
		if err := rows.Scan(&dev, &idx, &name, &p.Alias, &descr, &p.Speed, &p.Up, &p.Admin); err != nil {
			rows.Close()
			return nil, err
		}
		p.Name = name
		if p.Name == "" {
			p.Name = descr
		}
		if out[dev] == nil {
			out[dev] = map[int]*LivePort{}
		}
		out[dev][idx] = p
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// ports that spanning tree blocks
	if blocked, err := s.STPBlocked(ctx, ids); err == nil {
		for _, dev := range ids {
			for idx, b := range blocked[dev] {
				if p := out[dev][idx]; p != nil {
					p.STP, p.STPAll = b.VLANs, b.All
				}
			}
		}
	}
	if roles, err := s.STPPortRoles(ctx, ids); err == nil {
		for dev, m := range roles {
			for idx, r := range m {
				if p := out[dev][idx]; p != nil {
					p.STPRoles = r
				}
			}
		}
	}
	// traffic from the interface checks
	rows, err = s.db.Query(ctx, `SELECT device_id, id, type, params, last_values, status, last_text, paused,
		COALESCE((SELECT s.id FROM series s WHERE s.check_id=checks.id AND s.metric='in_bps'),0), COALESCE((SELECT s.id FROM series s WHERE s.check_id=checks.id AND s.metric='out_bps'),0)
		FROM checks WHERE type IN ($1, $3) AND device_id = ANY($2)`, CheckSNMPIf, ids, CheckAgentNet)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var dev, id int64
		var rawP, rawV []byte
		var typ, status, text string
		var paused bool
		var sin, sout int32
		if err := rows.Scan(&dev, &id, &typ, &rawP, &rawV, &status, &text, &paused, &sin, &sout); err != nil {
			return nil, err
		}
		var p CheckParams
		var v map[string]float64
		_ = json.Unmarshal(rawP, &p)
		_ = json.Unmarshal(rawV, &v)
		if p.IfGone {
			continue // the port at its index is another one
		}
		if out[dev] == nil {
			out[dev] = map[int]*LivePort{}
		}
		lp := out[dev][p.IfIndex]
		if lp == nil {
			lp = &LivePort{Name: p.IfName, Up: status == StatusUp, Admin: true}
			out[dev][p.IfIndex] = lp
		}
		// the interface check reads the port's state every run, the interface
		// list only at a device refresh: the check's latest result wins
		if typ == CheckSNMPIf && !paused && (status == StatusUp || status == StatusDown) {
			off := strings.HasPrefix(text, "disabled")
			lp.Admin, lp.Up = !off, status == StatusUp && !off
		}
		lp.Check = id
		lp.SIn, lp.SOut = sin, sout
		lp.Status = status
		if paused {
			lp.Status = StatusPaused
		}
		if x, ok := v["in_bps"]; ok {
			lp.In = &x
		}
		if x, ok := v["out_bps"]; ok {
			lp.Out = &x
		}
	}
	return out, rows.Err()
}

// MapLiveData returns the live state of the devices and submaps on a map.
func (s *Store) MapLiveData(ctx context.Context, l *MapLayout) (*MapLive, error) {
	live := &MapLive{Devices: map[int64]*LiveDevice{}, Ports: map[int64]map[int]*LivePort{}, Maps: map[int64]string{}}
	var ids []int64
	for _, n := range l.Nodes {
		if n.Kind == NodeDevice {
			ids = append(ids, n.DeviceID)
		} else if n.Kind == NodeHost && n.HostDevice > 0 {
			ids = append(ids, n.HostDevice)
			ids = append(ids, n.HostDevices...)
		}
	}
	if len(ids) > 0 {
		rows, err := s.db.Query(ctx, `SELECT d.id, d.name, d.address, d.kind, d.status, d.web_url, d.web_name, d.web_links, COALESCE(d.facts->>'vendor',''),
			(SELECT count(*) FROM checks c WHERE c.device_id=d.id), (SELECT count(*) FROM checks c WHERE c.device_id=d.id AND c.status='down' AND NOT c.paused), d.ha_state, d.ha_changed,
			d.status = 'down' AND EXISTS (WITH RECURSIVE up(id, n) AS (SELECT d.parent_id, 1 UNION ALL SELECT p.parent_id, up.n + 1 FROM devices p JOIN up ON p.id = up.id WHERE up.n < 20 AND p.parent_id IS NOT NULL)
				SELECT 1 FROM up JOIN devices x ON x.id = up.id WHERE x.status = 'down')
			FROM devices d WHERE d.id = ANY($1)`, ids)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			d := &LiveDevice{}
			var links []byte
			if err := rows.Scan(&d.ID, &d.Name, &d.Address, &d.Kind, &d.Status, &d.WebURL, &d.WebName, &links, &d.Vendor, &d.Checks, &d.ChecksDown, &d.HAState, &d.HASince, &d.Unreachable); err != nil {
				rows.Close()
				return nil, err
			}
			_ = json.Unmarshal(links, &d.WebLinks)
			live.Devices[d.ID] = d
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		var err2 error
		if live.Ports, err2 = s.DevicePorts(ctx, ids); err2 != nil {
			return nil, err2
		}
		if roots, err := s.STPRoots(ctx, ids); err == nil {
			for id, r := range roots {
				if d := live.Devices[id]; d != nil {
					d.STPRoot, d.STPTrees = r.VLANs, r.Trees
				}
			}
		}
		if live.VLANs, err2 = s.portVLANs(ctx, ids, live.Ports); err2 != nil {
			return nil, err2
		}
		if live.Tunnels, err2 = s.mapTunnels(ctx, live.Devices); err2 != nil {
			return nil, err2
		}
		if live.VMs, err2 = s.mapVMs(ctx, l, live.Devices); err2 != nil {
			return nil, err2
		}
	}
	st, err := s.mapStatuses(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range l.Nodes {
		if n.Kind == NodeSubmap {
			live.Maps[n.SubmapID] = st[n.SubmapID]
		}
	}
	return live, nil
}

// hostDevs is the cluster servers as stored (never NULL).
func hostDevs(ids []int64) []int64 {
	if ids == nil {
		return []int64{}
	}
	return ids
}
