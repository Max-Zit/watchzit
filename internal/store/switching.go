package store

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"
)

// Spanning tree, port security and the access points of wireless
// controllers, as the poller reads them.

// STP roles and states.
const (
	STPRoot       = "root"
	STPDesignated = "designated"
	STPAlternate  = "alternate"
	STPBackup     = "backup"
	STPDisabled   = "disabled"
)

// STPTree is one spanning tree of a switch (VLAN 0: the only tree).
type STPTree struct {
	VLAN       int        `json:"vlan"`
	Protocol   string     `json:"protocol"` // STP, RSTP, MSTP, PVST+, Rapid PVST+
	BridgeID   string     `json:"bridge"`   // priority / MAC, e.g. 32768/00:11:22:33:44:55
	RootID     string     `json:"root"`
	RootPort   int        `json:"root_port"` // ifIndex; 0 = this switch is the root
	RootCost   int        `json:"root_cost"`
	TopChanges int64      `json:"changes"`
	LastChange *time.Time `json:"last_change,omitempty"`
	Updated    time.Time  `json:"-"`
	Ports      []STPPort  `json:"ports"`
}

// IsRoot tells whether the switch is the root bridge of the tree.
func (t STPTree) IsRoot() bool { return t.RootPort == 0 && t.RootID != "" && t.RootID == t.BridgeID }

// STPPort is the role and state of a port in a tree.
type STPPort struct {
	IfIndex int    `json:"if"`
	Port    string `json:"-"` // the interface name (read back only)
	Role    string `json:"role"`
	State   string `json:"state"`
}

// Blocked tells whether the port drops traffic in the tree.
func (p STPPort) Blocked() bool {
	return p.Role == STPAlternate || p.Role == STPBackup || p.State == "discarding" || p.State == "blocking"
}

// SetSTP replaces the spanning trees of a device.
func (s *Store) SetSTP(ctx context.Context, deviceID int64, trees []STPTree) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM device_stp WHERE device_id=$1`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_stp_ports WHERE device_id=$1`, deviceID); err != nil {
		return err
	}
	now, seen := s.now(), map[int]bool{}
	for _, t := range trees {
		if t.VLAN < 0 || t.VLAN > 4094 || seen[t.VLAN] {
			continue
		}
		seen[t.VLAN] = true
		if _, err := tx.Exec(ctx, `INSERT INTO device_stp(device_id, vlan_id, protocol, bridge_id, root_id, root_port, root_cost, top_changes, last_change, updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, deviceID, t.VLAN, truncate(t.Protocol, 20), truncate(t.BridgeID, 64), truncate(t.RootID, 64),
			int4(t.RootPort), int4(t.RootCost), t.TopChanges, t.LastChange, now); err != nil {
			return err
		}
		ports := map[int]bool{}
		for _, p := range t.Ports {
			if p.IfIndex <= 0 || p.IfIndex > math.MaxInt32 || ports[p.IfIndex] {
				continue
			}
			ports[p.IfIndex] = true
			if _, err := tx.Exec(ctx, `INSERT INTO device_stp_ports(device_id, vlan_id, if_index, role, state) VALUES($1,$2,$3,$4,$5)`,
				deviceID, t.VLAN, p.IfIndex, truncate(p.Role, 20), truncate(p.State, 20)); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

// DeviceSTP returns the spanning trees of a device with port names.
func (s *Store) DeviceSTP(ctx context.Context, deviceID int64) ([]STPTree, error) {
	rows, err := s.db.Query(ctx, `SELECT vlan_id, protocol, bridge_id, root_id, root_port, root_cost, top_changes, last_change, updated_at
		FROM device_stp WHERE device_id=$1 ORDER BY vlan_id`, deviceID)
	if err != nil {
		return nil, err
	}
	var out []STPTree
	byVLAN := map[int]int{}
	for rows.Next() {
		var t STPTree
		if err := rows.Scan(&t.VLAN, &t.Protocol, &t.BridgeID, &t.RootID, &t.RootPort, &t.RootCost, &t.TopChanges, &t.LastChange, &t.Updated); err != nil {
			rows.Close()
			return nil, err
		}
		byVLAN[t.VLAN] = len(out)
		out = append(out, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	prows, err := s.db.Query(ctx, `SELECT p.vlan_id, p.if_index, p.role, p.state, COALESCE(NULLIF(i.name,''), i.descr, '')
		FROM device_stp_ports p LEFT JOIN device_interfaces i ON i.device_id=p.device_id AND i.if_index=p.if_index
		WHERE p.device_id=$1 ORDER BY p.vlan_id, p.if_index`, deviceID)
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var v int
		var p STPPort
		if err := prows.Scan(&v, &p.IfIndex, &p.Role, &p.State, &p.Port); err != nil {
			return nil, err
		}
		if i, ok := byVLAN[v]; ok {
			out[i].Ports = append(out[i].Ports, p)
		}
	}
	return out, prows.Err()
}

// STPBlocked returns, per device (of ids), the interfaces that spanning tree blocks
// and the trees (VLANs) they are blocked in; all says whether a port is
// blocked in every tree it takes part in.
func (s *Store) STPBlocked(ctx context.Context, ids []int64) (map[int64]map[int]STPBlock, error) {
	rows, err := s.db.Query(ctx, `SELECT device_id, if_index, vlan_id, role, state FROM device_stp_ports WHERE device_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int]STPBlock{}
	for rows.Next() {
		var dev int64
		var idx, vlan int
		var p STPPort
		if err := rows.Scan(&dev, &idx, &vlan, &p.Role, &p.State); err != nil {
			return nil, err
		}
		if out[dev] == nil {
			out[dev] = map[int]STPBlock{}
		}
		b := out[dev][idx]
		b.Trees++
		if p.Blocked() {
			b.VLANs = append(b.VLANs, vlan)
		}
		out[dev][idx] = b
	}
	for dev, m := range out {
		for idx, b := range m {
			if len(b.VLANs) == 0 {
				delete(m, idx)
				continue
			}
			sort.Ints(b.VLANs)
			b.All = len(b.VLANs) == b.Trees
			m[idx] = b
		}
		if len(m) == 0 {
			delete(out, dev)
		}
	}
	return out, rows.Err()
}

// STPPortRoles returns, per device (of ids) and interface, the role and
// state of the port in each spanning tree, by VLAN.
func (s *Store) STPPortRoles(ctx context.Context, ids []int64) (map[int64]map[int][]LiveSTP, error) {
	rows, err := s.db.Query(ctx, `SELECT device_id, if_index, vlan_id, role, state FROM device_stp_ports WHERE device_id = ANY($1) ORDER BY device_id, if_index, vlan_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int][]LiveSTP{}
	for rows.Next() {
		var dev int64
		var idx int
		var r LiveSTP
		if err := rows.Scan(&dev, &idx, &r.VLAN, &r.Role, &r.State); err != nil {
			return nil, err
		}
		if out[dev] == nil {
			out[dev] = map[int][]LiveSTP{}
		}
		out[dev][idx] = append(out[dev][idx], r)
	}
	return out, rows.Err()
}

// STPRootOf says which spanning trees a switch is the root bridge of.
type STPRootOf struct {
	VLANs []int // 0 = the only tree
	Trees int   // trees the switch takes part in
}

// STPRoots returns, per device (of ids) that takes part in spanning tree,
// the trees it is the root bridge of.
func (s *Store) STPRoots(ctx context.Context, ids []int64) (map[int64]STPRootOf, error) {
	rows, err := s.db.Query(ctx, `SELECT device_id, vlan_id, bridge_id, root_id, root_port FROM device_stp WHERE device_id = ANY($1) ORDER BY device_id, vlan_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]STPRootOf{}
	for rows.Next() {
		var dev int64
		var t STPTree
		if err := rows.Scan(&dev, &t.VLAN, &t.BridgeID, &t.RootID, &t.RootPort); err != nil {
			return nil, err
		}
		r := out[dev]
		r.Trees++
		if t.IsRoot() {
			r.VLANs = append(r.VLANs, t.VLAN)
		}
		out[dev] = r
	}
	return out, rows.Err()
}

// STPBlock says where a port is blocked.
type STPBlock struct {
	VLANs []int // 0 = the only tree
	Trees int   // trees the port takes part in
	All   bool  // blocked in all of them
}

// ---- port security

// Port security states.
const (
	PortSecure       = "secure"       // enabled, no violation
	PortSecDown      = "down"         // enabled, the link is down
	PortSecShutdown  = "shutdown"     // the switch shut the port (err-disabled)
	PortSecViolation = "violation"    // a violation is being reported (restrict / protect)
	PortSecUnauth    = "unauthorized" // 802.1X / MAC authentication failed or pending
)

// PortSecurity is the port security of one port.
type PortSecurity struct {
	Port       string    `json:"port"`
	IfIndex    int       `json:"if,omitempty"`
	Status     string    `json:"status"`
	MaxMACs    int       `json:"max,omitempty"`
	CurMACs    int       `json:"cur,omitempty"`
	Violations int64     `json:"violations,omitempty"`
	LastMAC    string    `json:"last_mac,omitempty"`
	Action     string    `json:"action,omitempty"`
	Updated    time.Time `json:"-"`
	Source     string    `json:"-"`
}

// SetPortSecurity replaces the port security rows a source read for a device.
func (s *Store) SetPortSecurity(ctx context.Context, deviceID int64, source string, ps []PortSecurity) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM port_security WHERE device_id=$1 AND source=$2`, deviceID, source); err != nil {
		return err
	}
	now, seen := s.now(), map[string]bool{}
	for _, p := range ps {
		p.Port = truncate(strings.TrimSpace(p.Port), 100)
		if p.Port == "" || seen[p.Port] {
			continue
		}
		seen[p.Port] = true
		if p.Violations < 0 {
			p.Violations = 0
		}
		if _, err := tx.Exec(ctx, `INSERT INTO port_security(device_id, port, if_index, source, status, max_macs, cur_macs, violations, last_mac, action, updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (device_id, port) DO UPDATE SET if_index=EXCLUDED.if_index, source=EXCLUDED.source,
			status=EXCLUDED.status, max_macs=EXCLUDED.max_macs, cur_macs=EXCLUDED.cur_macs, violations=EXCLUDED.violations, last_mac=EXCLUDED.last_mac,
			action=EXCLUDED.action, updated_at=EXCLUDED.updated_at`,
			deviceID, p.Port, int4(p.IfIndex), source, truncate(p.Status, 20), int4(p.MaxMACs), int4(p.CurMACs), p.Violations, truncate(p.LastMAC, 40), truncate(p.Action, 60), now); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// DevicePortSecurity lists the port security of a device by port.
func (s *Store) DevicePortSecurity(ctx context.Context, deviceID int64) ([]PortSecurity, error) {
	rows, err := s.db.Query(ctx, `SELECT p.port, p.if_index, p.status, p.max_macs, p.cur_macs, p.violations, p.last_mac, p.action, p.updated_at, p.source,
		COALESCE(NULLIF(i.name,''), i.descr, '') FROM port_security p LEFT JOIN device_interfaces i ON i.device_id=p.device_id AND i.if_index=p.if_index AND p.if_index>0
		WHERE p.device_id=$1`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PortSecurity
	for rows.Next() {
		var p PortSecurity
		var name string
		if err := rows.Scan(&p.Port, &p.IfIndex, &p.Status, &p.MaxMACs, &p.CurMACs, &p.Violations, &p.LastMAC, &p.Action, &p.Updated, &p.Source, &name); err != nil {
			return nil, err
		}
		if name != "" && p.IfIndex > 0 {
			p.Port = name
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return naturalLess(out[i].Port, out[j].Port) })
	return out, rows.Err()
}

// naturalLess orders port names with numbers by their value (Gi1/0/2 before Gi1/0/10).
func naturalLess(a, b string) bool {
	digits := func(s string) int {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	for a != "" && b != "" {
		if i, j := digits(a), digits(b); i > 0 && j > 0 {
			na, nb := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = a[i:], b[j:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

// ---- wireless controllers

// WirelessAP is an access point a controller manages.
type WirelessAP struct {
	MAC       string    `json:"mac"`
	Name      string    `json:"name"`
	Model     string    `json:"model,omitempty"`
	Address   string    `json:"address,omitempty"`
	Up        bool      `json:"up"`
	Clients   int       `json:"clients"`
	Channels  string    `json:"channels,omitempty"` // "1, 36"
	FirstSeen time.Time `json:"-"`
	LastSeen  time.Time `json:"-"`
	DeviceID  int64     `json:"-"` // the console's device for it (added, or the same address)
	Device    string    `json:"-"`
}

// SetWirelessAPs stores the access points a controller lists now; known
// ones it no longer lists are kept as down. It returns the counts.
func (s *Store) SetWirelessAPs(ctx context.Context, controllerID int64, aps []WirelessAP) (up, down, clients int, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback(ctx)
	now := s.now()
	seen := map[string]bool{}
	for _, a := range aps {
		a.MAC = strings.ToLower(strings.TrimSpace(a.MAC))
		if a.MAC == "" || len(a.MAC) > 40 || seen[a.MAC] {
			continue
		}
		seen[a.MAC] = true
		a.Clients = max(0, int4(a.Clients))
		if _, err := tx.Exec(ctx, `INSERT INTO wireless_aps(controller_id, mac, name, model, address, up, clients, channels, first_seen, last_seen)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9) ON CONFLICT (controller_id, mac) DO UPDATE SET name=EXCLUDED.name, model=EXCLUDED.model,
			address=CASE WHEN EXCLUDED.address<>'' THEN EXCLUDED.address ELSE wireless_aps.address END, up=EXCLUDED.up, clients=EXCLUDED.clients,
			channels=EXCLUDED.channels, last_seen=CASE WHEN EXCLUDED.up THEN EXCLUDED.last_seen ELSE wireless_aps.last_seen END`,
			controllerID, a.MAC, truncate(a.Name, 100), truncate(a.Model, 60), truncate(a.Address, 64), a.Up, a.Clients, truncate(a.Channels, 60), now); err != nil {
			return 0, 0, 0, err
		}
	}
	list := make([]string, 0, len(seen))
	for m := range seen {
		list = append(list, m)
	}
	if _, err := tx.Exec(ctx, `UPDATE wireless_aps SET up=false, clients=0 WHERE controller_id=$1 AND NOT mac = ANY($2)`, controllerID, list); err != nil {
		return 0, 0, 0, err
	}
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FILTER (WHERE up), COUNT(*) FILTER (WHERE NOT up), COALESCE(SUM(clients),0) FROM wireless_aps WHERE controller_id=$1`,
		controllerID).Scan(&up, &down, &clients); err != nil {
		return 0, 0, 0, err
	}
	return up, down, clients, tx.Commit(ctx)
}

// WirelessAPs lists the access points of a controller with the device
// each one is in the console (added from here, or with its address).
func (s *Store) WirelessAPs(ctx context.Context, controllerID int64) ([]WirelessAP, error) {
	rows, err := s.db.Query(ctx, `SELECT w.mac, w.name, w.model, w.address, w.up, w.clients, w.channels, w.first_seen, w.last_seen,
		COALESCE(d.id, 0), COALESCE(d.name, '')
		FROM wireless_aps w LEFT JOIN LATERAL (SELECT id, name FROM devices x WHERE x.id = w.device_id OR (w.device_id IS NULL AND w.address <> '' AND x.address = w.address)
			ORDER BY (x.id = w.device_id) DESC, x.id LIMIT 1) d ON true
		WHERE w.controller_id=$1 ORDER BY w.up, lower(w.name), w.mac`, controllerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WirelessAP
	for rows.Next() {
		var a WirelessAP
		if err := rows.Scan(&a.MAC, &a.Name, &a.Model, &a.Address, &a.Up, &a.Clients, &a.Channels, &a.FirstSeen, &a.LastSeen, &a.DeviceID, &a.Device); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ForgetWirelessAP removes an access point that was taken away.
func (s *Store) ForgetWirelessAP(ctx context.Context, controllerID int64, mac string) error {
	t, err := s.db.Exec(ctx, `DELETE FROM wireless_aps WHERE controller_id=$1 AND mac=$2`, controllerID, mac)
	if err == nil && t.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// LinkWirelessAP remembers the device made for an access point.
func (s *Store) LinkWirelessAP(ctx context.Context, controllerID int64, mac string, deviceID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE wireless_aps SET device_id=$3 WHERE controller_id=$1 AND mac=$2`, controllerID, mac, deviceID)
	return err
}

// SwitchDetail is what a spanning tree, port security or wireless
// controller check read, kept with its result.
type SwitchDetail struct {
	STP           []STPTree      `json:"stp,omitempty"`
	STPRead       bool           `json:"stp_read,omitempty"`
	PortSec       []PortSecurity `json:"portsec,omitempty"`
	PortSecSource string         `json:"portsec_source,omitempty"`
	PortSecRead   bool           `json:"portsec_read,omitempty"`
	APs           []WirelessAP   `json:"aps,omitempty"`
	APsRead       bool           `json:"aps_read,omitempty"`
}

// saveSwitchDetail keeps the tables a check read (bounded: a result may
// come from a remote collector).
func (s *Store) saveSwitchDetail(ctx context.Context, dev int64, d *SwitchDetail) error {
	const most = 5000
	if d.STPRead {
		trees := d.STP
		if len(trees) > 4095 {
			trees = trees[:4095]
		}
		n := 0
		for i := range trees {
			if n+len(trees[i].Ports) > most*4 {
				trees[i].Ports = nil
			}
			n += len(trees[i].Ports)
		}
		if err := s.SetSTP(ctx, dev, trees); err != nil {
			return err
		}
	}
	if d.PortSecRead {
		ps := d.PortSec
		if len(ps) > most {
			ps = ps[:most]
		}
		if err := s.SetPortSecurity(ctx, dev, truncate(d.PortSecSource, 20), ps); err != nil {
			return err
		}
	}
	if d.APsRead {
		aps := d.APs
		if len(aps) > most {
			aps = aps[:most]
		}
		if _, _, _, err := s.SetWirelessAPs(ctx, dev, aps); err != nil {
			return err
		}
	}
	return nil
}
