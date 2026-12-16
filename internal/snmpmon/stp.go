package snmpmon

import (
	"context"
	"fmt"
	"hash/fnv"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// Spanning tree from BRIDGE-MIB (RFC 4188) and RSTP-MIB (RFC 4318): the
// root bridge, topology changes and the state of each port. The role of a
// port is worked out the way the protocol chooses it: the root port is
// named by the switch, a port is designated where this switch is the
// designated bridge of its segment, a blocked port is alternate (backup
// when the designated port is another port of this same switch). Cisco
// PVST+ and Rapid PVST+ run one tree per VLAN; Catalyst switches offer the
// BRIDGE-MIB of each VLAN in its own context (community@vlan).
var (
	dot1dBaseBridgeAddress   = snmp.MustOID("1.3.6.1.2.1.17.1.1.0")
	dot1dStpPriority         = snmp.MustOID("1.3.6.1.2.1.17.2.2.0")
	dot1dStpTimeSinceChange  = snmp.MustOID("1.3.6.1.2.1.17.2.3.0") // TimeTicks
	dot1dStpTopChanges       = snmp.MustOID("1.3.6.1.2.1.17.2.4.0")
	dot1dStpDesignatedRoot   = snmp.MustOID("1.3.6.1.2.1.17.2.5.0")
	dot1dStpRootCost         = snmp.MustOID("1.3.6.1.2.1.17.2.6.0")
	dot1dStpRootPort         = snmp.MustOID("1.3.6.1.2.1.17.2.7.0")
	dot1dStpVersion          = snmp.MustOID("1.3.6.1.2.1.17.2.16.0") // RSTP-MIB: 0 STP, 2 RSTP, 3 MSTP
	dot1dStpPortState        = snmp.MustOID("1.3.6.1.2.1.17.2.15.1.3")
	dot1dStpPortEnable       = snmp.MustOID("1.3.6.1.2.1.17.2.15.1.4")
	dot1dStpPortDesigBridge  = snmp.MustOID("1.3.6.1.2.1.17.2.15.1.8")
	dot1dStpPortDesigPort    = snmp.MustOID("1.3.6.1.2.1.17.2.15.1.9")
	stpxSpanningTreeType     = snmp.MustOID("1.3.6.1.4.1.9.9.82.1.6.1.0") // 1 PVST+, 4 MST, 5 Rapid PVST+
	maxPVSTTrees             = 64                                         // VLAN trees read per run
	stpRootChangedText       = "root bridge changed"
	stpRootChangedPlacesText = "root bridge changed in VLAN"
)

// bridgeID writes a BridgeId (priority and MAC): "32768/00:11:22:33:44:55".
func bridgeID(b []byte) string {
	if len(b) != 8 {
		return ""
	}
	return fmt.Sprintf("%d/%s", int(b[0])<<8|int(b[1]), net.HardwareAddr(b[2:]))
}

// hasSTP tells whether a device runs spanning tree.
func hasSTP(ctx context.Context, c *snmp.Client) bool {
	vs, err := c.Get(ctx, dot1dStpDesignatedRoot)
	return err == nil && len(vs[0].Bytes) == 8 && strings.Trim(string(vs[0].Bytes), "\x00") != ""
}

// STP reads the spanning trees of a switch: one, or one per VLAN for Cisco
// PVST+ (at most maxPVSTTrees). The client goes back to its own context.
func STP(ctx context.Context, c *snmp.Client) ([]store.STPTree, error) {
	t, err := stpTree(ctx, c)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errMissing
	}
	vs, _ := c.Get(ctx, stpxSpanningTreeType)
	kind := vs[0].Int
	if !vs[0].Exists() || (kind != 1 && kind != 5) {
		return []store.STPTree{*t}, nil
	}
	proto := map[int64]string{1: "PVST+", 5: "Rapid PVST+"}[kind]
	vlans, err := ciscoVLANs(ctx, c)
	if err != nil || len(vlans) == 0 {
		t.Protocol = proto
		return []store.STPTree{*t}, nil
	}
	ids := map[int]bool{}
	for _, v := range vlans {
		ids[v.VLAN] = true
	}
	var list []int
	for id := range ids {
		list = append(list, id)
	}
	sort.Ints(list)
	if len(list) > maxPVSTTrees {
		list = list[:maxPVSTTrees]
	}
	defer c.UseVLAN(0)
	var out []store.STPTree
	for _, id := range list {
		c.UseVLAN(id)
		vt, err := stpTree(ctx, c)
		if err != nil || vt == nil {
			continue // a VLAN without spanning tree (or no port in it)
		}
		vt.VLAN, vt.Protocol = id, proto
		out = append(out, *vt)
	}
	if len(out) == 0 {
		t.Protocol = proto
		out = append(out, *t)
	}
	return out, nil
}

// stpTree reads one tree in the client's current context (nil: none).
func stpTree(ctx context.Context, c *snmp.Client) (*store.STPTree, error) {
	vs, err := c.Get(ctx, dot1dBaseBridgeAddress, dot1dStpPriority, dot1dStpTimeSinceChange, dot1dStpTopChanges,
		dot1dStpDesignatedRoot, dot1dStpRootCost, dot1dStpRootPort, dot1dStpVersion)
	if err != nil {
		return nil, err
	}
	if len(vs[4].Bytes) != 8 {
		return nil, nil
	}
	t := &store.STPTree{RootID: bridgeID(vs[4].Bytes), RootCost: whole(vs[5]), TopChanges: int64(vs[3].Uint)} // #nosec G115 -- a Counter32
	own := make([]byte, 0, 8)
	if len(vs[0].Bytes) == 6 {
		prio := whole(vs[1])
		own = append(own, byte(prio>>8), byte(prio)) // #nosec G115 -- 0–61440
		own = append(own, vs[0].Bytes...)
		t.BridgeID = bridgeID(own)
	}
	t.Protocol = "STP"
	if vs[7].Exists() {
		t.Protocol = map[int64]string{0: "STP", 2: "RSTP", 3: "MSTP"}[vs[7].Int]
	}
	if vs[2].Exists() && vs[3].Uint > 0 {
		at := time.Now().Add(-time.Duration(vs[2].Uint) * 10 * time.Millisecond).Truncate(time.Second) // #nosec G115 -- TimeTicks are 32 bits
		t.LastChange = &at
	}
	base, err := walkLast(ctx, c, dot1dBasePortIfIndex)
	if err != nil {
		return nil, err
	}
	ifIndex := func(port int) int {
		if v, ok := base[port]; ok && whole(v) > 0 {
			return whole(v)
		}
		return 0
	}
	rootPort := whole(vs[6])
	t.RootPort = ifIndex(rootPort)
	if rootPort == 0 {
		t.RootPort = 0
	}
	cols, rows, err := table(ctx, c, dot1dStpPortState, dot1dStpPortEnable, dot1dStpPortDesigBridge, dot1dStpPortDesigPort)
	if err != nil {
		return nil, err
	}
	rapid := t.Protocol != "STP"
	for _, port := range rows {
		state := whole(cols[dot1dStpPortState.String()][port])
		if state == 1 || whole(cols[dot1dStpPortEnable.String()][port]) == 2 {
			continue // disabled: no link or switched off
		}
		idx := ifIndex(port)
		if idx == 0 {
			continue
		}
		dp := cols[dot1dStpPortDesigPort.String()][port].Bytes
		desigPort := 0
		if len(dp) == 2 {
			desigPort = int(dp[0]&0x0f)<<8 | int(dp[1]) // 4 bits priority, 12 bits port
		}
		p := store.STPPort{IfIndex: idx, State: portState(state, rapid),
			Role: portRole(port, rootPort, state, cols[dot1dStpPortDesigBridge.String()][port].Bytes, own, desigPort)}
		t.Ports = append(t.Ports, p)
	}
	return t, nil
}

func portState(s int, rapid bool) string {
	switch s {
	case 2:
		if rapid {
			return "discarding"
		}
		return "blocking"
	case 3:
		if rapid {
			return "discarding"
		}
		return "listening"
	case 4:
		return "learning"
	case 5:
		return "forwarding"
	case 6:
		return "broken"
	}
	return "disabled"
}

// portRole works out the role of a bridge port.
func portRole(port, rootPort, state int, desigBridge, own []byte, desigPort int) string {
	switch {
	case port == rootPort && rootPort != 0:
		return store.STPRoot
	case len(own) == 8 && len(desigBridge) == 8 && string(desigBridge[2:]) == string(own[2:]):
		if desigPort != 0 && desigPort != port&0x0fff && (state == 2 || state == 3) {
			return store.STPBackup
		}
		return store.STPDesignated
	case state == 2 || state == 3:
		return store.STPAlternate
	case len(desigBridge) != 8 || len(own) != 8:
		return ""
	}
	return store.STPDesignated
}

func walkLast(ctx context.Context, c *snmp.Client, root snmp.OID) (map[int]snmp.Variable, error) {
	m := map[int]snmp.Variable{}
	err := c.Walk(ctx, root, func(v snmp.Variable) error {
		if len(v.OID) > len(root) {
			m[int(v.OID[len(v.OID)-1])] = v
		}
		return nil
	})
	return m, err
}

// rootKey sums up the root bridges of all trees: the root itself for one
// tree, a short hash for many (changes are what matter).
func rootKey(ts []store.STPTree) string {
	if len(ts) == 1 {
		return ts[0].RootID
	}
	h := fnv.New32a()
	for _, t := range ts {
		fmt.Fprintf(h, "%d=%s;", t.VLAN, t.RootID)
	}
	return fmt.Sprintf("#%08x", h.Sum32())
}

// pollSTP reads spanning tree for a check: topology changes as a counter,
// whether the root bridge changed since the last run, blocked ports.
func pollSTP(ctx context.Context, c *snmp.Client, ch *store.Check, r *Reading) error {
	ts, err := STP(ctx, c)
	if err != nil {
		return err
	}
	var changes uint64
	blocked := 0
	for _, t := range ts {
		changes += uint64(t.TopChanges) // #nosec G115 -- counters are not negative
		for _, p := range t.Ports {
			if p.Blocked() {
				blocked++
			}
		}
	}
	// the sum is only comparable between runs that read the same trees
	r.Counters["topology_changes"] = Counter{V: changes, Bits: 64, Mul: 3600, Set: treeSet(ts)}
	r.Gauges["blocked_ports"] = float64(blocked)
	r.Gauges["root_changed"] = 0
	key := rootKey(ts)
	t0 := ts[0]
	r.Text = t0.Protocol + ", root " + t0.RootID
	if len(ts) > 1 {
		r.Text = fmt.Sprintf("%s, %d VLAN trees", t0.Protocol, len(ts))
	} else if t0.IsRoot() {
		r.Text = t0.Protocol + ", this switch is the root bridge"
	}
	if blocked > 0 {
		r.Text += fmt.Sprintf(", %d blocked", blocked)
	}
	if prev := ch.Params.Root; prev != key {
		if prev != "" {
			r.Gauges["root_changed"] = 1
			if len(ts) == 1 {
				r.Text = fmt.Sprintf("%s: %s → %s · %s", stpRootChangedText, prev, key, r.Text)
			} else {
				r.Text = stpRootChangedPlacesText + "s · " + r.Text
			}
		}
		p := ch.Params
		p.Root = key
		r.Params = &p
	}
	r.STP = ts
	r.Up = true
	return nil
}

// treeSet names the trees a reading covers: the VLAN ids in order ("" for
// a single tree). A PVST+ VLAN that failed to read, or one added or
// dropped by the maxPVSTTrees cap, changes it.
func treeSet(ts []store.STPTree) string {
	if len(ts) == 1 && ts[0].VLAN == 0 {
		return ""
	}
	ids := make([]int, 0, len(ts))
	for _, t := range ts {
		ids = append(ids, t.VLAN)
	}
	sort.Ints(ids)
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprint(&b, id)
	}
	return b.String()
}
