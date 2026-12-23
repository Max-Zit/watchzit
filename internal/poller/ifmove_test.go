package poller

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

// TestInterfaceRenumbered: the device gives its interfaces other indexes;
// each check stays with its interface by name, without a false rate.
func TestInterfaceRenumbered(t *testing.T) {
	ctx := context.Background()
	st, agent, p, dev := snmpEnv(t)
	ids := map[string]int64{}
	for i, name := range []string{"ether1", "ether2"} {
		id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: i + 1, IfName: name}})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	t0 := time.Now()
	run := func(name string, after time.Duration) outcome {
		t.Helper()
		p.now = func() time.Time { return t0.Add(after) }
		if err := p.load(ctx); err != nil {
			t.Fatal(err)
		}
		return p.runCheck(ctx, p.entries[ids[name]].c)
	}
	index := func(name string) int {
		t.Helper()
		c, err := st.CheckByID(ctx, ids[name])
		if err != nil {
			t.Fatal(err)
		}
		return c.Params.IfIndex
	}
	snmpmon.SetTestTraffic(agent, 1, 1000, 1000)
	snmpmon.SetTestTraffic(agent, 2, 2000, 2000)
	run("ether1", 0)
	run("ether2", 0)
	if n := agent.Walks(); n != 0 {
		t.Fatalf("%d walk requests while nothing moved", n)
	}

	// the two change places
	snmpmon.SetTestInterface(agent, 1, "ether2")
	snmpmon.SetTestInterface(agent, 2, "ether1")
	snmpmon.SetTestTraffic(agent, 1, 1<<40, 1<<40)
	snmpmon.SetTestTraffic(agent, 2, 1<<41, 1<<41)
	for _, name := range []string{"ether1", "ether2"} {
		if o := run(name, 10*time.Second); o.res.Status != store.StatusUp || len(o.res.Values) != 0 {
			t.Fatalf("%s after the move: %+v", name, o.res)
		}
	}
	if index("ether1") != 2 || index("ether2") != 1 {
		t.Fatalf("saved indexes %d and %d", index("ether1"), index("ether2"))
	}
	walks := agent.Walks()
	snmpmon.SetTestTraffic(agent, 2, 1<<41+12500, 1<<41)
	if o := run("ether1", 20*time.Second); o.res.Values["in_bps"] != 10000 {
		t.Fatalf("rate after the move: %+v", o.res)
	}
	if agent.Walks() != walks {
		t.Fatal("walked again although the index is right")
	}

	// the index is empty and the name on two interfaces: the index is kept,
	// and the names are not walked on every poll
	snmpmon.SetTestInterface(agent, 2, "")
	snmpmon.SetTestInterface(agent, 5, "ether1")
	snmpmon.SetTestInterface(agent, 6, "ether1")
	if o := run("ether1", 30*time.Second); o.res.Status != store.StatusDown || index("ether1") != 2 {
		t.Fatalf("two with the name: index %d, %+v", index("ether1"), o.res)
	}
	walks = agent.Walks()
	run("ether1", 40*time.Second)
	if agent.Walks() != walks {
		t.Fatal("walked on every poll")
	}
	// later only one is left: found
	snmpmon.SetTestInterface(agent, 6, "")
	if o := run("ether1", 40*time.Second+ifSearchEvery); o.res.Status != store.StatusUp || index("ether1") != 5 {
		t.Fatalf("found again: index %d, %+v", index("ether1"), o.res)
	}

	// renamed on the device: still read at its index, but its counter is
	// not continued (it could be another interface)
	snmpmon.SetTestInterface(agent, 5, "wan")
	snmpmon.SetTestTraffic(agent, 5, 1<<42, 1<<42)
	if o := run("ether1", 20*time.Minute); o.res.Status != store.StatusUp || len(o.res.Values) != 0 || index("ether1") != 5 {
		t.Fatalf("renamed: index %d, %+v", index("ether1"), o.res)
	}
	snmpmon.SetTestTraffic(agent, 5, 1<<42+12500, 1<<42)
	if o := run("ether1", 20*time.Minute+10*time.Second); o.res.Values["in_bps"] != 10000 {
		t.Fatalf("rate of the renamed interface: %+v", o.res)
	}
}

// TestInterfaceGone: a stack member is removed and the port of another one
// gets its index. The check says that its interface is gone, also after
// the interface table was read again and after a restart, and follows it
// when it is back. A port renamed in place is still read.
func TestInterfaceGone(t *testing.T) {
	for _, refreshFirst := range []bool{false, true} { // the table is read again before the check runs
		ctx := context.Background()
		st, agent, p, dev := snmpEnv(t)
		snmpmon.SetTestInterface(agent, 5, "Gi2/0/1")
		snmpmon.SetTestInterface(agent, 9, "Gi3/0/1")
		if err := p.load(ctx); err != nil {
			t.Fatal(err)
		}
		p.Refresh(ctx, dev)
		add := func(index int, name string) int64 {
			id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: index, IfName: name}})
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		gone, renamed := add(5, "Gi2/0/1"), add(1, "ether1")
		t0 := time.Now()
		run := func(id int64, after time.Duration) store.CheckResult {
			t.Helper()
			p.now = func() time.Time { return t0.Add(after) }
			if err := p.load(ctx); err != nil {
				t.Fatal(err)
			}
			return p.runCheck(ctx, p.entries[id].c).res
		}
		down := func(when string, r store.CheckResult) {
			t.Helper()
			if r.Status != store.StatusDown || r.Text != "interface Gi2/0/1 not found on the device" || len(r.Values) != 0 {
				t.Fatalf("%s (refresh first: %v): %+v", when, refreshFirst, r)
			}
		}
		run(gone, 0)
		run(renamed, 0)

		snmpmon.SetTestInterface(agent, 9, "")
		snmpmon.SetTestInterface(agent, 5, "Gi3/0/1")
		snmpmon.SetTestInterface(agent, 1, "wan")
		if refreshFirst {
			p.Refresh(ctx, dev)
		}
		down("taken over", run(gone, time.Minute))
		if r := run(renamed, time.Minute); r.Status != store.StatusUp || r.Text != "up, 1 Gbit/s, now called wan" {
			t.Fatalf("renamed in place: %+v", r)
		}
		down("next run", run(gone, 2*time.Minute))
		p.Refresh(ctx, dev)
		// a restart of the console
		p = New(st, p.db, p.log)
		down("after a refresh and a restart", run(gone, 3*time.Minute))
		if r := run(renamed, 3*time.Minute); r.Status != store.StatusUp {
			t.Fatalf("renamed, after a refresh: %+v", r)
		}
		// its number is not taken for the traffic of the other port
		if lp, err := st.DevicePorts(ctx, []int64{dev}); err != nil || lp[dev][5] == nil || lp[dev][5].Check != 0 {
			t.Fatalf("port 5 on the map: %+v %v", lp[dev][5], err)
		}

		// the member is back, at another index
		snmpmon.SetTestInterface(agent, 12, "Gi2/0/1")
		if r := run(gone, 3*time.Minute+ifSearchEvery); r.Status != store.StatusUp || r.Text != "up, 1 Gbit/s" {
			t.Fatalf("back: %+v", r)
		}
		if c, _ := st.CheckByID(ctx, gone); c.Params.IfGone || c.Params.IfIndex != 12 {
			t.Fatalf("saved when back: %+v", c.Params)
		}
	}
}

// TestInterfaceGoneBack: the interface comes back to its own index.
func TestInterfaceGoneBack(t *testing.T) {
	ctx := context.Background()
	st, agent, p, dev := snmpEnv(t)
	if err := p.load(ctx); err != nil {
		t.Fatal(err)
	}
	p.Refresh(ctx, dev)
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
	if err != nil {
		t.Fatal(err)
	}
	run := func() store.CheckResult {
		t.Helper()
		if err := p.load(ctx); err != nil {
			t.Fatal(err)
		}
		return p.runCheck(ctx, p.entries[id].c).res
	}
	snmpmon.SetTestInterface(agent, 1, "ether2")
	snmpmon.SetTestInterface(agent, 2, "")
	if r := run(); r.Status != store.StatusDown {
		t.Fatalf("taken over: %+v", r)
	}
	snmpmon.SetTestInterface(agent, 1, "ether1")
	if r := run(); r.Status != store.StatusUp {
		t.Fatalf("back: %+v", r)
	}
	if c, _ := st.CheckByID(ctx, id); c.Params.IfGone {
		t.Fatal("still marked as gone")
	}
}

// TestSetCheckIndex: only the index of the interface the poller read is
// changed, not that of a check set to another interface meanwhile.
func TestSetCheckIndex(t *testing.T) {
	ctx := context.Background()
	st, _, _, dev := snmpEnv(t)
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name    string
		index   int
		changed bool
	}{{"ether2", 7, false}, {"", 7, false}, {"ether1", 0, false}, {"ether1", 1 << 40, false}, {"ether1", 1, false}, {"ether1", 7, true}, {"ether1", 7, false}} {
		if ok, err := st.SetCheckIndex(ctx, id, x.name, x.index); err != nil || ok != x.changed {
			t.Fatalf("%q to %d: %v %v", x.name, x.index, ok, err)
		}
	}
	if c, _ := st.CheckByID(ctx, id); c.Params.IfIndex != 7 || c.Params.IfName != "ether1" || c.Params.TimeoutMS == 0 {
		t.Fatalf("%+v", c.Params)
	}
}

// TestInterfaceRenumberedRemote: a collector follows the interface itself
// and tells the console the new index until the console sends it.
func TestInterfaceRenumberedRemote(t *testing.T) {
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestDevice(agent)
	p := NewCollector(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	config := func(index int) RemoteConfig {
		return RemoteConfig{
			Checks: []RemoteCheck{{Check: &store.Check{ID: 7, Type: store.CheckSNMPIf, Address: "127.0.0.1", IntervalS: 60, SNMPProfile: 1,
				Params: store.CheckParams{TimeoutMS: 2000, IfIndex: index, IfName: "ether1"}}}},
			SNMP: map[int64]RemoteSNMP{1: {Config: snmp.Config{Version: 2, Community: "pub"}, Port: int(agent.Addr().Port())}},
		}
	}
	p.SetRemote(config(1))
	t0 := time.Now()
	run := func(after time.Duration) outcome {
		p.now = func() time.Time { return t0.Add(after) }
		return p.runCheck(context.Background(), p.entries[7].c)
	}
	if o := run(0); o.res.Status != store.StatusUp || o.index != 0 {
		t.Fatalf("%+v", o)
	}
	snmpmon.SetTestInterface(agent, 1, "sfp1")
	snmpmon.SetTestInterface(agent, 9, "ether1")
	snmpmon.SetTestTraffic(agent, 9, 1<<40, 1<<40)
	if o := run(10 * time.Second); o.res.Status != store.StatusUp || len(o.res.Values) != 0 || o.index != 9 || o.name != "ether1" {
		t.Fatalf("after the move: %+v", o)
	}
	walks := agent.Walks()
	snmpmon.SetTestTraffic(agent, 9, 1<<40+12500, 1<<40)
	if o := run(20 * time.Second); o.res.Values["in_bps"] != 10000 || o.index != 9 {
		t.Fatalf("next run: %+v", o)
	}
	// the console saved it: nothing to tell any more, the counters go on
	p.SetRemote(config(9))
	snmpmon.SetTestTraffic(agent, 9, 1<<40+25000, 1<<40)
	if o := run(30 * time.Second); o.res.Values["in_bps"] != 10000 || o.index != 0 {
		t.Fatalf("after the console's answer: %+v", o)
	}
	if agent.Walks() != walks {
		t.Fatal("walked again")
	}
}

// TestErrorCounterReset: the error counters of a stack member that
// restarted begin at 0 again while the switch stays up: a reset, not a
// wrap with millions of errors per second.
func TestErrorCounterReset(t *testing.T) {
	ctx := context.Background()
	st, agent, p, dev := snmpEnv(t)
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := st.CheckByID(ctx, id)
	if err := p.load(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	run := func(after time.Duration, in, out uint64) map[string]float64 {
		snmpmon.SetTestErrors(agent, 1, in, out)
		p.now = func() time.Time { return t0.Add(after) }
		return p.runCheck(ctx, c).res.Values
	}
	run(0, 5000, 100)
	v := run(time.Minute, 0, 160)
	if _, ok := v["in_err"]; ok || v["out_err"] != 1 {
		t.Fatalf("after a reset: %v", v)
	}
	if v := run(2*time.Minute, 120, 160); v["in_err"] != 2 || v["out_err"] != 0 {
		t.Fatalf("the run after it: %v", v)
	}
}

// TestStorageMovedRemote: a collector finds a storage at its new row once,
// not on every run, and tells the console.
func TestStorageMovedRemote(t *testing.T) {
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestDevice(agent)
	p := NewCollector(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	p.SetRemote(RemoteConfig{
		Checks: []RemoteCheck{{Check: &store.Check{ID: 7, Type: store.CheckSNMPStor, Address: "127.0.0.1", IntervalS: 60, SNMPProfile: 1,
			Params: store.CheckParams{TimeoutMS: 2000, Index: 131072, Descr: "system disk"}}}},
		SNMP: map[int64]RemoteSNMP{1: {Config: snmp.Config{Version: 2, Community: "pub"}, Port: int(agent.Addr().Port())}},
	})
	run := func() outcome { return p.runCheck(context.Background(), p.entries[7].c) }
	if o := run(); o.res.Values["used_pct"] != 20 || o.index != 0 {
		t.Fatalf("%+v", o)
	}
	snmpmon.MoveTestDisk(agent, 131072, 7)
	if o := run(); o.res.Values["used_pct"] != 20 || o.index != 7 || o.name != "system disk" {
		t.Fatalf("after the move: %+v", o)
	}
	walks := agent.Walks()
	if o := run(); o.res.Values["used_pct"] != 20 || o.index != 7 {
		t.Fatalf("next run: %+v", o)
	}
	if agent.Walks() != walks {
		t.Fatal("the storage table is walked on every run")
	}
}

// TestRenumberedRefresh: after a renumbering the interface table is read
// again at once, and the links of the maps follow; a link on a port that
// did not move stays.
func TestRenumberedRefresh(t *testing.T) {
	ctx := context.Background()
	st, agent, p, dev := snmpEnv(t)
	snmpmon.SetTestInterface(agent, 3, "ether3")
	other, err := st.CreateDevice(ctx, store.DeviceInput{Name: "switch", Address: "127.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetInterfaces(ctx, other, []store.Interface{{Index: 1, Name: "ether1"}, {Index: 2, Name: "ether2"}}); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.load(ctx); err != nil {
		t.Fatal(err)
	}
	p.Refresh(ctx, dev)
	m, err := st.CreateMap(ctx, "net", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveMapLayout(ctx, m, &store.MapLayout{
		Nodes: []store.MapNode{{ID: -1, Kind: store.NodeDevice, DeviceID: dev}, {ID: -2, Kind: store.NodeDevice, DeviceID: other}},
		Links: []store.MapLink{{A: -1, B: -2, AIf: 1, BIf: 1}, {A: -2, B: -1, AIf: 2, BIf: 2}, {A: -1, B: -2, AIf: 3, BIf: 2}, {A: -1, B: -2}},
	}); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now()
	p.now = func() time.Time { return t0 }
	p.runCheck(ctx, p.entries[id].c)
	if len(p.renumbered) != 0 {
		t.Fatal("a refresh although nothing moved")
	}
	// ether1 and ether2 change places
	snmpmon.SetTestInterface(agent, 1, "ether2")
	snmpmon.SetTestInterface(agent, 2, "ether1")
	p.runCheck(ctx, p.entries[id].c)
	if ids := p.dueRenumbered(); len(ids) != 0 {
		t.Fatal("refreshed before the device settled")
	}
	p.now = func() time.Time { return t0.Add(renumberedWait) }
	ids := p.dueRenumbered()
	if len(ids) != 1 || ids[0] != dev {
		t.Fatalf("to refresh: %v", ids)
	}
	p.Refresh(ctx, ids[0])
	ifs, _ := st.Interfaces(ctx, dev)
	if len(ifs) != 3 || ifs[1].Name != "ether1" {
		t.Fatalf("table after the refresh: %+v", ifs)
	}
	l, err := st.MapLayout(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	var got [][2]int
	for _, k := range l.Links {
		got = append(got, [2]int{k.AIf, k.BIf})
	}
	if want := [][2]int{{2, 1}, {2, 1}, {3, 2}, {0, 0}}; !slices.Equal(got, want) {
		t.Fatalf("links %v, want %v", got, want)
	}
}

// TestInterfaceNameMoved: a person gives a port the name another one had.
// Its MAC address says that it is the same port, so it is only renamed.
func TestInterfaceNameMoved(t *testing.T) {
	for _, refreshFirst := range []bool{false, true} {
		ctx := context.Background()
		st, agent, p, dev := snmpEnv(t)
		snmpmon.SetTestInterface(agent, 2, "wan")
		snmpmon.SetTestMAC(agent, 1, 1)
		snmpmon.SetTestMAC(agent, 2, 2)
		p.Refresh(ctx, dev)
		id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
		if err != nil {
			t.Fatal(err)
		}
		run := func() store.CheckResult {
			t.Helper()
			if err := p.load(ctx); err != nil {
				t.Fatal(err)
			}
			return p.runCheck(ctx, p.entries[id].c).res
		}
		run()
		snmpmon.SetTestInterface(agent, 1, "wan")
		snmpmon.SetTestInterface(agent, 2, "lan")
		if refreshFirst {
			p.Refresh(ctx, dev)
		}
		if r := run(); r.Status != store.StatusUp || r.Text != "up, 1 Gbit/s, now called wan" {
			t.Fatalf("refresh first %v: %+v", refreshFirst, r)
		}
	}
}

// TestRemoteRootBridge: a collector remembers the root bridge it saw, tells
// the console until it has it, and reports a change once.
func TestRemoteRootBridge(t *testing.T) {
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestSwitch(agent)
	p := NewCollector(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	config := func(root string) RemoteConfig {
		return RemoteConfig{
			Checks: []RemoteCheck{{Check: &store.Check{ID: 7, Type: store.CheckSNMPSTP, Address: "127.0.0.1", IntervalS: 60, SNMPProfile: 1,
				Params: store.CheckParams{TimeoutMS: 2000, Root: root}}}},
			SNMP: map[int64]RemoteSNMP{1: {Config: snmp.Config{Version: 2, Community: "pub"}, Port: int(agent.Addr().Port())}},
		}
	}
	run := func(changed float64) string {
		t.Helper()
		o := p.runCheck(context.Background(), p.entries[7].c)
		if o.res.Status != store.StatusUp || o.res.Values["root_changed"] != changed {
			t.Fatalf("want root_changed %v: %+v", changed, o.res)
		}
		return o.root
	}
	p.SetRemote(config(""))
	first := run(0)
	if first == "" || run(0) != first {
		t.Fatal("the console must be told until it has the root")
	}
	p.SetRemote(config(first))
	if run(0) != "" {
		t.Fatal("told again")
	}
	snmpmon.SetTestRoot(agent, 0x10, []byte{2, 2, 2, 2, 2, 2})
	second := run(1)
	if second == "" || second == first {
		t.Fatal("the new root was not told")
	}
	p.SetRemote(config(first)) // sent before our result arrived
	if run(0) != second {
		t.Fatal("the change was forgotten or reported twice")
	}
	p.SetRemote(config(second))
	if run(0) != "" {
		t.Fatal("told after the console had it")
	}
}
