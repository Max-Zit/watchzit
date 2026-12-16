package poller

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
	"github.com/max-zit/watchzit/internal/tsdb"
)

// TestSwitchingChecks runs the clock, spanning tree, port security and
// wireless controller checks against a test switch and follows changes:
// a new root bridge, new violations, an access point that goes away.
func TestSwitchingChecks(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UseSecretKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestDevice(agent)
	snmpmon.LoadTestSwitch(agent)
	prof, err := st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: "test", Version: 2, Port: int(agent.Addr().Port()), Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "sw", Address: "127.0.0.1", SNMP: prof})
	if err != nil {
		t.Fatal(err)
	}
	p := New(st, tsdb.New(st.Pool(), log), log)

	// discovery proposes them
	cl, err := snmp.Dial(agent.Addr(), snmp.Config{Version: 2, Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, props, err := snmpmon.Discover(ctx, cl)
	cl.Close()
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, pr := range props {
		found[pr.Check.Type] = true
	}
	for _, typ := range []string{store.CheckSNMPClock, store.CheckSNMPSTP, store.CheckSNMPPortSec, store.CheckSNMPWLC} {
		if !found[typ] {
			t.Errorf("discovery does not propose %s", typ)
		}
	}

	ids := map[string]int64{}
	for _, typ := range []string{store.CheckSNMPClock, store.CheckSNMPSTP, store.CheckSNMPPortSec, store.CheckSNMPWLC} {
		if ids[typ], err = st.CreateCheck(ctx, dev, store.CheckInput{Type: typ}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.load(ctx); err != nil {
		t.Fatal(err)
	}
	p.Refresh(ctx, dev) // interface names
	run := func(typ string) outcome {
		t.Helper()
		c, err := st.CheckByID(ctx, ids[typ])
		if err != nil {
			t.Fatal(err)
		}
		o := p.runCheck(ctx, c)
		if _, err := st.SaveResults(ctx, []store.CheckResult{o.res}); err != nil {
			t.Fatal(err)
		}
		return o
	}

	// clock: 5 s ahead, the zone is reported (set just before the run: a slow
	// machine takes seconds for the setup above)
	snmpmon.SetTestClock(agent, 5*time.Second)
	o := run(store.CheckSNMPClock)
	if off := o.res.Values["clock_offset_s"]; o.res.Status != store.StatusUp || off < 4 || off > 6.5 || !strings.Contains(o.res.Text, "clock +") {
		t.Fatalf("clock: %+v", o.res)
	}

	// spanning tree: root port and a blocked alternate port
	o = run(store.CheckSNMPSTP)
	if o.res.Status != store.StatusUp || o.res.Values["blocked_ports"] != 1 || o.res.Values["root_changed"] != 0 || !strings.Contains(o.res.Text, "RSTP, root 4096/00:11:22:33:44:55, 1 blocked") {
		t.Fatalf("stp: %+v", o.res)
	}
	trees, err := st.DeviceSTP(ctx, dev)
	if err != nil || len(trees) != 1 || len(trees[0].Ports) != 2 || trees[0].Ports[0].Role != store.STPRoot || trees[0].Ports[1].Role != store.STPAlternate ||
		trees[0].Ports[1].Port != "ether2" || trees[0].BridgeID != "32768/00:11:22:33:44:8c" || trees[0].RootPort != 1 {
		t.Fatalf("stored trees %+v %v", trees, err)
	}
	blocked, _ := st.STPBlocked(ctx, []int64{dev})
	if b := blocked[dev][2]; !b.All {
		t.Fatalf("blocked %+v", blocked)
	}
	snmpmon.SetTestRoot(agent, 0x20, []byte{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee})
	o = run(store.CheckSNMPSTP)
	if o.res.Values["root_changed"] != 1 || !strings.Contains(o.res.Text, "root bridge changed: 4096/00:11:22:33:44:55 → 8192/00:aa:bb:cc:dd:ee") {
		t.Fatalf("root change: %+v", o.res)
	}
	if o = run(store.CheckSNMPSTP); o.res.Values["root_changed"] != 0 {
		t.Fatalf("root change counted twice: %+v", o.res)
	}

	// port security: ether2 shut down; new violations only from the second run
	o = run(store.CheckSNMPPortSec)
	if o.res.Status != store.StatusDown || o.res.Values["ports_shutdown"] != 1 || o.res.Values["new_violations"] != 0 || o.res.Values["secure_ports"] != 1 {
		t.Fatalf("port security: %+v", o.res)
	}
	snmpmon.SetTestViolations(agent, 5)
	if o = run(store.CheckSNMPPortSec); o.res.Values["new_violations"] != 2 {
		t.Fatalf("new violations: %+v", o.res)
	}
	ps, _ := st.DevicePortSecurity(ctx, dev)
	if len(ps) != 1 || ps[0].Port != "ether2" || ps[0].Status != store.PortSecShutdown || ps[0].Violations != 5 || ps[0].LastMAC != "de:ad:be:ef:00:01" || ps[0].Action != "shutdown" {
		t.Fatalf("stored port security %+v", ps)
	}

	// access points: two up; one that leaves the list stays as down
	o = run(store.CheckSNMPWLC)
	if o.res.Values["aps_up"] != 2 || o.res.Values["aps_down"] != 0 || o.res.Values["clients"] != 10 {
		t.Fatalf("aps: %+v", o.res)
	}
	aps, _ := st.WirelessAPs(ctx, dev)
	if len(aps) != 2 || aps[0].Name != "ap-hall" || aps[0].Address != "10.0.5.11" || aps[0].Channels != "1, 36" || aps[0].Model != "C9120AXI" {
		t.Fatalf("stored aps %+v", aps)
	}
	snmpmon.RemoveTestAP(agent)
	if o = run(store.CheckSNMPWLC); o.res.Values["aps_up"] != 1 || o.res.Values["aps_down"] != 1 || !strings.Contains(o.res.Text, "1 down") {
		t.Fatalf("ap gone: %+v", o.res)
	}
	aps, _ = st.WirelessAPs(ctx, dev)
	if len(aps) != 2 || aps[0].Up || aps[0].Name != "ap-office" {
		t.Fatalf("stored aps after one left %+v", aps)
	}
	if err := st.ForgetWirelessAP(ctx, dev, aps[0].MAC); err != nil {
		t.Fatal(err)
	}
	if o = run(store.CheckSNMPWLC); o.res.Values["aps_down"] != 0 {
		t.Fatalf("forgotten ap still down: %+v", o.res)
	}
}

// TestPVST reads one tree per VLAN from the per-VLAN contexts.
func TestPVST(t *testing.T) {
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestDevice(agent)
	snmpmon.LoadTestSwitch(agent)
	agent.Set(snmp.Variable{OID: snmp.MustOID("1.3.6.1.4.1.9.9.82.1.6.1.0"), Kind: snmp.KindInteger, Int: 5})
	for _, v := range []uint32{10, 20} {
		agent.Set(snmp.Variable{OID: snmp.MustOID("1.3.6.1.4.1.9.9.46.1.3.1.1.4.1").Append(v), Kind: snmp.KindOctetString, Bytes: []byte("vlan")})
		agent.Set(snmp.Variable{OID: snmp.MustOID("1.3.6.1.4.1.9.9.68.1.2.2.1.2.1"), Kind: snmp.KindInteger, Int: int64(v)})
		va := agent.InVLAN(int(v))
		snmpmon.LoadTestSwitch(va)
		snmpmon.SetTestRoot(va, byte(v), []byte{0x00, 0x11, 0x22, 0x33, 0x44, byte(v)})
	}
	cl, err := snmp.Dial(agent.Addr(), snmp.Config{Version: 2, Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	trees, err := snmpmon.STP(context.Background(), cl)
	if err != nil {
		t.Fatal(err)
	}
	if len(trees) != 2 || trees[0].VLAN != 10 || trees[0].Protocol != "Rapid PVST+" || trees[1].RootID != "5120/00:11:22:33:44:14" || len(trees[1].Ports) != 2 {
		t.Fatalf("%+v", trees)
	}
}
