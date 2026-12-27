package poller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

// collectorFor is a collector with one SNMP check of an agent.
func collectorFor(t *testing.T, a *snmp.TestAgent, log *slog.Logger, c *store.Check, results func([]RemoteResult)) *Poller {
	t.Helper()
	c.ID, c.IntervalS, c.Address, c.SNMPProfile, c.Params.TimeoutMS = 1, 10, "127.0.0.1", 1, 1000
	p := NewCollector(log, results)
	p.SetRemote(RemoteConfig{Checks: []RemoteCheck{{Check: c}}, SNMP: map[int64]RemoteSNMP{1: {Config: snmp.Config{Version: 2, Community: "pub"}, Port: int(a.Addr().Port())}}})
	return p
}

func testAgent(t *testing.T) *snmp.TestAgent {
	t.Helper()
	a, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	snmpmon.LoadTestDevice(a)
	return a
}

// TestStopIsNotDown: a check that runs while the server stops says nothing
// about its device.
func TestStopIsNotDown(t *testing.T) {
	st, _, p, _ := snmpEnv(t)
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "slow", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, IntervalS: 60, Params: store.CheckParams{Port: 81, TimeoutMS: 10000}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: time.Now(), Status: store.StatusUp, Text: "open"}}); err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { p.Run(run); close(done) }()
	waitRunning(t, p, id)
	stop()
	<-done
	c, err := st.CheckByID(ctx, id)
	if err != nil || c.Status != store.StatusUp || c.LastText != "open" {
		t.Errorf("after the stop: %+v %v", c, err)
	}
}

// waitRunning waits until a check runs.
func waitRunning(t *testing.T, p *Poller, id int64) {
	t.Helper()
	for range 400 {
		p.mu.Lock()
		e := p.entries[id]
		on := e != nil && e.running
		p.mu.Unlock()
		if on {
			time.Sleep(100 * time.Millisecond) // on its way to the device
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the check did not start")
}

// TestCollectorStopIsNotDown: the same for a remote collector.
func TestCollectorStopIsNotDown(t *testing.T) {
	var mu sync.Mutex
	var got []RemoteResult
	c := &store.Check{Type: store.CheckTCP, Params: store.CheckParams{Port: 81}}
	p := collectorFor(t, testAgent(t), slog.New(slog.DiscardHandler), c, func(rs []RemoteResult) {
		mu.Lock()
		got = append(got, rs...)
		mu.Unlock()
	})
	c.Address, c.Params.TimeoutMS = "192.0.2.1", 10000
	run, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(run); close(done) }()
	waitRunning(t, p, 1)
	stop()
	<-done
	if len(got) != 0 {
		t.Errorf("results of an interrupted check: %+v", got)
	}
	if p.entries[1].running {
		t.Error("the check still counts as running")
	}
}

// TestCheckPanics: a check that panics gives an error, is logged with its
// stack, and runs again.
func TestCheckPanics(t *testing.T) {
	var out bytes.Buffer
	c := &store.Check{Type: store.CheckSNMPIf, Device: "sw1", Params: store.CheckParams{IfIndex: 1}}
	p := collectorFor(t, testAgent(t), slog.New(slog.NewTextHandler(&out, nil)), c, nil)
	calls := 0
	p.now = func() time.Time {
		if calls++; calls == 1 {
			var m map[string]int
			m["x"] = 1
		}
		return time.Now()
	}
	o := p.runCheck(context.Background(), c)
	if o.res.CheckID != 1 || o.res.Status != store.StatusDown || !strings.Contains(o.res.Text, "internal error") || len(o.samples) != 0 {
		t.Fatalf("%+v", o)
	}
	for _, w := range []string{"sw1", "nil map", "poller.go"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("the log lacks %q: %s", w, &out)
		}
	}
	if o := p.runCheck(context.Background(), c); o.res.Status != store.StatusUp {
		t.Errorf("the next run: %+v", o.res)
	}
}

// TestNoNumberIsNoValue: what a device calls "nan" or a scale makes too
// large is no value: a collector could not send it.
func TestNoNumberIsNoValue(t *testing.T) {
	a := testAgent(t)
	oid := snmp.MustOID("1.3.6.1.4.1.99.1.0")
	a.Set(snmp.Variable{OID: oid, Kind: snmp.KindOctetString, Bytes: []byte("1e300")})
	c := &store.Check{Type: store.CheckSNMPOID, Params: store.CheckParams{OID: oid.String(), Scale: 1e200}}
	p := collectorFor(t, a, slog.New(slog.DiscardHandler), c, nil)
	for _, text := range []string{"1e300", "nan", "-inf"} {
		a.Set(snmp.Variable{OID: oid, Kind: snmp.KindOctetString, Bytes: []byte(text)})
		o := p.runCheck(context.Background(), c)
		if _, err := json.Marshal(RemoteResult{Result: o.res, Samples: o.samples}); err != nil || len(o.res.Values) != 0 {
			t.Errorf("%s: %+v, %v", text, o.res, err)
		}
	}
	if v := round2(1e307); v != 1e307 {
		t.Errorf("round2 of a large number: %v", v)
	}
	if v := round2(1.236); v != 1.24 {
		t.Errorf("round2: %v", v)
	}
}

// TestJobPanics: a job of a collector that panics is answered with an error.
func TestJobPanics(t *testing.T) {
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(old)
	//lint:ignore SA1012 a nil context makes the job panic
	r := RunJob(nil, RemoteJob{ID: "7", Kind: JobRead, Address: "127.0.0.1"}) //nolint:staticcheck
	if r.ID != "7" || !strings.Contains(r.Error, "internal error") {
		t.Errorf("%+v", r)
	}
}

// TestLargeNumbersOfASwitch: numbers beyond the columns of the database are
// cut to them; a table that cannot be stored at all costs neither the result
// nor its change notice.
func TestLargeNumbersOfASwitch(t *testing.T) {
	ctx := context.Background()
	st, _, _, _ := snmpEnv(t)
	var log bytes.Buffer
	st.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
	dev, ids := tcpChecks(t, st, "sw", 1)
	save := func(status string, d *store.SwitchDetail) []store.StatusChange {
		t.Helper()
		ch, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: ids[0], At: time.Now(), Status: status, Values: map[string]float64{"x": 1}, Switch: d}})
		if err != nil || len(ch) != 1 {
			t.Errorf("%s: %d changes, %v", status, len(ch), err)
		}
		return ch
	}
	const big = 1 << 40
	save(store.StatusUp, &store.SwitchDetail{STPRead: true, STP: []store.STPTree{{RootID: "1/aa", RootCost: big, RootPort: big, Ports: []store.STPPort{{IfIndex: big}, {IfIndex: 7}}}},
		PortSecRead: true, PortSecSource: "x", PortSec: []store.PortSecurity{{Port: "p", IfIndex: big, MaxMACs: big, CurMACs: -big}},
		APsRead: true, APs: []store.WirelessAP{{MAC: "aa", Clients: big}}})
	ts, err := st.DeviceSTP(ctx, dev)
	if err != nil || len(ts) != 1 || ts[0].RootCost != math.MaxInt32 || len(ts[0].Ports) != 1 || ts[0].Ports[0].IfIndex != 7 {
		t.Errorf("spanning tree: %+v %v", ts, err)
	}
	if ps, err := st.DevicePortSecurity(ctx, dev); err != nil || len(ps) != 1 || ps[0].MaxMACs != math.MaxInt32 || ps[0].CurMACs != math.MinInt32 {
		t.Errorf("port security: %+v %v", ps, err)
	}
	if as, err := st.WirelessAPs(ctx, dev); err != nil || len(as) != 1 || as[0].Clients != math.MaxInt32 {
		t.Errorf("access points: %+v %v", as, err)
	}
	if log.Len() != 0 {
		t.Errorf("logged: %s", &log)
	}
	// a table the database refuses
	if _, err := st.Pool().Exec(ctx, `ALTER TABLE device_stp ADD CHECK (vlan_id <> 9)`); err != nil {
		t.Fatal(err)
	}
	save(store.StatusDown, &store.SwitchDetail{STPRead: true, STP: []store.STPTree{{VLAN: 9}}})
	if _, err := st.Pool().Exec(ctx, `DROP TABLE device_stp CASCADE`); err != nil {
		t.Fatal(err)
	}
	save(store.StatusUp, &store.SwitchDetail{STPRead: true})
	if n := strings.Count(log.String(), "tables of a switch check cannot be stored"); n != 2 {
		t.Errorf("%d tables logged: %s", n, &log)
	}
}
