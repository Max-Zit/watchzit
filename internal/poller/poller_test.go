package poller

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
	"github.com/max-zit/watchzit/internal/tsdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// TestPollerRunsChecks polls a TCP listener, a closed port and the
// loopback address and checks status, device state and samples.
func TestPollerRunsChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := tsdb.New(st.Pool(), log)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "local", Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	open, _ := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: l.Addr().(*net.TCPAddr).Port}})
	shut, _ := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: closedPort}})
	ping, _ := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckICMP, Params: store.CheckParams{Count: 1}})

	var changes []store.StatusChange
	p := New(st, db, log)
	p.OnChange = func(cs []store.StatusChange) { changes = append(changes, cs...) }
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, _ := st.CheckByID(ctx, shut)
		o, _ := st.CheckByID(ctx, open)
		pg, _ := st.CheckByID(ctx, ping)
		if c.LastRun != nil && o.LastRun != nil && pg.LastRun != nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	cancel()
	<-done
	ctx = context.Background()

	o, _ := st.CheckByID(ctx, open)
	c, _ := st.CheckByID(ctx, shut)
	if o.Status != store.StatusUp || !strings.HasPrefix(o.LastText, "open,") {
		t.Fatalf("open port: %s %q", o.Status, o.LastText)
	}
	if c.Status != store.StatusDown || c.LastText != "connection refused" {
		t.Fatalf("closed port: %s %q", c.Status, c.LastText)
	}
	pc, _ := st.CheckByID(ctx, ping)
	pingWorks := pc.Status == store.StatusUp
	if !pingWorks && !strings.Contains(pc.LastText, "not allowed") {
		t.Fatalf("ping of 127.0.0.1: %s %q", pc.Status, pc.LastText)
	}
	d, _ := st.DeviceByID(ctx, dev)
	if d.Status != store.StatusWarning {
		t.Fatalf("device %s", d.Status)
	}
	if len(changes) < 2 {
		t.Fatalf("%d status changes reported", len(changes))
	}
	// The samples reach the store (tsdb.Run flushes every two seconds).
	if err := db.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM samples_hot`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	want := 1 // connect time of the open port
	if pingWorks {
		want += 2 // rtt and loss
	}
	if n < want {
		t.Fatalf("%d samples, want at least %d", n, want)
	}
}

// TestSNMPRates polls an interface twice and checks the traffic rates.
func TestSNMPRates(t *testing.T) {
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

	prof, err := st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: "test", Version: 2, Port: int(agent.Addr().Port()), Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "router", Address: "127.0.0.1", SNMP: prof})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
	if err != nil {
		t.Fatal(err)
	}
	p := New(st, tsdb.New(st.Pool(), log), log)
	if err := p.load(ctx); err != nil {
		t.Fatal(err)
	}
	c, _ := st.CheckByID(ctx, id)
	t0 := time.Now()
	p.now = func() time.Time { return t0 }
	snmpmon.SetTestTraffic(agent, 1, 1<<40, 1000)
	if o := p.runCheck(ctx, c); o.res.Status != store.StatusUp || len(o.samples) != 0 {
		t.Fatalf("first poll: %+v", o)
	}
	p.now = func() time.Time { return t0.Add(10 * time.Second) }
	snmpmon.SetTestTraffic(agent, 1, 1<<40+12500, 26000)
	o := p.runCheck(ctx, c)
	got := map[string]float64{}
	for _, s := range o.samples {
		for _, x := range c.Series {
			if x.ID == s.Series {
				got[x.Metric] = s.V
			}
		}
	}
	if got["in_bps"] != 10000 || got["out_bps"] != 20000 || got["in_err"] != 0 {
		t.Fatalf("%v", got)
	}
	if !strings.Contains(o.res.Text, "↓ 10 kbit/s") {
		t.Fatal(o.res.Text)
	}

	// Refresh stores facts and interfaces for the map and the port tiles.
	p.Refresh(ctx, dev)
	ifs, _ := st.Interfaces(ctx, dev)
	f, _ := st.DeviceFacts(ctx, dev)
	if len(ifs) != 2 || ifs[0].Name != "ether1" || f.Vendor != "MikroTik" {
		t.Fatalf("%+v %+v", ifs, f)
	}
}

func TestRate(t *testing.T) {
	c := func(v uint64, bits int) snmpmon.Counter { return snmpmon.Counter{V: v, Bits: bits, Mul: 1} }
	if r, ok := rate(c(100, 32), c(300, 32), 10); !ok || r != 20 {
		t.Fatal(r, ok)
	}
	if r, ok := rate(c(1<<32-100, 32), c(100, 32), 10); !ok || r != 20 { // wrapped
		t.Fatal(r, ok)
	}
	if _, ok := rate(c(500, 64), c(100, 64), 10); ok { // reset
		t.Fatal("reset counted")
	}
	// a sum over other sources (a PVST+ VLAN tree came back) is no rate
	prev, cur := c(100, 64), c(5000, 64)
	prev.Set, cur.Set = "1,20", "1,10,20"
	if _, ok := rate(prev, cur, 10); ok {
		t.Fatal("rate across a changed counter set")
	}
	// the 64-bit counter did not answer once: two different counters
	if _, ok := rate(c(1000, 32), c(1<<40, 64), 10); ok {
		t.Fatal("rate from a 32-bit to a 64-bit counter")
	}
	if _, ok := rate(c(1000, 64), c(5000, 32), 10); ok {
		t.Fatal("rate from a 64-bit to a 32-bit counter")
	}
	if _, ok := rate(c(1, 32), c(2, 32), 0.5); ok {
		t.Fatal("too short interval counted")
	}
}

// A first counter poll (no rate yet) keeps the values stored before.
func TestFirstPollKeepsValues(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dev, _ := st.CreateDevice(ctx, store.DeviceInput{Name: "x", Address: "127.0.0.1"})
	id, _ := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: 1}})
	now := time.Now()
	if _, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: now, Status: store.StatusUp, Values: map[string]float64{"in_bps": 5}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: now, Status: store.StatusUp}}); err != nil {
		t.Fatal(err)
	}
	var raw string
	_ = st.Pool().QueryRow(ctx, `SELECT last_values::text FROM checks WHERE id=$1`, id).Scan(&raw)
	if raw != `{"in_bps": 5}` {
		t.Fatal(raw)
	}
	if _, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: now, Status: store.StatusDown, Values: map[string]float64{}}}); err != nil {
		t.Fatal(err)
	}
	_ = st.Pool().QueryRow(ctx, `SELECT last_values::text FROM checks WHERE id=$1`, id).Scan(&raw)
	if raw != `{}` {
		t.Fatal(raw)
	}
}

// TestCounterRatesNoFalseSpikes: a 32-bit counter that "went backwards"
// because the device restarted is no wrap (sysUpTime went back: no sample),
// and a rate above the interface's speed is a misread wrap, not traffic.
func TestCounterRatesNoFalseSpikes(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	c := func(v uint64) snmpmon.Counter { return snmpmon.Counter{V: v, Bits: 32, Mul: 8, Max: 100e6} } // 100 Mbit/s
	prev := &counterState{at: at, uptime: 500000, vals: map[string]snmpmon.Counter{"in_bps": c(4_294_500_000), "out_bps": c(1000)}}
	now := at.Add(time.Minute)
	// 60 s of 750 kB → 100 kbit/s, also across a real wrap of the 32-bit counter
	wrapped := uint64(4_294_500_000+750_000) - 1<<32
	r := snmpmon.Reading{Uptime: 506000, Counters: map[string]snmpmon.Counter{"in_bps": c(wrapped), "out_bps": c(1000 + 750_000)}}
	if got := counterRates(prev, now, r); got["in_bps"] != 100_000 || got["out_bps"] != 100_000 {
		t.Fatalf("normal rates %v", got)
	}
	// the device restarted: its counters began at 0 again, no rate at all
	r = snmpmon.Reading{Uptime: 3000, Counters: map[string]snmpmon.Counter{"in_bps": c(20_000), "out_bps": c(20_000)}}
	if got := counterRates(prev, now, r); len(got) != 0 {
		t.Fatalf("rates across a restart %v", got)
	}
	// no uptime read: the speed still stops the false spike (~570 Mbit/s)
	r = snmpmon.Reading{Counters: map[string]snmpmon.Counter{"in_bps": c(wrapped), "out_bps": c(500)}}
	if got := counterRates(prev, now, r); len(got) != 1 || got["in_bps"] != 100_000 {
		t.Fatalf("rate above the interface speed %v", got)
	}
	// unknown speed: as before
	r.Counters["out_bps"] = snmpmon.Counter{V: 500, Bits: 32, Mul: 8}
	if got := counterRates(prev, now, r); got["out_bps"] == 0 {
		t.Fatalf("unknown speed dropped the rate %v", got)
	}
}

// TestCounterRatesFullLink: a 64-bit counter on a fully loaded link keeps its
// samples although the poll's wall-clock span jittered (a scheduled start a
// bit late or early) and the rate is above the reported interface speed; the
// span comes from sysUpTime when both readings carry it. A normal 32-bit wrap
// within the speed is kept as well.
func TestCounterRatesFullLink(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	c64 := func(v uint64) snmpmon.Counter { return snmpmon.Counter{V: v, Bits: 64, Mul: 8, Max: 1e9} } // 1 Gbit/s
	// 60 s at line rate: 7.5 GB
	prev := &counterState{at: at, uptime: 1_000_000, vals: map[string]snmpmon.Counter{"in_bps": c64(1 << 40)}}
	cur := snmpmon.Reading{Uptime: 1_006_000, Counters: map[string]snmpmon.Counter{"in_bps": c64(1<<40 + 7_500_000_000)}}
	// the poll ran 1.5 s late, wall clock says 58.5 s: sysUpTime says 60 s
	got := counterRates(prev, at.Add(58500*time.Millisecond), cur)
	if got["in_bps"] != 1e9 {
		t.Fatalf("line rate with jitter (uptime span) %v", got)
	}
	// without sysUpTime the wall clock gives a little more than the speed: kept
	prev.uptime, cur.Uptime = 0, 0
	got = counterRates(prev, at.Add(50*time.Second), cur)
	if v, ok := got["in_bps"]; !ok || v != 1.2e9 {
		t.Fatalf("a 64-bit rate above the reported speed was dropped %v", got)
	}
	// a 32-bit counter that wrapped normally at a rate within the speed
	c32 := func(v uint64) snmpmon.Counter { return snmpmon.Counter{V: v, Bits: 32, Mul: 8, Max: 1e9} }
	prev = &counterState{at: at, vals: map[string]snmpmon.Counter{"out_bps": c32(4_000_000_000)}}
	cur = snmpmon.Reading{Counters: map[string]snmpmon.Counter{"out_bps": c32(4_000_000_000 + 2_000_000_000 - 1<<32)}}
	got = counterRates(prev, at.Add(40*time.Second), cur) // 2 GB in 40 s
	if got["out_bps"] != 400e6 {
		t.Fatalf("32-bit wrap %v", got)
	}
	// a 32-bit counter that did not wrap is not capped either
	cur = snmpmon.Reading{Counters: map[string]snmpmon.Counter{"out_bps": c32(4_000_000_000 + 290_000_000)}}
	got = counterRates(prev, at.Add(2*time.Second), cur)
	if _, ok := got["out_bps"]; !ok {
		t.Fatalf("32-bit forward rate above the speed dropped %v", got)
	}
}

// snmpEnv is a poller with a device whose SNMP agent runs in the test.
func snmpEnv(t *testing.T) (*store.Store, *snmp.TestAgent, *Poller, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.UseSecretKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	snmpmon.LoadTestDevice(agent)
	prof, err := st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: "test", Version: 2, Port: int(agent.Addr().Port()), Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "router", Address: "127.0.0.1", SNMP: prof})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return st, agent, New(st, tsdb.New(st.Pool(), log), log), dev
}

// TestCountersDroppedOnNewParams: a check that was pointed at another
// interface does not make a rate out of two different counters.
func TestCountersDroppedOnNewParams(t *testing.T) {
	ctx := context.Background()
	st, agent, p, dev := snmpEnv(t)
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	run := func(after time.Duration) outcome {
		t.Helper()
		p.now = func() time.Time { return t0.Add(after) }
		if err := p.load(ctx); err != nil {
			t.Fatal(err)
		}
		return p.runCheck(ctx, p.entries[id].c)
	}
	snmpmon.SetTestTraffic(agent, 1, 1000, 1000)
	snmpmon.SetTestTraffic(agent, 2, 1<<40, 1<<40)
	run(0)
	if err := st.UpdateCheckParams(ctx, id, store.CheckParams{TimeoutMS: 2000, IfIndex: 2, IfName: "ether2"}); err != nil {
		t.Fatal(err)
	}
	if o := run(10 * time.Second); len(o.res.Values) != 0 {
		t.Fatalf("rates across two interfaces: %v", o.res.Values)
	}
	// a new timeout reads the same counters
	if err := st.UpdateCheckParams(ctx, id, store.CheckParams{TimeoutMS: 3000, IfIndex: 2, IfName: "ether2"}); err != nil {
		t.Fatal(err)
	}
	snmpmon.SetTestTraffic(agent, 2, 1<<40+12500, 1<<40)
	if o := run(20 * time.Second); o.res.Values["in_bps"] != 10000 {
		t.Fatalf("rates after a new timeout: %v", o.res.Values)
	}
	// another device address: another device's counters
	c := *p.entries[id].c
	c.Address = "other.example"
	if p.counters[id].follows(&c) {
		t.Fatal("counters kept after the device address changed")
	}
}
