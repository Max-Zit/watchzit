package alert

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

var quietLog = slog.New(slog.NewTextHandler(io.Discard, nil))

type mCheck struct {
	id, dev int64
	st      string
	since   time.Time
	val     float64
	has     bool // fresh value
	run     *time.Time
}
type mDev struct {
	id, parent int64
	paused     bool
	st         string
	since      time.Time
	checks     []*mCheck
	wasDown    bool // at the last evaluation
	back       time.Time
}

// TestModelAlerts compares the engine with an independent model written from
// the guide, over random histories.
func TestModelAlerts(t *testing.T) {
	ctx := context.Background()
	for seed := int64(1); seed <= 5; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			st, err := store.Open(ctx, testdb.URL(t))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			now := time.Date(2027, 3, 27, 20, 0, 0, 0, time.UTC)
			clock := func() time.Time { return now }
			st.SetClock(clock)
			if _, err := st.Pool().Exec(ctx, `DELETE FROM triggers`); err != nil {
				t.Fatal(err)
			}
			mk := func(in store.TriggerInput) int64 {
				in.Severity, in.Enabled = "warning", true
				id, err := st.CreateTrigger(ctx, in)
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			tDown := mk(store.TriggerInput{Name: "dd", Kind: store.TriggerDeviceDown, ForS: 60})
			tCheck := mk(store.TriggerInput{Name: "cd", Kind: store.TriggerCheckDown, ForS: 60})
			tMet := mk(store.TriggerInput{Name: "m", Kind: store.TriggerMetric, Metric: "rtt_ms", Op: ">", Threshold: 50, ForS: 120})
			tNo := mk(store.TriggerInput{Name: "nd", Kind: store.TriggerNoData, ForS: 400})
			var devs []*mDev
			for i := 0; i < 4; i++ {
				in := store.DeviceInput{Name: fmt.Sprint("d", i), Address: fmt.Sprint("10.0.0.", i+1)}
				if i > 0 {
					in.Parent = devs[(i-1)/2].id
				}
				id, err := st.CreateDevice(ctx, in)
				if err != nil {
					t.Fatal(err)
				}
				d := &mDev{id: id, parent: in.Parent, st: "unknown", since: now}
				for k := 0; k < 2; k++ {
					cid, err := st.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckICMP, Name: fmt.Sprint("p", k), IntervalS: 60})
					if err != nil {
						t.Fatal(err)
					}
					d.checks = append(d.checks, &mCheck{id: cid, dev: id, st: "unknown", since: now})
				}
				devs = append(devs, d)
			}
			dev := func(id int64) *mDev {
				for _, d := range devs {
					if d.id == id {
						return d
					}
				}
				return nil
			}
			refresh := func(d *mDev) {
				up, dn := 0, 0
				for _, c := range d.checks {
					if c.st == "up" {
						up++
					}
					if c.st == "down" {
						dn++
					}
				}
				n := "unknown"
				switch {
				case d.paused:
					n = "paused"
				case dn == len(d.checks), d.st == "down" && up == 0:
					n = "down"
				case dn > 0:
					n = "warning"
				case up == len(d.checks):
					n = "up"
				}
				if n != d.st {
					d.st, d.since = n, now
				}
			}
			type prob struct {
				sup  string
				told bool
			}
			open := map[string]*prob{}
			pend := map[string]time.Time{}
			miss := map[string]time.Time{}
			still := map[string]time.Time{} // when a value was last seen over the threshold
			var started, last time.Time
			type win struct {
				dev      int64
				from, to time.Time
			}
			var wins []win
			var eng *Engine
			var got []string
			restart := func() {
				eng = New(st, quietLog)
				eng.SetClock(clock)
				eng.Notify = taking(st, func(e Event) { got = append(got, e.Kind+" "+e.Problem.Key) })
				pend, miss, still = map[string]time.Time{}, map[string]time.Time{}, map[string]time.Time{}
				for _, d := range devs {
					d.wasDown, d.back = false, time.Time{}
				}
				last = time.Time{}
			}
			restart()
			stats := map[string]int{}
			for step := 0; step < 500; step++ {
				now = now.Add(time.Duration(5+r.Intn(60)) * time.Second)
				d := devs[r.Intn(len(devs))]
				act := r.Intn(100)
				desc := ""
				switch {
				case act < 80: // results of some checks
					var rs []store.CheckResult
					touched := map[*mDev]bool{}
					bias := r.Intn(3)
					for _, d := range devs {
						for _, c := range d.checks {
							if d.paused || r.Intn(3) == 0 {
								continue
							}
							s := "up"
							if r.Intn(3) < bias && r.Intn(2) == 0 || c.st == "down" && r.Intn(3) > 0 {
								s = "down"
							}
							v := map[string]float64{}
							at := now
							c.has = false
							if s == "up" && r.Intn(8) > 0 {
								c.val = float64(r.Intn(3) * 40)
								v["rtt_ms"], c.has = c.val, true
							}
							if c.st != s {
								c.st, c.since = s, now
							}
							c.run = &at
							rs = append(rs, store.CheckResult{CheckID: c.id, At: now, Status: s, Text: "x", Values: v})
							touched[d] = true
						}
					}
					if _, err := st.SaveResults(ctx, rs); err != nil {
						t.Fatal(err)
					}
					for d := range touched {
						refresh(d)
					}
					desc = fmt.Sprint("results ", len(rs))
				case act < 85:
					d.paused = !d.paused
					in := store.DeviceInput{Name: fmt.Sprint("dev", d.id), Address: fmt.Sprint("10.0.1.", d.id), Parent: d.parent, Paused: d.paused}
					for _, c := range d.checks {
						c.st, c.since, c.run = "unknown", now, nil
					}
					refresh(d)
					if err := st.UpdateDevice(ctx, d.id, in); err != nil {
						t.Fatal(err)
					}
					desc = "pause toggle"
				case act < 90:
					w := win{d.id, now, now.Add(time.Duration(1+r.Intn(8)) * time.Minute)}
					wins = append(wins, w)
					if _, err := st.CreateMaintenance(ctx, store.Maintenance{Name: "w", StartsAt: w.from, EndsAt: w.to, DeviceIDs: []int64{w.dev}}); err != nil {
						t.Fatal(err)
					}
					desc = "maintenance"
				case act < 93:
					restart()
					desc = "restart"
				case act < 95:
					now = now.Add(time.Duration(r.Intn(15)) * time.Minute)
					desc = "gap"
				}
				// ---- the model
				if last.IsZero() || now.Sub(last) > 2*time.Minute {
					started = now
				}
				last = now
				for _, d := range devs {
					if d.st == "down" {
						d.wasDown, d.back = true, time.Time{}
					} else if d.wasDown {
						d.wasDown, d.back = false, d.since
					}
				}
				// behind a device that came back: not told before a result
				// from after that, for at most two runs
				waits := func(d *mDev, k, sup string, cs ...*mCheck) string {
					if sup != "" {
						return sup
					}
					var back time.Time
					for p := dev(d.parent); p != nil; p = dev(p.parent) {
						b := p.back
						if b.IsZero() && open[k] != nil && open[k].sup == "dependency" {
							b = p.since
						}
						if b.After(back) {
							back = b
						}
					}
					if back.IsZero() || now.Sub(back) >= 150*time.Second {
						return ""
					}
					for _, c := range cs {
						if c.run != nil && c.run.After(back) {
							return ""
						}
					}
					return "dependency"
				}
				want := map[string]string{}
				seen, seenMiss := map[string]bool{}, map[string]bool{}
				for _, d := range devs {
					if d.paused {
						continue
					}
					sup := ""
					for p := dev(d.parent); p != nil; p = dev(p.parent) {
						if p.st == "down" {
							sup = "dependency"
						}
					}
					for _, w := range wins {
						if w.dev == d.id && !now.Before(w.from) && now.Before(w.to) {
							sup = "maintenance"
						}
					}
					kd := fmt.Sprintf("t%d:d%d", tDown, d.id)
					if d.st == "down" && (open[kd] != nil || now.Sub(d.since) >= time.Minute) {
						want[kd] = waits(d, kd, sup, d.checks...)
					}
					for _, c := range d.checks {
						kc := fmt.Sprintf("t%d:d%d:c%d", tCheck, d.id, c.id)
						if open[kc] != nil && c.st != "up" || c.st == "down" && d.st != "down" && now.Sub(c.since) >= time.Minute {
							want[kc] = waits(d, kc, sup, c)
						}
						km := fmt.Sprintf("t%d:d%d:c%d", tMet, d.id, c.id)
						// a run without the value does not start the time anew
						if at := still[km]; !(c.st == "up" && c.has) && !at.IsZero() && now.Sub(at) < 150*time.Second {
							seen[km] = true
						}
						if c.st == "up" && c.has {
							if c.val > 50 {
								seen[km] = true
								still[km] = now
								if pend[km].IsZero() {
									pend[km] = now
								}
								if open[km] != nil || now.Sub(pend[km]) >= 2*time.Minute {
									want[km] = waits(d, km, sup, c)
								}
							}
						} else if open[km] != nil {
							if c.st == "up" {
								seenMiss[km] = true
								if miss[km].IsZero() || miss[km].Before(started) {
									miss[km] = now
								}
								if now.Sub(miss[km]) < 150*time.Second {
									want[km] = waits(d, km, sup, c)
								}
							} else {
								want[km] = waits(d, km, sup, c)
							}
						}
						kn := fmt.Sprintf("t%d:d%d:c%d", tNo, d.id, c.id)
						l := c.since
						if c.run != nil {
							l = *c.run
						}
						if open[kn] == nil && l.Before(started) {
							l = started
						}
						if now.Sub(l) >= 400*time.Second && (open[kn] != nil || d.st != "down") {
							want[kn] = waits(d, kn, sup, c)
						}
					}
				}
				for k := range pend {
					if !seen[k] {
						delete(pend, k)
						delete(still, k)
					}
				}
				for k := range miss {
					if !seenMiss[k] {
						delete(miss, k)
					}
				}
				var ev []string
				for k, p := range open {
					if _, ok := want[k]; !ok {
						if p.told {
							ev = append(ev, "resolved "+k)
						}
						delete(open, k)
						stats["resolved"]++
					}
				}
				for k, sup := range want {
					p := open[k]
					if p == nil {
						p = &prob{}
						open[k] = p
						stats["opened"]++
					}
					p.sup = sup
					if sup == "" && !p.told {
						p.told = true
						ev = append(ev, "problem "+k)
					}
					if sup != "" {
						stats[sup]++
					}
				}
				got = nil
				if err := eng.Evaluate(ctx); err != nil {
					t.Fatal(err)
				}
				sort.Strings(ev)
				sort.Strings(got)
				if a, b := strings.Join(ev, "\n"), strings.Join(got, "\n"); a != b {
					t.Fatalf("step %d (%s): events\nmodel:\n%s\nengine:\n%s", step, desc, a, b)
				}
				ps, _ := st.OpenProblems(ctx)
				if len(ps) != len(open) {
					t.Fatalf("step %d (%s): open %d, model %d", step, desc, len(ps), len(open))
				}
				for _, p := range ps {
					if m := open[p.Key]; m == nil || m.sup != p.Suppressed {
						t.Fatalf("step %d: %s suppressed %q, model %v", step, p.Key, p.Suppressed, m)
					}
				}
			}
			t.Log(stats)
		})
	}
}

// TestParentRecoveryStorm: children behind a down router; the router answers
// again and the children's next check has not run yet.
func TestParentRecoveryStorm(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	mk := func(n string, parent int64) int64 {
		id, err := st.CreateDevice(ctx, store.DeviceInput{Name: n, Address: "10.1.0.1", Parent: parent})
		if err != nil {
			t.Fatal(err)
		}
		c, err := st.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckICMP, Name: "Ping", IntervalS: 60})
		if err != nil {
			t.Fatal(err)
		}
		return c*1000 + id
	}
	router := mk("router", 0)
	var kids []int64
	for i := range 20 {
		kids = append(kids, mk(fmt.Sprint("pc", i), router%1000))
	}
	e := New(st, quietLog)
	e.SetClock(func() time.Time { return now })
	n := map[string]int{}
	e.Notify = taking(st, func(x Event) { n[x.Kind]++ })
	save := func(s string, cs ...int64) {
		var rs []store.CheckResult
		for _, c := range cs {
			rs = append(rs, store.CheckResult{CheckID: c / 1000, At: now, Status: s})
		}
		if _, err := st.SaveResults(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if err := e.Evaluate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	all := append([]int64{router}, kids...)
	save("up", all...)
	for range 5 {
		now = now.Add(time.Minute)
		save("down", all...)
	}
	now = now.Add(20 * time.Second)
	save("up", router) // the router is back; the next pings of the others come in 40 s
	now = now.Add(40 * time.Second)
	save("up", all[:len(all)-2]...)
	if n["problem"] != 1 || n["resolved"] != 1 {
		t.Fatalf("told %v, want the router only", n)
	}
	// one stays down by its own result, one gives no result at all
	save("down", all[len(all)-2])
	if n["problem"] != 2 {
		t.Fatalf("told %v, want the one that is still down", n)
	}
	now = now.Add(80 * time.Second)
	save("up", router)
	if n["problem"] != 2 {
		t.Fatalf("told %v before two runs were over", n)
	}
	now = now.Add(40 * time.Second)
	save("up", router)
	if n["problem"] != 3 {
		t.Fatalf("told %v, want also the one without a result", n)
	}
}
