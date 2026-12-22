package alert

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

// TestValueProblemsKeptOpen: an open metric, forecast or anomaly problem
// stays as it is while its check is down or unknown, or is up again but has
// no value yet; it ends on a real value inside the limits, when an up check
// stopped giving the value, and when the check never had it. Nothing new
// opens without a value.
func TestValueProblemsKeptOpen(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	e := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	flat := func(_ context.Context, _ int64, _ string, from, to time.Time) ([]Point, error) {
		var out []Point
		for at := from; at.Before(to); at = at.Add(time.Hour) {
			out = append(out, Point{T: at, V: 10 + float64(at.Hour()%2)})
		}
		return out, nil
	}
	e.History, e.HourlyHistory = flat, flat
	dev := &store.AlertDevice{ID: 1, Status: store.StatusUp}
	for _, tr := range []*store.Trigger{
		{ID: 2, Kind: store.TriggerMetric, Metric: "rtt_ms", Op: ">", Threshold: 50, Enabled: true},
		{ID: 3, Kind: store.TriggerForecast, Metric: "rtt_ms", Op: ">", Threshold: 50, ForS: 86400, Enabled: true},
		{ID: 4, Kind: store.TriggerAnomaly, Metric: "rtt_ms", Op: ">", Threshold: 3, Enabled: true},
	} {
		for _, c := range []struct {
			name   string
			typ    string
			status string
			since  time.Duration
			vals   map[string]float64
			paused bool
			keep   bool
		}{
			{"down", store.CheckICMP, store.StatusDown, time.Minute, map[string]float64{}, false, true},
			{"down, with the last value", store.CheckICMP, store.StatusDown, 48 * time.Hour, map[string]float64{"rtt_ms": 10}, false, true},
			{"unknown", store.CheckICMP, store.StatusUnknown, time.Minute, map[string]float64{"rtt_ms": 10}, false, true},
			{"up again, no value yet", store.CheckICMP, store.StatusUp, time.Minute, map[string]float64{}, false, true},
			{"up for long, the value missing for the first time", store.CheckICMP, store.StatusUp, 48 * time.Hour, map[string]float64{"loss_pct": 0}, false, true},
			{"up, a usual value", store.CheckICMP, store.StatusUp, time.Second, map[string]float64{"rtt_ms": 10}, false, false},
			{"paused", store.CheckICMP, store.StatusUnknown, time.Minute, nil, true, false},
			{"a check without the value", store.CheckTCP, store.StatusDown, time.Minute, nil, false, false},
		} {
			cs := []*store.AlertCheck{{ID: 10, DeviceID: 1, Type: c.typ, Name: "Ping", IntervalS: 60, Paused: c.paused, Status: c.status, StatusSince: now.Add(-c.since), Values: c.vals}}
			k := (&condition{trigger: tr, device: dev, check: cs[0]}).key()
			run := func(open map[string]*store.Problem) []*condition {
				switch tr.Kind {
				case store.TriggerForecast:
					return e.matchForecast(ctx, tr, dev, cs, now, open)
				case store.TriggerAnomaly:
					return e.matchAnomaly(ctx, tr, dev, cs, now, open, map[string]bool{})
				}
				return e.match(tr, dev, cs, now, open, map[string]bool{}, nil)
			}
			got := run(map[string]*store.Problem{k: {Key: k, Detail: "Ping: 80 ms > 50 ms"}})
			if (len(got) == 1) != c.keep || c.keep && got[0].detail != "Ping: 80 ms > 50 ms" {
				t.Errorf("%s, %s: %d kept, want %v", tr.Kind, c.name, len(got), c.keep)
			}
			if got := run(map[string]*store.Problem{}); len(got) != 0 {
				t.Errorf("%s, %s: opened without a value", tr.Kind, c.name)
			}
		}
	}
}

// TestValueMissingWhileUp: an open problem survives runs of an up check
// that lack its value, also after a restart of the server (the first run
// has no rate), and ends when the value stays away for two runs.
func TestValueMissingWhileUp(t *testing.T) {
	v := newEval(t)
	stp := v.check(v.device("sw"), store.CheckSNMPSTP, "Spanning tree")
	v.exec(`DELETE FROM triggers`)
	v.trigger(store.TriggerInput{Name: "Changes", Kind: store.TriggerMetric, Metric: "topology_changes", Op: ">", Threshold: 10})
	with, without := map[string]float64{"topology_changes": 50, "blocked_ports": 1}, map[string]float64{"blocked_ports": 1}
	v.result(store.StatusUp, with, stp)
	v.now = v.now.Add(time.Hour) // up for long
	v.result(store.StatusUp, with, stp)
	const open = "sw: Changes (Spanning tree)"
	v.want("over the limit", open)
	v.told = nil

	v.restart()
	v.now = v.now.Add(30 * time.Second)
	v.result(store.StatusUp, without, stp)
	v.want("first run after the restart", open)
	v.pass(time.Minute)
	v.result(store.StatusUp, with, stp)
	v.want("second run", open)
	v.pass(10 * time.Minute)

	v.result(store.StatusUp, without, stp)
	v.want("missing", open)
	v.pass(2 * time.Minute)
	v.want("missing again, counted anew", open)
	v.wantTold("until here")
	v.pass(30 * time.Second)
	v.want("gone for two runs", "")
	v.wantTold("gone", "resolved sw: Changes")
}

// TestKeptProblemEnds: a metric problem kept open while its check is down
// ends when the check or its device is paused and when the trigger is
// switched off or deleted.
func TestKeptProblemEnds(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	st.SetClock(clock)
	var told []string
	e := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.SetClock(clock)
	e.Notify = func(_ context.Context, evs []Event) {
		for _, ev := range evs {
			if ev.Problem.Title == "Slow" {
				told = append(told, ev.Kind)
			}
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "wan", Address: "10.0.0.1"})
	must(err)
	ping := store.CheckInput{Type: store.CheckICMP, Name: "Ping", IntervalS: 60}
	check, err := st.CreateCheck(ctx, dev, ping)
	must(err)
	slow := store.TriggerInput{Name: "Slow", Kind: store.TriggerMetric, Metric: "rtt_ms", Op: ">", Threshold: 50, Severity: store.SeverityWarning, Enabled: true}
	trig, err := st.CreateTrigger(ctx, slow)
	must(err)
	isOpen := func() bool {
		t.Helper()
		must(e.Evaluate(ctx))
		ps, err := st.OpenProblems(ctx)
		must(err)
		for _, p := range ps {
			if p.Title == "Slow" {
				return true
			}
		}
		return false
	}
	result := func(status string, vals map[string]float64) {
		t.Helper()
		now = now.Add(time.Minute)
		_, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: check, At: now, Status: status, Text: status, Values: vals}})
		must(err)
	}
	bulk := func(v int64) {
		t.Helper()
		_, err := st.BulkUpdate(ctx, []int64{dev}, store.BulkPause, v, "")
		must(err)
	}
	off, paused := slow, ping
	off.Enabled, paused.Paused = false, true
	for _, end := range []struct {
		name     string
		do, undo func()
	}{
		{"a usual value", func() { result(store.StatusUp, map[string]float64{"rtt_ms": 1}) }, func() {}},
		{"check paused", func() { must(st.UpdateCheck(ctx, check, paused)) }, func() { must(st.UpdateCheck(ctx, check, ping)) }},
		{"device paused", func() { bulk(1) }, func() { bulk(0) }},
		{"trigger off", func() { must(st.UpdateTrigger(ctx, trig, off)) }, func() { must(st.UpdateTrigger(ctx, trig, slow)) }},
		{"trigger deleted", func() { must(st.DeleteTrigger(ctx, trig)) }, func() {}},
	} {
		told = nil
		result(store.StatusUp, map[string]float64{"rtt_ms": 80})
		if !isOpen() {
			t.Fatalf("%s: not opened", end.name)
		}
		result(store.StatusDown, map[string]float64{})
		if !isOpen() {
			t.Fatalf("%s: resolved while the check is down", end.name)
		}
		result(store.StatusUp, map[string]float64{"rtt_ms": 81})
		if !isOpen() {
			t.Fatalf("%s: resolved by a value over the limit", end.name)
		}
		result(store.StatusDown, map[string]float64{})
		if !isOpen() || len(told) != 1 {
			t.Fatalf("%s: told %v", end.name, told)
		}
		end.do()
		if isOpen() || len(told) != 2 || told[1] != EventResolved {
			t.Fatalf("%s: still open or not told: %v", end.name, told)
		}
		end.undo()
	}
}
