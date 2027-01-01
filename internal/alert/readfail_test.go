package alert

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestUnreadableHistoryKeepsProblems: when the history of a value cannot be
// read, open forecast and anomaly problems stay as they are; it is read
// again at the next evaluation, not half an hour later.
func TestUnreadableHistoryKeepsProblems(t *testing.T) {
	v := newEval(t)
	c := v.check(v.device("nas"), store.CheckICMP, "Ping")
	v.trigger(store.TriggerInput{Name: "Soon", Kind: store.TriggerForecast, Metric: "rtt_ms", Op: ">", Threshold: 1000, ForS: 86400})
	v.trigger(store.TriggerInput{Name: "Odd", Kind: store.TriggerAnomaly, Metric: "rtt_ms", Op: ">", Threshold: 3})
	fail, calls := false, 0
	points := func(every time.Duration, value func(age time.Duration) float64) func(context.Context, int64, string, time.Time, time.Time) ([]Point, error) {
		return func(_ context.Context, _ int64, _ string, from, to time.Time) ([]Point, error) {
			calls++
			if fail {
				return nil, errors.New("the database is away")
			}
			var out []Point
			for at := from; at.Before(to); at = at.Add(every) {
				out = append(out, Point{T: at, V: value(to.Sub(at))})
			}
			return out, nil
		}
	}
	v.e.History = points(time.Hour, func(age time.Duration) float64 { return 900 - 10*age.Hours() })
	v.e.HourlyHistory = points(time.Hour, func(age time.Duration) float64 { return 10 + float64(int(age.Hours())%3) })
	step := func() {
		v.now = v.now.Add(time.Minute)
		v.result(store.StatusUp, map[string]float64{"rtt_ms": 900}, c)
	}
	step()
	v.want("found", "nas: Odd (Ping), nas: Soon (Ping)")
	v.told = nil

	fail = true
	v.now = v.now.Add(2 * time.Hour) // both are worked out again
	step()
	v.want("not read", "nas: Odd (Ping), nas: Soon (Ping)")
	before := calls
	step()
	v.want("still not read", "nas: Odd (Ping), nas: Soon (Ping)")
	if calls != before+2 {
		t.Fatalf("%d reads, want both histories again", calls-before)
	}
	v.wantTold("not read")
	fail = false
	v.e.History = points(time.Hour, func(time.Duration) float64 { return 900 })
	v.e.HourlyHistory = points(time.Hour, func(age time.Duration) float64 { return 900 + float64(int(age.Hours())%3) })
	step()
	v.want("read again", "")
	v.wantTold("read again", "resolved nas: Odd", "resolved nas: Soon")
}

// TestHAGroupUnread: a HA problem stays while the groups cannot be read,
// and says which members have no result instead of calling them up.
func TestHAGroupUnread(t *testing.T) {
	v := newEval(t)
	v.exec(`UPDATE triggers SET enabled=false WHERE kind <> 'ha_degraded'`)
	a, b, c := v.device("a"), v.device("b"), v.device("c")
	ca, cb := v.check(a, store.CheckICMP, "Ping"), v.check(b, store.CheckICMP, "Ping")
	v.check(c, store.CheckICMP, "Ping")
	m, err := v.st.CreateMap(bg, "Edge", "")
	v.must(err)
	_, err = v.st.SaveMapLayout(bg, m, &store.MapLayout{
		Nodes: []store.MapNode{{ID: -1, Kind: "device", DeviceID: a}, {ID: -2, Kind: "device", DeviceID: b, X: 100}, {ID: -3, Kind: "device", DeviceID: c, X: 200}},
		HA:    []store.MapHA{{ID: -1, Name: "pair", Kind: "firewall", Nodes: []int64{-1, -2, -3}}}})
	v.must(err)
	detail := func() string {
		ps, err := v.st.OpenProblems(bg)
		v.must(err)
		if len(ps) != 1 {
			t.Fatalf("%d problems", len(ps))
		}
		return ps[0].Detail
	}
	v.result(store.StatusUp, nil, ca)
	v.result(store.StatusDown, nil, cb)
	v.pass(5 * time.Minute)
	if d := detail(); d != "pair: b down, a still up, c unknown" {
		t.Fatalf("detail %q", d)
	}
	v.told = nil
	v.exec(`ALTER TABLE map_ha RENAME TO away`)
	v.pass(time.Minute)
	if d := detail(); !strings.HasPrefix(d, "pair: b down") {
		t.Fatalf("detail %q", d)
	}
	v.exec(`ALTER TABLE away RENAME TO map_ha`)
	v.pass(time.Minute)
	v.wantTold("groups away and back")
	v.result(store.StatusUp, nil, cb)
	v.pass(time.Minute)
	v.wantTold("both up", "resolved b: HA group without redundancy")
}

// TestHAProblemOverMapSave: saving the map (a person or the map itself)
// neither ends nor repeats the open problem of its HA group.
func TestHAProblemOverMapSave(t *testing.T) {
	v := newEval(t)
	v.exec(`UPDATE triggers SET enabled=false WHERE kind <> 'ha_degraded'`)
	a, b := v.device("a"), v.device("b")
	ca, cb := v.check(a, store.CheckICMP, "Ping"), v.check(b, store.CheckICMP, "Ping")
	m, err := v.st.CreateMap(bg, "Edge", "")
	v.must(err)
	_, err = v.st.SaveMapLayout(bg, m, &store.MapLayout{
		Nodes: []store.MapNode{{ID: -1, Kind: "device", DeviceID: a}, {ID: -2, Kind: "device", DeviceID: b, X: 100}},
		HA:    []store.MapHA{{ID: -1, Name: "pair", Kind: "firewall", Nodes: []int64{-1, -2}}}})
	v.must(err)
	v.result(store.StatusUp, nil, ca)
	v.result(store.StatusDown, nil, cb)
	v.pass(5 * time.Minute)
	v.wantTold("down", "problem b: HA group without redundancy")
	for _, save := range []func(context.Context, int64, *store.MapLayout) (*store.MapLayout, error){v.st.SaveMapLayout, v.st.SaveAutoMap} {
		l, err := v.st.MapLayout(bg, m)
		v.must(err)
		l.Nodes[0].X++
		_, err = save(bg, m, l)
		v.must(err)
		v.pass(5 * time.Minute)
		v.wantTold("saved")
	}
}
