package alert

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// usually is a history that is always about 10.
func usually(calls *int) func(context.Context, int64, string, time.Time, time.Time) ([]Point, error) {
	return func(_ context.Context, _ int64, _ string, from, to time.Time) ([]Point, error) {
		*calls++
		var out []Point
		for at := from; at.Before(to); at = at.Add(time.Hour) {
			out = append(out, Point{T: at, V: 10 + float64(at.Hour()%3)})
		}
		return out, nil
	}
}

// TestAnomalyMissedPoll: a poll that fails now and then does not start the
// waiting time of an unusual value anew; a usual value does.
func TestAnomalyMissedPoll(t *testing.T) {
	v := newEval(t)
	v.exec(`DELETE FROM triggers`)
	c := v.check(v.device("sw"), store.CheckICMP, "ping")
	v.trigger(store.TriggerInput{Name: "Odd", Kind: store.TriggerAnomaly, Metric: "rtt_ms", Op: ">", Threshold: 3, ForS: 300})
	calls := 0
	v.e.HourlyHistory = usually(&calls)
	run := func(minutes, badEvery int, val float64) {
		for i := 1; i <= minutes; i++ {
			if badEvery > 0 && i%badEvery == 0 {
				v.result(store.StatusDown, map[string]float64{}, c)
			} else {
				v.result(store.StatusUp, map[string]float64{"rtt_ms": val}, c)
			}
			v.pass(time.Minute)
		}
	}
	run(4, 0, 900)
	run(1, 0, 10)
	run(4, 0, 900)
	v.want("not five minutes yet", "")
	run(1, 0, 10)
	run(7, 3, 900)
	v.want("every third poll fails", "sw: Odd (ping)")
}

// TestBaselinesOneByOne: an evaluation learns only as many usual values as
// it has time for, and they are not all due at the same time again.
func TestBaselinesOneByOne(t *testing.T) {
	old := trendBudget
	trendBudget = 0
	defer func() { trendBudget = old }()
	v := newEval(t)
	v.exec(`DELETE FROM triggers`)
	dev := v.device("sw")
	var cs []int64
	for range 5 {
		cs = append(cs, v.check(dev, store.CheckICMP, "ping"))
	}
	v.trigger(store.TriggerInput{Name: "Odd", Kind: store.TriggerAnomaly, Metric: "rtt_ms", Op: ">", Threshold: 3})
	calls := 0
	v.e.HourlyHistory = usually(&calls)
	v.result(store.StatusUp, map[string]float64{"rtt_ms": 900}, cs...)
	for i := 1; i <= 7; i++ {
		v.must(v.e.Evaluate(bg))
		if calls != min(i, 5) {
			t.Fatalf("%d histories read after %d evaluations", calls, i)
		}
	}
	if ps, err := v.st.OpenProblems(bg); err != nil || len(ps) != 5 {
		t.Fatalf("%d problems, %v", len(ps), err)
	}
	at := map[time.Time]bool{}
	for _, b := range v.e.baselines {
		if at[b.at] = true; b.at.After(v.now) || v.now.Sub(b.at) > baselineEvery/3 {
			t.Fatalf("learned at %v, now %v", b.at, v.now)
		}
	}
	if len(at) < 2 {
		t.Fatal("all of them are due at the same time")
	}
	// due again: the old ones serve until it is their turn
	v.now = v.now.Add(2 * time.Hour)
	v.result(store.StatusUp, map[string]float64{"rtt_ms": 900}, cs...)
	v.told, calls = nil, 0
	v.must(v.e.Evaluate(bg))
	if calls != 1 {
		t.Fatalf("%d histories read, want 1", calls)
	}
	v.wantTold("due again")
}
