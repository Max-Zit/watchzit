package alert

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestNoDataAfterGap: after a time without evaluations (the database was
// away, the machine was suspended) no-data counts from its end; checks that
// stay silent then are told, and one that was silent before stays open.
func TestNoDataAfterGap(t *testing.T) {
	v := newEval(t)
	dev := v.device("nas")
	a, b := v.check(dev, store.CheckICMP, "A"), v.check(dev, store.CheckICMP, "B")
	v.trigger(store.TriggerInput{Name: "Silent", Kind: store.TriggerNoData, ForS: 600})
	v.result(store.StatusUp, nil, b)
	v.open()
	for range 11 { // B is silent before the gap
		v.result(store.StatusUp, nil, a)
		v.pass(time.Minute)
	}
	const onlyB = "nas: Silent (B)"
	v.want("before the gap", onlyB)

	v.now = v.now.Add(5 * time.Minute)
	gone, cancel := context.WithCancel(bg)
	cancel()
	if v.e.Evaluate(gone) == nil { // evaluations that fail do not count
		t.Fatal("no error without a database")
	}
	v.now = v.now.Add(time.Hour)
	v.want("after the gap", onlyB)
	v.pass(9*time.Minute + 30*time.Second)
	v.want("not yet", onlyB)
	v.pass(30 * time.Second)
	v.want("silent since", "nas: Silent (A), nas: Silent (B)")
}

// TestNoDataShorterInterval: a check that is told to run every minute
// instead of every hour is not silent for the time before; it is when no
// value comes at the new interval.
func TestNoDataShorterInterval(t *testing.T) {
	v := newEval(t)
	in := store.CheckInput{Type: store.CheckICMP, Name: "Ping", IntervalS: 3600}
	c, err := v.st.CreateCheck(bg, v.device("nas"), in)
	v.must(err)
	v.trigger(store.TriggerInput{Name: "Silent", Kind: store.TriggerNoData, ForS: 120})
	v.result(store.StatusUp, nil, c)
	v.pass(50 * time.Minute)
	in.IntervalS = 60
	v.must(v.st.UpdateCheck(bg, c, in))
	v.want("changed", "")
	v.pass(2 * time.Minute)
	v.want("two minutes later", "")
	v.pass(30 * time.Second)
	v.want("silent at the new interval", "nas: Silent (Ping)")
}
