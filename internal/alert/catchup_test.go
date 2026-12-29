package alert

import (
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestCatchUpOpensNothing: results from the queue of a remote collector
// tell how it was hours ago; they open no problem, a present one does.
func TestCatchUpOpensNothing(t *testing.T) {
	v := newEval(t)
	v.exec(`DELETE FROM triggers`)
	d := v.device("d1")
	coll := v.device("probe")
	v.exec(`UPDATE devices SET agent_key='x', collector=true WHERE id=$1`, coll)
	v.exec(`UPDATE devices SET collector_id=$2 WHERE id=$1`, d, coll)
	web, ping := v.check(d, store.CheckTCP, "web"), v.check(d, store.CheckICMP, "ping")
	v.trigger(store.TriggerInput{Name: "Check down", Kind: store.TriggerCheckDown, ForS: 60})
	v.trigger(store.TriggerInput{Name: "Loss", Kind: store.TriggerMetric, Metric: "loss_pct", Op: ">", Threshold: 50, CheckTypes: []string{store.CheckICMP}})
	v.result(store.StatusUp, map[string]float64{"loss_pct": 0}, web, ping)
	v.want("before", "")
	v.pass(4 * time.Hour)
	now := v.now
	v.now = now.Add(-3 * time.Hour)
	v.result(store.StatusDown, nil, web)
	v.result(store.StatusUp, map[string]float64{"loss_pct": 90}, ping)
	v.now = now
	v.want("old results", "")
	for range 3 {
		v.now = v.now.Add(time.Minute)
		v.result(store.StatusDown, nil, web)
		v.result(store.StatusUp, map[string]float64{"loss_pct": 90}, ping)
	}
	v.want("present results", "d1: Check down (web), d1: Loss (ping)")
}

// TestMissedPollKeepsWaiting: a poll that fails now and then does not start
// the waiting time of a trigger anew; a value inside the limits does.
func TestMissedPollKeepsWaiting(t *testing.T) {
	v := newEval(t)
	v.exec(`DELETE FROM triggers`)
	c := v.check(v.device("sw"), store.CheckICMP, "ping")
	v.trigger(store.TriggerInput{Name: "Loss", Kind: store.TriggerMetric, Metric: "loss_pct", Op: ">", Threshold: 50, ForS: 300, CheckTypes: []string{store.CheckICMP}})
	run := func(minutes, badEvery int, val float64) {
		for i := 1; i <= minutes; i++ {
			if badEvery > 0 && i%badEvery == 0 {
				v.result(store.StatusDown, map[string]float64{}, c)
			} else {
				v.result(store.StatusUp, map[string]float64{"loss_pct": val}, c)
			}
			v.pass(time.Minute)
		}
	}
	run(3, 0, 90)
	run(1, 0, 10)
	run(4, 0, 90)
	v.want("not five minutes yet", "")
	run(1, 0, 10)
	run(7, 3, 90)
	v.want("every third poll fails", "sw: Loss (ping)")
}

// TestCatchUpKeepsOpen: old results neither end an open problem nor open one
// about the whole device.
func TestCatchUpKeepsOpen(t *testing.T) {
	v := newEval(t)
	v.exec(`DELETE FROM triggers`)
	d, coll := v.device("d1"), v.device("probe")
	v.exec(`UPDATE devices SET agent_key='x', collector=true WHERE id=$1`, coll)
	v.exec(`UPDATE devices SET collector_id=$2 WHERE id=$1`, d, coll)
	c := v.check(d, store.CheckICMP, "ping")
	v.trigger(store.TriggerInput{Name: "Loss", Kind: store.TriggerMetric, Metric: "loss_pct", Op: ">", Threshold: 50, CheckTypes: []string{store.CheckICMP}})
	v.trigger(store.TriggerInput{Name: "Device down", Kind: store.TriggerDeviceDown})
	v.result(store.StatusUp, map[string]float64{"loss_pct": 90}, c)
	v.want("loss", "d1: Loss (ping)")
	at := v.now
	v.pass(4 * time.Hour)
	for i := range 20 { // ten minutes of replay
		now := v.now
		v.now = at.Add(time.Duration(i+1) * time.Minute)
		st := store.StatusUp
		if i > 10 {
			st = store.StatusDown
		}
		v.result(st, map[string]float64{"loss_pct": 90}, c)
		v.now = now.Add(30 * time.Second)
		v.want("replay", "d1: Loss (ping)")
	}
	v.result(store.StatusUp, map[string]float64{"loss_pct": 0}, c)
	v.want("over", "")
}
