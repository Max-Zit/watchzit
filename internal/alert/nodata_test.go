package alert

import (
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestNoDataSlowCheck: a check that runs less often than the no-data
// trigger's time is not silent between its runs, only after two of them
// were missed; a fast check keeps the trigger's own time.
func TestNoDataSlowCheck(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	e := New(nil, nil)
	dev := &store.AlertDevice{ID: 1, Status: store.StatusUp}
	tr := &store.Trigger{ID: 3, Kind: store.TriggerNoData, ForS: 120, Enabled: true}
	for _, c := range []struct {
		interval int
		age      time.Duration
		want     int
	}{
		{3600, 59 * time.Minute, 0},
		{3600, 2 * time.Hour, 0},
		{3600, 2*time.Hour + 30*time.Second, 1},
		{60, 2*time.Minute + 29*time.Second, 0},
		{60, 2*time.Minute + 30*time.Second, 1},
		{10, 119 * time.Second, 0},
		{10, 2 * time.Minute, 1},
	} {
		last := now.Add(-c.age)
		cs := []*store.AlertCheck{{ID: 10, DeviceID: 1, Name: "TLS", IntervalS: c.interval, Status: store.StatusUp, LastRun: &last}}
		if got := e.match(tr, dev, cs, now, map[string]*store.Problem{}, map[string]bool{}, nil); len(got) != c.want {
			t.Errorf("every %d s, %v old: %d problems, want %d", c.interval, c.age, len(got), c.want)
		}
	}
}
