package store

import (
	"testing"
	"time"
)

// TestDowntime: time in several outages counts once, as unplanned when one
// of them was not in maintenance.
func TestDowntime(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	o := func(from, to int, planned bool) outage {
		return outage{t0.Add(time.Duration(from) * time.Minute), t0.Add(time.Duration(to) * time.Minute), planned}
	}
	for _, c := range []struct {
		name          string
		os            []outage
		down, planned int // minutes
	}{
		{"none", nil, 0, 0},
		{"one", []outage{o(0, 60, false)}, 60, 0},
		{"the same twice", []outage{o(0, 60, false), o(0, 60, false)}, 60, 0},
		{"one inside another", []outage{o(0, 60, false), o(10, 20, false), o(30, 70, false)}, 70, 0},
		{"apart", []outage{o(0, 10, false), o(20, 30, false)}, 20, 0},
		{"touching", []outage{o(0, 10, false), o(10, 30, false)}, 30, 0},
		{"maintenance twice", []outage{o(0, 60, true), o(5, 60, true)}, 0, 60},
		{"both kinds apart", []outage{o(0, 60, false), o(90, 100, true)}, 60, 10},
		{"both kinds overlap", []outage{o(0, 60, true), o(30, 90, false)}, 60, 30},
		{"maintenance inside", []outage{o(0, 60, false), o(10, 20, true)}, 60, 0},
	} {
		down, planned := downtime(c.os)
		if down != time.Duration(c.down)*time.Minute || planned != time.Duration(c.planned)*time.Minute {
			t.Errorf("%s: down %v, planned %v, want %d and %d min", c.name, down, planned, c.down, c.planned)
		}
	}
}
