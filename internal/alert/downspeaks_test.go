package alert

import (
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// downSpeaks: check-down keeps quiet on a down device only when an
// enabled device-down trigger covers that device (scope) and has opened
// its problem or will open it no later than the check-down trigger would.
func TestDownSpeaks(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	dev := &store.AlertDevice{ID: 1, GroupID: 7, Status: store.StatusDown, StatusSince: now.Add(-2 * time.Minute)}
	check := &store.Trigger{Kind: store.TriggerCheckDown, ForS: 60}
	dd := func(device, group int64, forS int) *store.Trigger {
		return &store.Trigger{Kind: store.TriggerDeviceDown, DeviceID: device, GroupID: group, ForS: forS, Enabled: true}
	}
	for _, tc := range []struct {
		name string
		down []*store.Trigger
		dev  *store.AlertDevice
		want bool
	}{
		{"no device-down trigger", nil, dev, false},
		{"every device", []*store.Trigger{dd(0, 0, 60)}, dev, true},
		{"this device", []*store.Trigger{dd(1, 0, 60)}, dev, true},
		{"another device", []*store.Trigger{dd(2, 0, 60)}, dev, false},
		{"this group", []*store.Trigger{dd(0, 7, 60)}, dev, true},
		{"another group", []*store.Trigger{dd(0, 8, 60)}, dev, false},
		{"its time passed", []*store.Trigger{dd(0, 0, 90)}, dev, true},
		{"waits longer than check-down", []*store.Trigger{dd(0, 0, 3600)}, dev, false},
		{"one of several", []*store.Trigger{dd(2, 0, 60), dd(0, 7, 30)}, dev, true},
		{"device up", []*store.Trigger{dd(0, 0, 60)}, &store.AlertDevice{ID: 1, Status: store.StatusUp}, false},
	} {
		if got := downSpeaks(tc.down, check, tc.dev, now); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestCheckDownStaysOpenUnderDeviceDown: when device-down waits longer than
// check-down, the check-down problems open first; once device-down speaks
// for the device they stay open (no "resolved" while the checks are still
// down), but no new ones open. No-data the same.
func TestCheckDownStaysOpenUnderDeviceDown(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	e := New(nil, nil)
	dev := &store.AlertDevice{ID: 1, Status: store.StatusDown, StatusSince: now.Add(-2 * time.Hour)}
	old := now.Add(-2 * time.Hour)
	cs := []*store.AlertCheck{
		{ID: 10, DeviceID: 1, Type: "ping", Name: "Ping", Status: store.StatusDown, StatusSince: old, LastRun: &old},
		{ID: 11, DeviceID: 1, Type: "tcp", Name: "SSH", Status: store.StatusDown, StatusSince: old, LastRun: &old},
	}
	down := []*store.Trigger{{ID: 1, Kind: store.TriggerDeviceDown, ForS: 3600, Enabled: true}}
	for _, tr := range []*store.Trigger{
		{ID: 2, Kind: store.TriggerCheckDown, ForS: 60, Enabled: true},
		{ID: 3, Kind: store.TriggerNoData, ForS: 600, Enabled: true},
	} {
		// device-down has taken over; only check 10's problem was open
		k := (&condition{trigger: tr, device: dev, check: cs[0]}).key()
		open := map[string]*store.Problem{k: {Key: k}}
		got := e.match(tr, dev, cs, now, open, map[string]bool{}, down)
		if len(got) != 1 || got[0].check.ID != 10 {
			t.Fatalf("%s: %d conditions", tr.Kind, len(got))
		}
		// nothing open: device-down says it all
		if got := e.match(tr, dev, cs, now, map[string]*store.Problem{}, map[string]bool{}, down); len(got) != 0 {
			t.Fatalf("%s: new problems under device-down: %d", tr.Kind, len(got))
		}
		// the check came back: its problem resolves
		up := []*store.AlertCheck{{ID: 10, DeviceID: 1, Type: "ping", Name: "Ping", Status: store.StatusUp, StatusSince: now, LastRun: &now}}
		if got := e.match(tr, dev, up, now, open, map[string]bool{}, down); len(got) != 0 {
			t.Fatalf("%s: a check that is up kept its problem", tr.Kind)
		}
	}
}
