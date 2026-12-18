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
