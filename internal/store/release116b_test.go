package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestMaintenanceSetOverClockChange: what may repeat is judged by the times
// that were typed, and the last window of a repetition that was first set
// over a change is listed until its end.
func TestMaintenanceSetOverClockChange(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	old := time.Local
	time.Local = loc
	// after the pool is closed: its goroutines read the time
	t.Cleanup(func() { time.Local = old })
	ctx := context.Background()
	st := open(t)
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "srv", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	add := func(from, to, until string) error {
		u := at(until)
		_, err := st.CreateMaintenance(ctx, store.Maintenance{Name: "x", StartsAt: at(from), EndsAt: at(to), Repeat: "daily", RepeatUntil: &u, DeviceIDs: []int64{dev}})
		return err
	}
	if add("2027-03-28 00:00", "2027-03-29 00:00", "2027-04-02 23:59") == nil {
		t.Error("a whole day every day was accepted on the short day")
	}
	if err := add("2027-10-31 00:00", "2027-10-31 23:30", "2027-11-02 23:59"); err != nil {
		t.Errorf("almost a day on the long day: %v", err)
	}
	if err := add("2027-03-27 22:00", "2027-03-28 04:00", "2027-04-01 22:00"); err != nil {
		t.Fatal(err)
	}
	now := at("2027-04-02 03:59") // in the last window, the first one was an hour shorter
	ms, err := st.Maintenances(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	on := false
	for _, m := range ms {
		on = on || m.StartsAt.Equal(at("2027-03-27 22:00")) && m.Active(now)
	}
	if !on {
		t.Errorf("not on at the end of the last window: %+v", ms)
	}
}
