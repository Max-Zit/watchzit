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

// TestMaintenanceLastNight: the last window of a repetition runs to its own
// end, also over midnight after the last day and over a change to or from
// summer time. The list from the database holds every window that is on
// (Active), and the engine suppresses problems for exactly that time.
func TestMaintenanceLastNight(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	old := time.Local
	time.Local = loc // repetitions are in the server's time zone
	defer func() { time.Local = old }()
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var now time.Time
	clock := func() time.Time { return now }
	st.SetClock(clock)
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	now = at("2026-01-01 00:00")
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "nas", Address: "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	check, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckICMP, Name: "Ping", IntervalS: 60})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: check, At: now, Status: store.StatusDown, Text: "timeout"}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, repeat, from string
		length             time.Duration
		lastDay            string // the form stores its last second
		start, end         string // the last window
	}{
		{"daily", "daily", "2026-11-02 22:00", 4 * time.Hour, "2026-11-05", "2026-11-05 22:00", "2026-11-06 02:00"},
		{"weekly", "weekly", "2026-11-02 22:00", 4 * time.Hour, "2026-11-16", "2026-11-16 22:00", "2026-11-17 02:00"},
		{"weekly, two days long", "weekly", "2026-11-02 22:00", 50 * time.Hour, "2026-11-16", "2026-11-16 22:00", "2026-11-19 00:00"},
		{"monthly, short month", "monthly", "2026-01-31 23:00", 2 * time.Hour, "2026-02-28", "2026-02-28 23:00", "2026-03-01 01:00"},
		{"to summer time", "daily", "2026-03-20 22:00", 6 * time.Hour, "2026-03-28", "2026-03-28 22:00", "2026-03-29 05:00"},
		{"two days to summer time", "weekly", "2026-03-20 22:00", 48 * time.Hour, "2026-03-27", "2026-03-27 22:00", "2026-03-29 23:00"},
		{"from summer time", "daily", "2026-10-20 22:00", 6 * time.Hour, "2026-10-24", "2026-10-24 22:00", "2026-10-25 03:00"},
		{"last day before the next one", "weekly", "2026-11-02 22:00", 4 * time.Hour, "2026-11-15", "2026-11-09 22:00", "2026-11-10 02:00"},
	} {
		from, until := at(c.from), at(c.lastDay+" 23:59").Add(59*time.Second)
		id, err := st.CreateMaintenance(ctx, store.Maintenance{Name: c.name, StartsAt: from, EndsAt: from.Add(c.length), Repeat: c.repeat, RepeatUntil: &until, DeviceIDs: []int64{dev}})
		if err != nil {
			t.Fatal(err)
		}
		e := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		e.SetClock(clock)
		start, end := at(c.start), at(c.end)
		for _, x := range []struct {
			at time.Time
			on bool
		}{
			{start.Add(-time.Minute), false},
			{start, true},
			{until.Add(time.Second), until.Before(end)}, // the midnight after the last day
			{end.Add(-time.Second), true},
			{end, false},
			{end.Add(24 * time.Hour), false},
		} {
			now = x.at
			ms, err := st.Maintenances(ctx, now)
			if err != nil {
				t.Fatal(err)
			}
			on := false
			for _, m := range ms {
				on = on || m.Active(now)
			}
			if on != x.on {
				t.Errorf("%s at %v: on %v, want %v", c.name, now, on, x.on)
			}
			if err := e.Evaluate(ctx); err != nil {
				t.Fatal(err)
			}
			ps, _ := st.OpenProblems(ctx)
			if len(ps) != 1 || (ps[0].Suppressed == "maintenance") != x.on {
				t.Errorf("%s at %v: problems %+v, want in maintenance %v", c.name, now, ps, x.on)
			}
		}
		if _, err := st.EndMaintenance(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
}
