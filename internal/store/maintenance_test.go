package store

import (
	"testing"
	"time"
)

// TestMaintenanceWindow: a repeating window is on in each of its windows,
// off between them, and over after its last day.
func TestMaintenanceWindow(t *testing.T) {
	loc := time.Local
	start := time.Date(2026, 11, 2, 22, 0, 0, 0, loc)
	m := &Maintenance{StartsAt: start, EndsAt: start.Add(2 * time.Hour), Repeat: "weekly"}
	for _, c := range []struct {
		at     time.Time
		active bool
	}{
		{start.Add(-time.Minute), false},
		{start.Add(time.Hour), true},
		{start.Add(3 * time.Hour), false},
		{start.AddDate(0, 0, 7).Add(30 * time.Minute), true},
		{start.AddDate(0, 0, 8), false},
		{start.AddDate(0, 0, 70).Add(time.Minute), true},
	} {
		if got := m.Active(c.at); got != c.active {
			t.Errorf("%v: active %v", c.at, got)
		}
	}
	if n := m.Next(start.Add(3 * time.Hour)); !n.Equal(start.AddDate(0, 0, 7)) {
		t.Errorf("next %v", n)
	}
	until := start.AddDate(0, 0, 14).Add(time.Hour)
	m.RepeatUntil = &until
	if m.Active(start.AddDate(0, 0, 21).Add(time.Minute)) || !m.Over(start.AddDate(0, 0, 15)) || m.Over(start.AddDate(0, 0, 13)) {
		t.Error("repetition did not end on its last day")
	}
	monthly := &Maintenance{StartsAt: time.Date(2026, 1, 31, 1, 0, 0, 0, loc), EndsAt: time.Date(2026, 1, 31, 3, 0, 0, 0, loc), Repeat: "monthly"}
	if !monthly.Active(time.Date(2026, 3, 31, 2, 0, 0, 0, loc)) {
		t.Error("monthly window missed")
	}
	once := &Maintenance{StartsAt: start, EndsAt: start.Add(time.Hour)}
	if !once.Active(start.Add(time.Minute)) || once.Active(start.AddDate(0, 0, 7)) || !once.Over(start.Add(2*time.Hour)) {
		t.Error("a single window")
	}
}

// TestMaintenanceMonthlyEnd: a monthly window on the 29th–31st runs on the
// last day of shorter months instead of rolling into the next one (A9), at
// the same wall-clock time across DST, also when it spans midnight.
func TestMaintenanceMonthlyEnd(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	old := time.Local
	time.Local = loc // occurrences are in the server's time zone
	defer func() { time.Local = old }()

	for _, c := range []struct {
		year int
		want []string
	}{
		{2026, []string{"2026-01-31", "2026-02-28", "2026-03-31", "2026-04-30", "2026-05-31", "2026-06-30"}},
		{2028, []string{"2028-01-31", "2028-02-29", "2028-03-31", "2028-04-30", "2028-05-31", "2028-06-30"}},
	} {
		start := time.Date(c.year, 1, 31, 1, 0, 0, 0, loc)
		m := &Maintenance{StartsAt: start, EndsAt: start.Add(2 * time.Hour), Repeat: "monthly"}
		for k, want := range c.want {
			o := m.occurrence(k)
			if o.Format("2006-01-02") != want || o.Hour() != 1 || o.Minute() != 0 {
				t.Errorf("occurrence %d: %v, want %s 01:00", k, o, want)
			}
			// Window finds it from shortly before and inside it
			if from, _, ok := m.Window(o.Add(-time.Hour)); !ok || !from.Equal(o) {
				t.Errorf("window before %s: %v %v", want, from, ok)
			}
			if !m.Active(o.Add(90 * time.Minute)) {
				t.Errorf("not active on %s", want)
			}
		}
		// never on the day after a short month's end (the old Mar 3 roll-over)
		if m.Active(time.Date(c.year, 3, 3, 2, 0, 0, 0, loc)) || m.Active(time.Date(c.year, 5, 1, 2, 0, 0, 0, loc)) {
			t.Error("window rolled into the next month")
		}
	}

	// a window across midnight: Jan 31 23:00 – Feb 1 01:00
	start := time.Date(2026, 1, 31, 23, 0, 0, 0, loc)
	m := &Maintenance{StartsAt: start, EndsAt: start.Add(2 * time.Hour), Repeat: "monthly"}
	feb := time.Date(2026, 2, 28, 23, 0, 0, 0, loc)
	if !m.Active(feb.Add(30*time.Minute)) || !m.Active(time.Date(2026, 3, 1, 0, 30, 0, 0, loc)) || m.Active(time.Date(2026, 3, 1, 1, 30, 0, 0, loc)) {
		t.Error("midnight window in February")
	}
	if n := m.Next(time.Date(2026, 3, 1, 2, 0, 0, 0, loc)); !n.Equal(time.Date(2026, 3, 31, 23, 0, 0, 0, loc)) {
		t.Errorf("next after February: %v", n)
	}
	if n := m.Next(time.Date(2026, 4, 1, 2, 0, 0, 0, loc)); !n.Equal(time.Date(2026, 4, 30, 23, 0, 0, 0, loc)) {
		t.Errorf("next after March: %v", n)
	}
}

// TestMaintenanceLengthClockChange: a repetition whose first window was set
// over a clock change lasts as long as the times that were typed say, in
// every zone; a window that runs over a change keeps its length.
func TestMaintenanceLengthClockChange(t *testing.T) {
	old := time.Local
	defer func() { time.Local = old }()
	for _, c := range []struct{ zone, spring, autumn string }{
		{"Europe/Belgrade", "2027-03-27", "2027-10-30"},
		{"America/New_York", "2027-03-13", "2027-11-06"},
		{"Australia/Lord_Howe", "2027-10-02", "2027-04-03"}, // half an hour
		{"UTC", "2027-03-27", "2027-10-30"},
		{"Asia/Tokyo", "2027-03-27", "2027-10-30"},
	} {
		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Skip("no time zone data:", err)
		}
		time.Local = loc
		for _, first := range []string{c.spring, c.autumn, "2027-01-10"} {
			for repeat, step := range map[string]int{"daily": 1, "weekly": 7} {
				day, _ := time.ParseInLocation("2006-01-02", first, loc)
				y, mo, d := day.Date()
				start, end := time.Date(y, mo, d, 22, 0, 0, 0, loc), time.Date(y, mo, d+1, 4, 0, 0, 0, loc)
				m := &Maintenance{StartsAt: start, EndsAt: end, Repeat: repeat}
				if from, to, ok := m.Window(start.Add(-time.Hour)); !ok || !from.Equal(start) || !to.Equal(end) {
					t.Errorf("%s %s %s: first window %v – %v", c.zone, first, repeat, from, to)
				}
				for k := step; k < 400; k += step {
					noon := time.Date(y, mo, d+k, 12, 0, 0, 0, loc)
					from, to, ok := m.Window(noon)
					if !ok || from.Format("2006-01-02 15:04") != noon.Format("2006-01-02")+" 22:00" || to.Sub(from) != 6*time.Hour {
						t.Fatalf("%s %s %s, day %d: %v – %v", c.zone, first, repeat, k, from, to)
					}
					_, a := from.Zone()
					if _, b := to.Zone(); a == b && to.Format("15:04") != "04:00" {
						t.Fatalf("%s %s %s, day %d: ends %v", c.zone, first, repeat, k, to)
					}
					if !m.Active(to.Add(-time.Second)) || m.Active(to) {
						t.Fatalf("%s %s %s, day %d: not on until %v", c.zone, first, repeat, k, to)
					}
				}
			}
		}
	}
}

// TestMaintenanceWithinDoubleHour: a first window inside the hour that comes
// twice has a length.
func TestMaintenanceWithinDoubleHour(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	old := time.Local
	time.Local = loc
	defer func() { time.Local = old }()
	start := time.Date(2027, 10, 31, 0, 45, 0, 0, time.UTC) // 02:45 summer time
	m := &Maintenance{StartsAt: start, EndsAt: start.Add(30 * time.Minute), Repeat: "daily"}
	if from, to, ok := m.Window(start.Add(2 * time.Hour)); !ok || to.Sub(from) != 30*time.Minute {
		t.Errorf("%v – %v", from, to)
	}
}
