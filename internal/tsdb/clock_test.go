package tsdb

import (
	"context"
	"testing"
	"time"
)

// TestClockAhead: a clock that runs years ahead for a while deletes
// nothing, and data goes on being summed up after it was set right.
func TestClockAhead(t *testing.T) {
	ctx := context.Background()
	d, pool := newDB(t)
	start := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
	now := start
	d.SetClock(func() time.Time { return now })
	hours := func(n int) {
		t.Helper()
		for range n {
			d.Add(Sample{Series: 1, T: now.Add(time.Minute), V: 1}, Sample{Series: 1, T: now.Add(30 * time.Minute), V: 3})
			if err := d.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Hour + 3*time.Minute).Truncate(time.Hour).Add(3 * time.Minute)
			if err := d.Maintain(ctx); err != nil {
				t.Fatal(err)
			}
			now = now.Truncate(time.Hour)
		}
	}
	hours(30)
	right := now
	now = now.AddDate(5, 0, 0) // a dead battery
	hours(3)
	if n := count(t, pool, `SELECT count(*) FROM samples_raw WHERE hour < '2027-01-01'`); n != 30 {
		t.Fatalf("%d of 30 hours left after the jump", n)
	}
	now = right.Add(3 * time.Hour)
	hours(48)
	if n := count(t, pool, `SELECT count(*) FROM tsdb_marks WHERE kind='hold'`); n != 0 {
		t.Fatal("expiry still held after the clock was set right")
	}
	if n := count(t, pool, `SELECT count(*) FROM tsdb_marks WHERE upto > '2027-01-01'`); n != 0 {
		t.Fatal("marks of the wrong time left")
	}
	for _, to := range []time.Time{start.AddDate(0, 0, 1), start.AddDate(0, 0, 3)} { // summaries of both days
		from := to.AddDate(0, 0, -1)
		r, err := d.fetchTier(ctx, tier5m, 1, from, to, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := 48.0
		if n := samples(r); n != want {
			t.Fatalf("%v: %v samples in the summary, want %v", from, n, want)
		}
	}
}

// TestLateSamplesReachSummaries: samples of a closed day and month (a
// collector that was offline) get into the 5-minute and hourly summaries;
// when the raw data of the day is gone, what was summed up stays.
func TestLateSamplesReachSummaries(t *testing.T) {
	ctx := context.Background()
	d, pool := newDB(t)
	start := time.Date(2026, 4, 30, 0, 0, 0, 0, time.UTC)
	now := start
	d.SetClock(func() time.Time { return now })
	day := func(at time.Time) { // a sample every ten minutes of series 1, and series 2
		t.Helper()
		for h := range 24 {
			for m := 0; m < 60; m += 10 {
				ts := at.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
				d.Add(Sample{Series: 1, T: ts, V: 1}, Sample{Series: 2, T: ts, V: 1})
			}
			if err := d.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			now = at.Add(time.Duration(h+1)*time.Hour + 3*time.Minute)
			if err := d.Maintain(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	late := func(n int) {
		t.Helper()
		for i := range n {
			d.Add(Sample{Series: 1, T: start.Add(5*time.Hour + time.Duration(i+1)*time.Second), V: 9})
		}
		if err := d.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count(t, pool, `SELECT count(*) FROM tsdb_late`); n != 0 {
			t.Fatalf("%d series still to do", n)
		}
	}
	want := func(when string, id int32, n, high float64) {
		t.Helper()
		for _, step := range []int{288, 24} {
			r, err := d.Query(ctx, id, start, start.AddDate(0, 0, 1), step)
			if err != nil {
				t.Fatal(err)
			}
			top := 0.0
			for _, p := range r.Points {
				top = max(top, p.Max)
			}
			if r.Step != 86400/int64(step) || samples(r.Points) != n || top != high {
				t.Fatalf("%s: series %d, step %d: %v samples up to %v, want %v up to %v", when, id, r.Step, samples(r.Points), top, n, high)
			}
		}
	}
	day(start)
	day(start.AddDate(0, 0, 1))
	want("closed", 1, 144, 1)
	late(20)
	want("late", 1, 164, 9)
	want("late", 2, 144, 1)

	for range 35 {
		now = now.AddDate(0, 0, 1)
		if err := d.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	late(10)
	want("raw data gone", 1, 164, 9)
}
