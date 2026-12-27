package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestAvailabilityMaintenanceSplit: an outage that is only partly in a
// maintenance window counts as planned for that part only.
func TestAvailabilityMaintenanceSplit(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	now := day.Add(-time.Hour)
	st.SetClock(func() time.Time { return now })
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "srv", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE devices SET created_at=$1`, now); err != nil { // the database has its own clock
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	at := func(h float64) time.Time { return day.Add(time.Duration(h * float64(time.Hour))) }
	start := func(h float64, sup string, planned time.Time) int64 {
		t.Helper()
		now = at(h)
		id, err := st.OpenProblem(ctx, store.NewProblem{Key: "t1:d1", DeviceID: dev, Severity: "critical", Title: "Device down", Suppressed: sup, At: at(h), PlannedAt: planned})
		must(err)
		return id
	}
	set := func(h float64, id int64, sup string) {
		t.Helper()
		now = at(h)
		must(st.UpdateProblem(ctx, id, "critical", "Device down", "", sup))
	}
	want := func(name string, d int, down, planned time.Duration) {
		t.Helper()
		rows, err := st.Availability(ctx, at(float64(24*d)), at(float64(24*d+24)), 0)
		must(err)
		if len(rows) != 1 || rows[0].Down != down || rows[0].Planned != planned {
			t.Errorf("%s: %+v, want down %v planned %v", name, rows, down, planned)
		}
	}

	// down 10:00–20:00, the window begins at 19:00
	id := start(10, "", time.Time{})
	set(19, id, "maintenance")
	set(19.5, id, "maintenance") // another change of the text
	must(st.ResolveProblem(ctx, id, at(20)))
	want("window begins", 0, 9*time.Hour, time.Hour)

	// down in the window 02:00–04:00, and still until 05:00
	id = start(26, "maintenance", time.Time{})
	set(28, id, "")
	must(st.ResolveProblem(ctx, id, at(29)))
	want("window ends", 1, time.Hour, 2*time.Hour)

	// two windows in one outage, the second still on; unreachable between
	id = start(50, "maintenance", at(51))
	set(52, id, "dependency")
	set(54, id, "maintenance")
	want("two windows, still down", 2, 3*time.Hour, 19*time.Hour)
	want("over midnight", 3, 0, 24*time.Hour)

	// a problem from before the periods were kept
	must(st.ResolveProblem(ctx, id, at(96)))
	if _, err := st.Pool().Exec(ctx, `DELETE FROM problem_planned`); err != nil {
		t.Fatal(err)
	}
	want("no periods", 2, 22*time.Hour, 0)
}

// TestHostKeyKeepsEdit: a person saves new settings of a check while its
// first run is on; the run saves the host key it saw, and nothing else, and
// not when the check watches another service by now.
func TestHostKeyKeepsEdit(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "l", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSSH, Name: "ssh", IntervalS: 60, Params: store.CheckParams{User: "old", Secret: "old-pw", Port: 22}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(port int, saved bool) {
		t.Helper()
		ran, err := st.CheckByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCheck(ctx, id, store.CheckInput{Name: "ssh", IntervalS: 60, Params: store.CheckParams{User: "monitor", Secret: "new-pw", Port: port}}); err != nil {
			t.Fatal(err)
		}
		if ok, err := st.SetCheckHostKey(ctx, ran, "SHA256:abc"); err != nil || ok != saved {
			t.Fatalf("port %d: saved %v %v, want %v", port, ok, err, saved)
		}
		c, _ := st.CheckByID(ctx, id)
		if pw, _ := st.CheckSecret(c); c.Params.User != "monitor" || c.Params.Port != port || pw != "new-pw" || (c.Params.HostKey != "") != saved {
			t.Fatalf("after the run: %+v", c.Params)
		}
	}
	check(2222, false)
	check(2222, true)
}
