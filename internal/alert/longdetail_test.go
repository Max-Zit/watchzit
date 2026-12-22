package alert

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

// TestLongDetailWrittenOnce: an open problem whose detail is longer than
// what is stored is not written again on every evaluation, only when the
// detail changes.
func TestLongDetailWrittenOnce(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	st.SetClock(clock)
	e := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.SetClock(clock)
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "wan", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, n := range []string{"Ping A", "Ping B"} {
		id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckICMP, Name: n, IntervalS: 60})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	down := func(text string) {
		t.Helper()
		for _, id := range ids {
			if _, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: now, Status: store.StatusDown, Text: text}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// the version of the row changes with every write
	version := func() (v, detail string) {
		t.Helper()
		if err := e.Evaluate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := st.Pool().QueryRow(ctx, `SELECT xmin::text, detail FROM problems WHERE resolved_at IS NULL AND check_id IS NULL`).Scan(&v, &detail); err != nil {
			t.Fatal(err)
		}
		return v, detail
	}
	down(strings.Repeat("ž", 140)) // two bytes each: the cut may fall inside one
	now = now.Add(2 * time.Minute)
	v, d := version()
	if len(d) < 490 || !strings.HasSuffix(d, "…") {
		t.Fatalf("the detail is not cut: %d bytes", len(d))
	}
	now = now.Add(time.Minute)
	if v2, _ := version(); v2 != v {
		t.Fatal("an unchanged long detail was written again")
	}
	down("timeout")
	if v2, d := version(); v2 == v || !strings.Contains(d, "timeout") {
		t.Fatalf("a changed detail was not written: %q", d)
	}
}
