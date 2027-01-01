package web_test

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/store"
)

// TestEscalationAfterLongMaintenance: what was suppressed for more than a
// week (by maintenance from the start or soon after it, or by a device above)
// still reaches a channel that waits; a problem that was there to be told
// for more than a week does not reach a channel switched on later.
func TestEscalationAfterLongMaintenance(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	dev := map[string]int64{}
	chk := map[string]int64{}
	for _, n := range []string{"above", "before", "soon", "behind", "old"} {
		in := store.DeviceInput{Address: "10.0.0.1"}
		if n == "behind" {
			in.Parent = dev["above"]
		}
		dev[n] = e.device(n, in)
		id, err := e.st.CreateCheck(ctx, dev[n], store.CheckInput{Type: store.CheckICMP, IntervalS: 60})
		if err != nil {
			t.Fatal(err)
		}
		chk[n] = id
	}
	h := &hookServer{}
	hs := httptest.NewServer(h)
	defer hs.Close()
	if r := c.post("/settings/notifications/channels", "name", "on call", "kind", "webhook", "target", hs.URL, "secret", "hook-key", "min_severity", "info", "delay_min", "60"); r.code != 303 {
		t.Fatalf("channel: %d", r.code)
	}
	enable := func(on bool) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, `UPDATE notify_channels SET enabled=$1`, on); err != nil {
			t.Fatal(err)
		}
	}
	enable(false)
	eng := alert.New(e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.SetClock(func() time.Time { return e.now })
	eng.Notify = e.srv.Notify
	step := func(d time.Duration) int {
		t.Helper()
		e.now = e.now.Add(d)
		if err := eng.Evaluate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.Escalate(ctx); err != nil {
			t.Fatal(err)
		}
		e.srv.WaitNotifications()
		return len(h.take())
	}
	set := func(status string, names ...string) {
		t.Helper()
		for _, n := range names {
			if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: chk[n], At: e.now, Status: status}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	maintain := func(n string, from time.Time) {
		t.Helper()
		if _, err := e.st.CreateMaintenance(ctx, store.Maintenance{Name: n, StartsAt: from, EndsAt: from.Add(8 * 24 * time.Hour), DeviceIDs: []int64{dev[n]}}); err != nil {
			t.Fatal(err)
		}
	}
	maintain("before", e.now)
	maintain("soon", e.now.Add(10*time.Minute))
	set(store.StatusDown, "above", "before", "soon", "behind", "old")
	step(2 * time.Minute)
	if n := step(13 * time.Minute); n != 0 {
		t.Fatalf("%d told before the hour is over", n)
	}
	e.now = e.now.Add(9 * 24 * time.Hour)
	set(store.StatusUp, "above")
	e.now = e.now.Add(time.Minute)
	enable(true)
	set(store.StatusDown, "behind") // really down, also by its own newer result
	if n := step(time.Minute); n != 3 {
		t.Fatalf("%d problems told after nine days, want before, soon and behind", n)
	}
	if n := step(time.Hour); n != 0 {
		t.Fatalf("%d told again", n)
	}
}
