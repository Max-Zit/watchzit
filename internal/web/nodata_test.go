package web_test

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/store"
)

// openTitles evaluates and lists the open problems as "device: title".
func openTitles(t *testing.T, e *env, eng *alert.Engine) string {
	t.Helper()
	ctx := context.Background()
	if err := eng.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	ps, err := e.st.OpenProblems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range ps {
		out = append(out, p.Device+": "+p.Title)
	}
	return strings.Join(out, ", ")
}

func newEngine(e *env) *alert.Engine {
	eng := alert.New(e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.SetClock(func() time.Time { return e.now })
	return eng
}

// passTime lets time go by with an evaluation every minute, as in a running
// server.
func passTime(t *testing.T, e *env, eng *alert.Engine, d time.Duration) {
	t.Helper()
	for end := e.now.Add(d); e.now.Before(end); {
		e.now = e.now.Add(min(time.Minute, end.Sub(e.now)))
		if err := eng.Evaluate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// TestNoDataAfterRestart: results from before the server was away open no
// no-data problem right after its start, only once the check stays silent;
// a problem that was open before the restart stays open until a value comes.
func TestNoDataAfterRestart(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "nas", "address", "10.0.0.5", "ping", "1")
	cs, _ := e.st.DeviceChecks(ctx, 1)
	up := func() {
		t.Helper()
		if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: cs[0].ID, At: e.now, Status: store.StatusUp, Values: map[string]float64{"rtt_ms": 1}}}); err != nil {
			t.Fatal(err)
		}
	}
	up()
	if r := c.post("/alerts/triggers", "name", "Silent", "kind", "nodata", "for", "10", "severity", "warning", "enabled", "1"); r.code >= 400 {
		t.Fatalf("trigger: %d", r.code)
	}
	expect := func(eng *alert.Engine, when, want string) {
		t.Helper()
		if got := openTitles(t, e, eng); got != want {
			t.Fatalf("%s: %q, want %q", when, got, want)
		}
	}
	e.now = e.now.Add(5 * time.Hour) // the server was off
	eng := newEngine(e)
	expect(eng, "after the start", "")
	passTime(t, e, eng, 9*time.Minute)
	expect(eng, "9 minutes later", "")
	passTime(t, e, eng, time.Minute)
	expect(eng, "still silent", "nas: Silent")
	e.now = e.now.Add(time.Hour)
	eng = newEngine(e)
	expect(eng, "restart with an open problem", "nas: Silent")
	up()
	expect(eng, "a value came", "")
}

// TestUnpauseIsFresh: pausing and unpausing a check, a device or several
// devices clears the old results, so nothing from before the pause is taken
// for a loss of data or for down; saving without a change keeps them.
func TestUnpauseIsFresh(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "nas", "address", "10.0.0.5", "ping", "1")
	id := strconv.FormatInt(func() int64 { cs, _ := e.st.DeviceChecks(ctx, 1); return cs[0].ID }(), 10)
	if r := c.post("/alerts/triggers", "name", "Silent", "kind", "nodata", "for", "10", "severity", "warning", "enabled", "1"); r.code >= 400 {
		t.Fatalf("trigger: %d", r.code)
	}
	eng := newEngine(e)
	check := func() *store.Check { cs, _ := e.st.DeviceChecks(ctx, 1); return cs[0] }
	for name, set := range map[string]func(paused bool){
		"check": func(p bool) {
			f := []string{"name", "Ping", "interval", "60"}
			if p {
				f = append(f, "paused", "1")
			}
			c.post("/checks/"+id, f...)
		},
		"device": func(p bool) {
			f := []string{"name", "nas", "address", "10.0.0.5"}
			if p {
				f = append(f, "paused", "1")
			}
			c.post("/devices/1/edit", f...)
		},
		"bulk": func(p bool) {
			c.post("/devices/bulk", "action", map[bool]string{true: "pause", false: "resume"}[p], "id", "1")
		},
	} {
		if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: check().ID, At: e.now, Status: store.StatusDown, Text: "timeout"}}); err != nil {
			t.Fatal(err)
		}
		set(false) // no change: the result stays
		if x := check(); x.Status != store.StatusDown || x.LastRun == nil || x.LastText != "timeout" {
			t.Fatalf("%s: saved without a change: %+v", name, x)
		}
		set(true)
		if got := openTitles(t, e, eng); got != "" {
			t.Fatalf("%s paused: %q", name, got)
		}
		if x := check(); !x.Paused && !x.DevPaused {
			t.Fatalf("%s: not paused", name)
		}
		e.now = e.now.Add(20 * time.Minute)
		set(false)
		if x := check(); x.Status != store.StatusUnknown || x.LastRun != nil || !x.StatusSince.Equal(e.now) || x.LastText != "" || x.Paused || x.DevPaused {
			t.Fatalf("%s: unpaused: %+v", name, x)
		}
		if got := openTitles(t, e, eng); got != "" {
			t.Fatalf("%s unpaused: %q", name, got)
		}
		passTime(t, e, eng, 10*time.Minute) // but silent from now on is told
		if got := openTitles(t, e, eng); got != "nas: Silent" {
			t.Fatalf("%s silent: %q", name, got)
		}
	}
}

// TestUnpauseAgentAway: the check of an agent that is not connected is down
// after unpausing, not unknown until the agent is back.
func TestUnpauseAgentAway(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "pc", "address", "10.0.0.6")
	if _, err := e.st.CreateCheck(ctx, 1, store.CheckInput{Type: store.CheckAgent, Name: "Agent", IntervalS: 60}); err != nil {
		t.Fatal(err)
	}
	c.post("/devices/bulk", "action", "pause", "id", "1")
	c.post("/devices/bulk", "action", "resume", "id", "1")
	d, _ := e.st.DeviceByID(ctx, 1)
	cs, _ := e.st.DeviceChecks(ctx, 1)
	if d.Status != store.StatusDown || cs[0].LastText != "agent offline" {
		t.Fatalf("device %s, check %+v", d.Status, cs[0])
	}
}
