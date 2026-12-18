package web_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/store"
)

// changeTrigger edits the first trigger of a kind in place.
func changeTrigger(t *testing.T, st *store.Store, kind string, edit func(in *store.TriggerInput)) {
	t.Helper()
	ctx := context.Background()
	ts, err := st.Triggers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range ts {
		if tr.Kind != kind {
			continue
		}
		in := store.TriggerInput{Name: tr.Name, Kind: tr.Kind, CheckTypes: tr.CheckTypes, Metric: tr.Metric, Op: tr.Op, Threshold: tr.Threshold,
			ForS: tr.ForS, Severity: tr.Severity, GroupID: tr.GroupID, DeviceID: tr.DeviceID, CheckID: tr.CheckID, Enabled: tr.Enabled}
		edit(&in)
		if err := st.UpdateTrigger(ctx, tr.ID, in); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("no %s trigger", kind)
}

// TestCheckDownWithoutDeviceDown: check-down problems of a down device are
// left out only while a device-down trigger speaks for that device; without
// one (off, or for another device) the checks are told about.
func TestCheckDownWithoutDeviceDown(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "router", "address", "10.0.0.1", "ping", "1")
	c.post("/devices/new", "name", "pc", "address", "10.0.0.2", "ping", "1")
	cs, _ := e.st.DeviceChecks(ctx, 1)
	eng := alert.New(e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.SetClock(func() time.Time { return e.now })
	eval := func() {
		t.Helper()
		if err := eng.Evaluate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	titles := func() string {
		ps, _ := e.st.Problems(ctx, store.ProblemFilter{Open: true, Suppressed: true})
		var out []string
		for _, p := range ps {
			out = append(out, p.Device+": "+p.Title)
		}
		return strings.Join(out, ", ")
	}
	down := func() {
		t.Helper()
		if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: cs[0].ID, At: e.now, Status: store.StatusDown, Text: "timeout"}}); err != nil {
			t.Fatal(err)
		}
	}

	// the usual set-up: only the device-down problem
	down()
	e.now = e.now.Add(61 * time.Second)
	down()
	eval()
	if got := titles(); got != "router: Device down" {
		t.Fatalf("with device-down: %q", got)
	}

	// device-down for another device only: the check is told about
	changeTrigger(t, e.st, store.TriggerDeviceDown, func(in *store.TriggerInput) { in.DeviceID = 2 })
	eval()
	if got := titles(); got != "router: Check down" {
		t.Fatalf("device-down for another device: %q", got)
	}

	// device-down off: the same
	changeTrigger(t, e.st, store.TriggerDeviceDown, func(in *store.TriggerInput) { in.DeviceID, in.Enabled = 0, false })
	eval()
	if got := titles(); got != "router: Check down" {
		t.Fatalf("device-down off: %q", got)
	}

	// device-down on again, but it waits an hour: the checks are told
	// meanwhile, then the device-down problem joins them (the open
	// check-down problem stays: the check is still down)
	changeTrigger(t, e.st, store.TriggerDeviceDown, func(in *store.TriggerInput) { in.Enabled, in.ForS = true, 3600 })
	eval()
	if got := titles(); got != "router: Check down" {
		t.Fatalf("device-down waiting: %q", got)
	}
	e.now = e.now.Add(time.Hour)
	down()
	eval()
	if got := titles(); got != "router: Device down, router: Check down" {
		t.Fatalf("device-down after its time: %q", got)
	}
}

// TestLogTriggerPerDevice: a busy device cannot push another device's
// message out of a log trigger's view, and a trigger for one device does
// not see the others.
func TestLogTriggerPerDevice(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "busy", "address", "10.0.0.1", "ping", "1")
	c.post("/devices/new", "name", "quiet", "address", "10.0.0.2", "ping", "1")
	if r := c.post("/alerts/triggers", "name", "Disk error", "kind", "log", "pattern", "disk error", "level", "7", "source", "syslog",
		"for", "10", "severity", "warning", "enabled", "1"); r.code != 303 {
		t.Fatalf("trigger: %d %s", r.code, r.body)
	}
	if r := c.post("/alerts/triggers", "name", "Busy only", "kind", "log", "pattern", "disk error", "level", "7", "source", "syslog",
		"for", "10", "scope", "d1", "severity", "warning", "enabled", "1"); r.code != 303 {
		t.Fatalf("trigger: %d %s", r.code, r.body)
	}
	src := netip.MustParseAddr("10.0.0.2")
	msgs := []store.LogMessage{{At: e.now.Add(-2 * time.Minute), DeviceID: 2, Source: src, Kind: store.LogSyslog, Severity: 3, Tag: "kernel", Message: "sda: disk error"}}
	for i := range 6000 { // newer, and more than the old global limit of 5000
		msgs = append(msgs, store.LogMessage{At: e.now.Add(-time.Minute).Add(time.Duration(i) * time.Millisecond), DeviceID: 1,
			Source: netip.MustParseAddr("10.0.0.1"), Kind: store.LogSyslog, Severity: 6, Tag: "app", Message: fmt.Sprintf("request %d served", i)})
	}
	if err := e.st.AddLogs(ctx, msgs); err != nil {
		t.Fatal(err)
	}
	eng := alert.New(e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.SetClock(func() time.Time { return e.now })
	if err := eng.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.st.Problems(ctx, store.ProblemFilter{Open: true})
	if len(ps) != 1 || ps[0].Device != "quiet" || ps[0].Title != "Disk error" {
		t.Fatalf("problems: %+v", ps)
	}
	// store level: each device its own share, newest first, level and source
	got, err := e.st.RecentLogs(ctx, []int64{1, 2}, e.now.Add(-time.Hour), 4, []string{store.LogSyslog}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[1]) != 0 || len(got[2]) != 1 {
		t.Fatalf("level filter: %d %d", len(got[1]), len(got[2]))
	}
	got, _ = e.st.RecentLogs(ctx, []int64{1, 2}, e.now.Add(-time.Hour), 7, nil, 10)
	if len(got[1]) != 10 || len(got[2]) != 1 || got[1][0].Message != "request 5999 served" {
		t.Fatalf("per device: %d %d", len(got[1]), len(got[2]))
	}
	if got, _ = e.st.RecentLogs(ctx, []int64{2}, e.now.Add(-time.Hour), 7, []string{store.LogTrap}, 10); len(got[2]) != 0 {
		t.Fatal("source filter")
	}
}
