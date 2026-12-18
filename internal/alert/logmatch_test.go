package alert

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// TestLogSQLMatch: what goes into the query for a log pattern.
func TestLogSQLMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    store.LogMatch
		ok      bool
	}{
		{"disk error", store.LogMatch{Text: "disk error"}, true},
		{"", store.LogMatch{}, false},
		{`/disk (error|failure)/`, store.LogMatch{Regex: `disk (error|failure)`}, true},
		{`/sd[a-z]\d+: I\/O error/`, store.LogMatch{Regex: `sd[a-z]\d+: I\/O error`}, true},
		{`/link (?:up|down)/`, store.LogMatch{Regex: `link (?:up|down)`}, true},
		{`/(unclosed/`, store.LogMatch{Text: `/(unclosed/`}, true}, // Go reads it as text
		{`/\berror\b/`, store.LogMatch{}, false},                   // \b is a backspace in PostgreSQL
		{`/(?i)error/`, store.LogMatch{}, false},
		{`/(?P<n>x)/`, store.LogMatch{}, false},
		{`/\S+ failed/`, store.LogMatch{}, false},
		{`/[^[:alpha:]]x/`, store.LogMatch{}, false},
		{`/\pL+/`, store.LogMatch{}, false},
	} {
		got, ok := logSQLMatch(tc.pattern)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q: %+v %v, want %+v %v", tc.pattern, got, ok, tc.want, tc.ok)
		}
	}
}

// TestLogTriggerBusyDevice: a device that sends many messages at the
// trigger's level cannot push its own older matching message out of the
// trigger's view (the pattern runs before the per-device limit), for text,
// for a /regex/, and for a /regex/ PostgreSQL refuses the query still works.
func TestLogTriggerBusyDevice(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	eng := New(st, slog.New(slog.NewTextHandler(&logs, nil)))
	eng.SetClock(func() time.Time { return now })

	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "busy", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("10.0.0.1")
	msgs := []store.LogMessage{{At: now.Add(-5 * time.Minute), DeviceID: dev, Source: src, Kind: store.LogSyslog, Severity: 3, Tag: "kernel", Message: "sda: Disk Error on sector 42"}}
	for i := range 2000 { // newer, at the same level, more than one device's share
		msgs = append(msgs, store.LogMessage{At: now.Add(-time.Minute).Add(time.Duration(i) * time.Millisecond), DeviceID: dev,
			Source: src, Kind: store.LogSyslog, Severity: 3, Tag: "app", Message: fmt.Sprintf("request %d 50%% done_x", i)})
	}
	if err := st.AddLogs(ctx, msgs); err != nil {
		t.Fatal(err)
	}

	for _, pattern := range []string{"disk error", "/disk (error|failure) on sector \\d+/", "/(?:disk error)|x{300}/"} {
		tid, err := st.CreateTrigger(ctx, store.TriggerInput{Name: "Disk " + pattern, Kind: store.TriggerLog, Metric: pattern, Threshold: 3,
			CheckTypes: []string{store.LogSyslog}, ForS: 3600, Severity: "warning", DeviceID: dev, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Evaluate(ctx); err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		ps, _ := st.Problems(ctx, store.ProblemFilter{Open: true, Suppressed: true})
		found := false
		for _, p := range ps {
			if p.Title == "Disk "+pattern {
				found = true
			}
		}
		// x{300}: valid for Go, too many for PostgreSQL (255): matched in Go
		// on the newest messages only, as before; the evaluation goes on
		refused := strings.Contains(pattern, "x{300}")
		if found == refused {
			t.Fatalf("%s: problem found %v (problems %+v)", pattern, found, ps)
		}
		if err := st.DeleteTrigger(ctx, tid); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), "PostgreSQL cannot run this log pattern"); n != 1 {
		t.Fatalf("refused pattern logged %d times: %s", n, logs.String())
	}
	// once more: no second warning
	if _, err := st.CreateTrigger(ctx, store.TriggerInput{Name: "again", Kind: store.TriggerLog, Metric: "/(?:disk error)|x{300}/", Threshold: 3, CheckTypes: []string{},
		ForS: 3600, Severity: "warning", DeviceID: dev, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := eng.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "PostgreSQL cannot run this log pattern"); n != 1 {
		t.Fatalf("refused pattern logged %d times", n)
	}

	// store level: LIKE wildcards in the text are literal
	got, err := st.RecentLogsMatching(ctx, []int64{dev}, now.Add(-time.Hour), 7, nil, 5, store.LogMatch{Text: "50% done_x"})
	if err != nil || len(got[dev]) != 5 {
		t.Fatalf("literal %%/_: %d %v", len(got[dev]), err)
	}
	got, _ = st.RecentLogsMatching(ctx, []int64{dev}, now.Add(-time.Hour), 7, nil, 5, store.LogMatch{Text: "50%_done"})
	if len(got[dev]) != 0 {
		t.Fatalf("%% and _ acted as wildcards: %d", len(got[dev]))
	}
	got, _ = st.RecentLogsMatching(ctx, []int64{dev}, now.Add(-time.Hour), 7, nil, 5, store.LogMatch{Text: `\`})
	if len(got[dev]) != 0 {
		t.Fatalf("backslash: %d", len(got[dev]))
	}
}
