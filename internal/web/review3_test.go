package web_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestLogsOfRemovedDevice: a device removed since the receiver read the
// addresses does not take the messages of the others with it.
func TestLogsOfRemovedDevice(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	id := e.device("sw", store.DeviceInput{Address: "10.0.0.1"})
	ms := []store.LogMessage{{At: e.now, DeviceID: 9999, Source: netip.MustParseAddr("10.0.0.9"), Kind: "syslog", Message: "gone"},
		{At: e.now, DeviceID: id, Source: netip.MustParseAddr("10.0.0.1"), Kind: "syslog", Message: "here"}}
	if err := e.st.AddLogs(ctx, ms); err != nil {
		t.Fatal(err)
	}
	got, err := e.st.Logs(ctx, store.LogFilter{MaxLevel: 7})
	if err != nil || len(got) != 2 || got[0].Message != "here" || got[0].DeviceID != id || got[1].DeviceID != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

// TestGroupProblemsWidget: many worse problems elsewhere do not hide those
// of the widget's group.
func TestGroupProblemsWidget(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	g, err := e.st.CreateGroup(ctx, "Branch", "")
	if err != nil {
		t.Fatal(err)
	}
	ours := e.device("ours", store.DeviceInput{Address: "10.0.0.1", GroupID: g})
	other := e.device("other", store.DeviceInput{Address: "10.0.0.2"})
	add := func(dev int64, sev, title string) {
		if _, err := e.st.Pool().Exec(ctx, `INSERT INTO problems(key, device_id, severity, title, started_at) VALUES($3,$1,$2,$3,$4)`, dev, sev, title, e.now); err != nil {
			t.Fatal(err)
		}
	}
	add(ours, "info", "small one")
	for i := range 15 {
		add(other, "critical", fmt.Sprint("big ", i))
	}
	ps, err := e.st.Problems(ctx, store.ProblemFilter{Open: true, Limit: 12, GroupID: g})
	if err != nil || len(ps) != 1 || ps[0].Title != "small one" {
		t.Fatalf("%d problems, %v", len(ps), err)
	}
}

// TestHugeFlows: absurd counters of a broken exporter do not break the page.
func TestHugeFlows(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := netip.MustParseAddr("10.0.0.1")
	var rows []store.FlowRow
	for range 3 {
		rows = append(rows, store.FlowRow{At: e.now, Exporter: a, Src: a, Dst: a, Proto: 6, Port: 443, Bytes: 1 << 62, Packets: 1 << 62})
	}
	if err := e.st.AddFlows(ctx, rows); err != nil {
		t.Fatal(err)
	}
	f := store.FlowFilter{From: e.now.Add(-time.Hour), To: e.now.Add(time.Hour)}
	if _, _, err := e.st.FlowTotal(ctx, f); err != nil {
		t.Error(err)
	}
	if _, err := e.st.FlowTops(ctx, f, store.FlowBySource, 10); err != nil {
		t.Error(err)
	}
	if _, err := e.st.FlowRate(ctx, f, time.Minute); err != nil {
		t.Error(err)
	}
}

// TestDumpAndPartitions: while a dump runs, the metric store leaves its
// hour partitions alone and goes on storing and reading.
func TestDumpAndPartitions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e := newEnv(t)
	if err := e.db.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() { err := e.st.Dump(ctx, w); _ = w.CloseWithError(err); done <- err }()
	if _, err := io.ReadFull(r, make([]byte, 8)); err != nil { // the dump is in its transaction, and waits for us
		t.Fatal(err)
	}
	before := e.count(`SELECT count(*) FROM pg_class WHERE relname LIKE 'samples_hot_p%'`)
	e.now = e.now.Add(3 * time.Hour)
	if err := e.db.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM pg_class WHERE relname LIKE 'samples_hot_p%'`); n != before {
		t.Fatal("partitions changed during a dump")
	}
	e.count(`SELECT count(*) FROM samples_hot`)
	_, _ = io.Copy(io.Discard, r)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := e.db.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM pg_class WHERE relname LIKE 'samples_hot_p%'`); n == before {
		t.Fatal("the partitions must be made after the dump")
	}
	if n := e.count(`SELECT count(*) FROM pg_locks WHERE locktype='advisory'`); n != 0 {
		t.Fatalf("%d advisory locks left", n)
	}
}

// TestBackupCatchesUp: a daily backup whose hour the server slept through
// runs later that day, but not at once when it was set up after that hour.
func TestBackupCatchesUp(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	at := func(day, hour, min int) time.Time { return time.Date(2026, 10, day, hour, min, 0, 0, time.Local) }
	ran := func() bool {
		e.srv.RunConsoleBackups(ctx)
		for range 100 {
			var b web.ConsoleBackupSettings
			if err := e.st.GetSetting(ctx, "console_backup", &b); err != nil {
				t.Fatal(err)
			}
			if b.LastRun.Equal(e.now) {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	e.now = at(28, 15, 0) // before the sign-in, or the session is too old
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/settings/console-backup", "enabled", "1", "hour", "2", "keep", "3")
	if c.get("/settings/console-backup").code != http.StatusOK || ran() {
		t.Fatal("it ran at once after it was set up")
	}
	if e.now = at(29, 1, 59); ran() {
		t.Fatal("too early")
	}
	if e.now = at(29, 9, 30); !ran() {
		t.Fatal("the missed backup must run later that day")
	}
	if e.now = at(29, 11, 0); ran() {
		t.Fatal("twice a day")
	}
}

// TestWidgetDeleteTwice: a second click of a stale page takes nothing more.
func TestWidgetDeleteTwice(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	r := c.post("/dashboards", "name", "Wall")
	p := strings.SplitN(r.loc, "?", 2)[0]
	for range 3 {
		c.post(p+"/widgets", "kind", "problems", "size", "s")
	}
	for range 2 {
		c.post(p+"/widgets/0", "do", "delete", "of", "3")
	}
	if n := e.count(`SELECT jsonb_array_length(to_jsonb(widgets)) FROM dashboards`); n != 2 {
		t.Fatalf("%d widgets left", n)
	}
}

// TestRevokeConnectionToken: the tokens of a connection stop together.
func TestRevokeConnectionToken(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	f := e.fullzit()
	g := f.exchange(f.allow(c, sec, "actions", "1"))
	own, _ := e.makeToken(c, sec, "script", "viewer", "30")
	c.post("/account/tokens/" + itoa64(e.count(`SELECT id FROM api_tokens WHERE kind='read'`)) + "/delete")
	if e.apiFrom(fullzitIP, g.ActionToken, "GET", "/api/v1/ops/1", "", nil).code != 401 {
		t.Fatal("the action token still works")
	}
	if e.apiFrom(fullzitIP, own, "GET", "/api/v1/status", "", nil).code != 200 {
		t.Fatal("another token stopped")
	}
}

// TestConnectApproverChanged: what was allowed a moment before the account
// was reset or signed out is worth nothing.
func TestConnectApproverChanged(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	_, _ = e.setupAdmin("192.168.1.10")
	uid := userID(t, e, "admin")
	_, x, err := e.st.CreateSession(ctx, uid, store.StageFull, time.Hour, "192.168.1.10", "test")
	if err != nil {
		t.Fatal(err)
	}
	q := store.ConnectRequest{Approver: uid, Session: x.Hash, RedirectURI: "https://a.example/connect/callback", Origin: "https://a.example", Host: "a.example", Challenge: "x"}
	if _, err := e.st.NewConnectCode(ctx, q); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPassword(ctx, uid, "another password 12", true, ""); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM connect_codes`) != 0 {
		t.Fatal("a code survived the reset")
	}
	if _, err := e.st.NewConnectCode(ctx, q); err == nil {
		t.Fatal("a code after the reset")
	}
}
