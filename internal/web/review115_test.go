package web_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/helper"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestSignInNamesAreShort: nobody fills the audit log (kept for ever) or the
// memory by signing in with a huge name.
func TestSignInNamesAreShort(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	for i, n := range []int{1000, 60 << 10, 5 << 20} {
		o := e.client("192.168.2." + strconv.Itoa(i+1))
		if r := o.post("/login", "username", strings.Repeat("ž", n/2), "password", "x"); r.code == http.StatusSeeOther || r.code >= 500 {
			t.Fatalf("%d bytes: %d", n, r.code)
		}
		o.get("/login?username=" + strings.Repeat("a", 500))
	}
	if err := e.st.Audit(context.Background(), strings.Repeat("u", 9000), "1.2.3.4", "x", strings.Repeat("t", 9000), "d"); err != nil {
		t.Fatal(err)
	}
	var longest int
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT max(greatest(length(username), length(target))) FROM audit_log`).Scan(&longest); err != nil {
		t.Fatal(err)
	}
	if longest > 520 {
		t.Fatalf("a name of %d characters in the audit log", longest)
	}
	if chk, err := e.st.VerifyAudit(context.Background()); err != nil || !chk.OK {
		t.Fatalf("chain: %+v %v", chk, err)
	}
	if !signedIn(c) {
		t.Fatal("signed out")
	}
}

// pickySMTP refuses some recipients: with 550 for ever, with 450 as often
// as told.
type pickySMTP struct {
	mu    sync.Mutex
	never map[string]bool
	later map[string]int
	got   map[string]int
}

func (p *pickySMTP) serve(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p.got = map[string]int{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
				say("220 test")
				var to []string
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case strings.HasPrefix(cmd, "RCPT TO:<"):
						a := strings.TrimSuffix(strings.TrimPrefix(cmd, "RCPT TO:<"), ">")
						p.mu.Lock()
						switch {
						case p.never[a]:
							say("550 no such user")
						case p.later[a] > 0:
							p.later[a]--
							say("450 try later")
						default:
							to = append(to, a)
							say("250 ok")
						}
						p.mu.Unlock()
					case cmd == "DATA":
						say("354 go on")
						for {
							if l, err := r.ReadString('\n'); err != nil || l == ".\r\n" {
								break
							}
						}
						p.mu.Lock()
						for _, a := range to {
							p.got[a]++
						}
						p.mu.Unlock()
						say("250 queued")
					case cmd == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func problem(id int64, title string, at time.Time) alert.Event {
	return alert.Event{Kind: alert.EventProblem, Problem: store.Problem{ID: id, Severity: store.SeverityCritical, Title: title, Device: "r1", StartedAt: at}}
}

// TestMailToTheOthers: a mailbox that is gone does not keep the mail from
// the others; one that refuses for now gets it later, alone.
func TestMailToTheOthers(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	p := &pickySMTP{never: map[string]bool{"gone@x.test": true}, later: map[string]int{"grey@x.test": 2}}
	port := p.serve(t)
	c.post("/settings/notifications", "smtp_host", "127.0.0.1", "smtp_port", strconv.Itoa(port), "smtp_security", "none", "smtp_from", "wz@x.test")
	if r := c.post("/settings/notifications/channels", "name", "M", "kind", "email", "target", "a@x.test, gone@x.test, grey@x.test, b@x.test", "min_severity", "info"); r.code != http.StatusSeeOther {
		t.Fatalf("channel: %d", r.code)
	}
	e.srv.NotifyRetry = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	if err := e.srv.Notify(context.Background(), []alert.Event{problem(0, "one", e.now), problem(0, "two", e.now)}); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	p.mu.Lock()
	defer p.mu.Unlock()
	if fmt.Sprint(p.got) != "map[a@x.test:1 b@x.test:1 grey@x.test:1]" {
		t.Fatalf("mails: %v", p.got)
	}
	ids, err := e.st.NoticeChannels(context.Background())
	if err != nil || len(ids) != 0 {
		t.Fatalf("still queued: %v %v", ids, err)
	}
}

// TestLongListInSeveralMessages: chats take short messages only; a long
// list goes out in several, none is cut away.
func TestLongListInSeveralMessages(t *testing.T) {
	var mu sync.Mutex
	var texts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		texts = append(texts, string(b))
		mu.Unlock()
	}))
	defer srv.Close()
	web.SetChannelAPIs(srv.URL)
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	for _, f := range [][]string{
		{"name", "D", "kind", "discord", "target", srv.URL + "/discord/hook"},
		{"name", "N", "kind", "ntfy", "target", srv.URL + "/ntfy/topic"},
		{"name", "T", "kind", "telegram", "target", "-1001234567890", "bot_token", "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	} {
		mu.Lock()
		texts = nil
		mu.Unlock()
		if r := c.post("/settings/notifications/channels", append([]string{"min_severity", "info"}, f...)...); r.code != http.StatusSeeOther {
			t.Fatalf("%s: %d", f[1], r.code)
		}
		var evs []alert.Event
		for i := range 60 {
			evs = append(evs, problem(0, fmt.Sprintf("Проблем са уређајем број n%03dn и још мало текста да буде дуже", i), e.now))
		}
		_ = e.srv.Notify(context.Background(), evs)
		e.srv.WaitNotifications()
		mu.Lock()
		all := strings.Join(texts, "\n")
		for i := range 60 {
			if n := strings.Count(all, fmt.Sprintf("n%03dn", i)); n != 1 {
				t.Errorf("%s: event %d came %d times in %d messages", f[1], i, n, len(texts))
				break
			}
		}
		mu.Unlock()
		cs, _ := e.st.Channels(context.Background())
		c.post("/settings/notifications/channels/" + strconv.FormatInt(cs[0].ID, 10) + "/delete")
	}
}

// TestOpenProblemToldAfterLongOutage: when all quick tries failed, a problem
// that is still open is told once the channel works again.
func TestOpenProblemToldAfterLongOutage(t *testing.T) {
	var mu sync.Mutex
	fails, got := 6, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		got++
	}))
	defer srv.Close()
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/settings/notifications/channels", "name", "H", "kind", "webhook", "target", srv.URL, "min_severity", "info")
	dev := e.device("r1", store.DeviceInput{})
	var id int64
	if err := e.st.Pool().QueryRow(context.Background(), `INSERT INTO problems(key, title, severity, device_id, started_at) VALUES('k','Down','critical',$1,$2) RETURNING id`, dev, e.now).Scan(&id); err != nil {
		t.Fatal(err)
	}
	e.srv.NotifyRetry, e.srv.NotifyAgain = []time.Duration{time.Millisecond}, 5*time.Millisecond
	if err := e.srv.Notify(context.Background(), []alert.Event{problem(id, "Down", e.now)}); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	mu.Lock()
	defer mu.Unlock()
	if got != 1 || fails != 0 {
		t.Fatalf("told %d times, %d failures left", got, fails)
	}
	au, _ := e.st.AuditEntries(context.Background(), store.AuditFilter{Query: "notify.failed"})
	if len(au) != 1 {
		t.Fatalf("%d entries in the audit log", len(au))
	}
}

// TestNumbersThatAreNone: a threshold or SLA target that is no number is
// refused, not saved as 0.
func TestNumbersThatAreNone(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	add := func(v string) int {
		return c.post("/alerts/triggers", "name", "T "+v, "kind", "metric", "metric", "loss_pct", "op", ">", "threshold", v, "for", "5", "severity", "warning", "enabled", "1").code
	}
	before, _ := e.st.Triggers(ctx)
	for _, v := range []string{"", "abc", "1 000 000", "100.000.000", "NaN", "Inf", "1e999"} {
		if code := add(v); code != http.StatusBadRequest {
			t.Errorf("threshold %q: %d", v, code)
		}
	}
	if now, _ := e.st.Triggers(ctx); len(now) != len(before) {
		t.Fatalf("%d triggers added", len(now)-len(before))
	}
	for v, want := range map[string]float64{"90": 90, "90 %": 90, "12,5": 12.5, " 7.25 ": 7.25} {
		if code := add(v); code != http.StatusSeeOther {
			t.Errorf("threshold %q: %d", v, code)
			continue
		}
		ts, _ := e.st.Triggers(ctx)
		ok := false
		for _, x := range ts {
			ok = ok || x.Name == strings.TrimSpace("T "+v) && x.Threshold == want
		}
		if !ok {
			t.Errorf("threshold %q not saved as %v", v, want)
		}
	}
	c.post("/groups", "name", "G")
	sla := func() (f float64) {
		_ = e.st.Pool().QueryRow(ctx, `SELECT sla_target FROM device_groups LIMIT 1`).Scan(&f)
		return f
	}
	for _, x := range []struct {
		in   string
		want float64
	}{{"99,9 %", 99.9}, {"abc", 99.9}, {"99.5", 99.5}, {"", 0}} {
		if c.post("/groups/1", "name", "G", "sla", x.in); sla() != x.want {
			t.Errorf("SLA %q: %v, want %v", x.in, sla(), x.want)
		}
	}
}

// remoteCheck makes a collector with one device and a check it runs.
func remoteCheck(e *env, name, addr string, in store.CheckInput) (coll, check int64) {
	e.t.Helper()
	ctx := context.Background()
	coll = e.device(name, store.DeviceInput{Address: addr})
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET agent_key=$2, collector=true WHERE id=$1`, coll, name); err != nil {
		e.t.Fatal(err)
	}
	dev := e.device(name+"-dev", store.DeviceInput{Address: "192.168.88.1"})
	if _, err := e.st.SetDeviceCollector(ctx, []int64{dev}, coll); err != nil {
		e.t.Fatal(err)
	}
	check, err := e.st.CreateCheck(ctx, dev, in)
	if err != nil {
		e.t.Fatal(err)
	}
	return coll, check
}

// TestQueuedResultsAfterUnknown: results a collector ran before the console
// marked its checks as unknown are taken when they come.
func TestQueuedResultsAfterUnknown(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	coll, check := remoteCheck(e, "probe", "10.0.0.5", store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: 445}})
	send := func(status string, ages ...time.Duration) {
		t.Helper()
		rr := &poller.RemoteResults{Now: e.now}
		for _, a := range ages {
			rr.Results = append(rr.Results, poller.RemoteResult{Result: store.CheckResult{CheckID: check, At: e.now.Add(-a), Status: status, Text: a.String()}})
		}
		if err := e.srv.CollectorResultsForTest(ctx, coll, rr); err != nil {
			t.Fatal(err)
		}
	}
	send(store.StatusUp, time.Second)
	e.now = e.now.Add(time.Hour)
	if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: check, At: e.now, Status: store.StatusUnknown, Text: "offline"}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.st.CheckByID(ctx, check); c.Status != store.StatusUnknown {
		t.Fatalf("status %s", c.Status)
	}
	send(store.StatusUp, 40*time.Minute, 20*time.Minute)
	if c, _ := e.st.CheckByID(ctx, check); c.Status != store.StatusUp || c.LastText != "20m0s" {
		t.Fatalf("the queued results were left out: %s %q", c.Status, c.LastText)
	}
	send(store.StatusDown, 30*time.Minute) // older than the last one
	if c, _ := e.st.CheckByID(ctx, check); c.Status != store.StatusUp {
		t.Fatal("an older result was taken")
	}
}

// TestForgottenAccessPoint: a remote collector does not know which access
// points were forgotten or seen before it started; the console counts them.
func TestForgottenAccessPoint(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	coll, check := remoteCheck(e, "probe", "10.0.0.5", store.CheckInput{Type: store.CheckWireless, Params: store.CheckParams{Vendor: "capsman", Port: 443, User: "u", Secret: "p"}})
	c, err := e.st.CheckByID(ctx, check)
	if err != nil {
		t.Fatal(err)
	}
	down := func(said float64, macs ...string) float64 {
		t.Helper()
		e.now = e.now.Add(time.Minute)
		var aps []store.WirelessAP
		for _, m := range macs {
			aps = append(aps, store.WirelessAP{MAC: m, Name: m, Up: true})
		}
		rr := &poller.RemoteResults{Now: e.now, Results: []poller.RemoteResult{{Result: store.CheckResult{CheckID: check, At: e.now, Status: store.StatusUp,
			Values: map[string]float64{"aps_down": said}, Switch: &store.SwitchDetail{APs: aps, APsRead: true}}}}}
		if err := e.srv.CollectorResultsForTest(ctx, coll, rr); err != nil {
			t.Fatal(err)
		}
		var v float64
		if err := e.st.Pool().QueryRow(ctx, `SELECT (last_values->>'aps_down')::float FROM checks WHERE id=$1`, check).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	a, b := "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"
	if v := down(0, a, b); v != 0 {
		t.Fatalf("both there: %v down", v)
	}
	if v := down(0, a); v != 1 { // the collector was restarted: it does not know b
		t.Fatalf("one gone: %v down", v)
	}
	if err := e.st.ForgetWirelessAP(ctx, c.DeviceID, b); err != nil {
		t.Fatal(err)
	}
	if v := down(1, a); v != 0 { // the collector still counts b
		t.Fatalf("one forgotten: %v down", v)
	}
}

// TestDiscoverySites: two sites with the same private network do not hide
// or overwrite each other's hosts.
func TestDiscoverySites(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	siteA, _ := remoteCheck(e, "site-a", "10.0.0.5", store.CheckInput{Type: store.CheckICMP})
	siteB := e.device("site-b", store.DeviceInput{Address: "10.0.0.6"})
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET agent_key='b', collector=true WHERE id=$1`, siteB); err != nil {
		t.Fatal(err)
	}
	e.device("hq", store.DeviceInput{Address: "192.168.88.10"}) // of the console's own network
	hosts := []store.DiscoveredHost{{Address: netip.MustParseAddr("192.168.88.10"), Name: "nas", Ping: true}, {Address: netip.MustParseAddr("192.168.88.1"), Name: "gw", Ping: true}}
	for _, site := range []int64{0, siteA, siteB} {
		id, err := e.st.CreateDiscoveryRange(ctx, "192.168.88.0/24", "", site, false)
		if err != nil {
			t.Fatalf("site %d: %v", site, err)
		}
		if err := e.st.SaveDiscovery(ctx, id, hosts, e.now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.st.CreateDiscoveryRange(ctx, "192.168.88.0/24", "", siteA, false); err != store.ErrConflict {
		t.Fatalf("the same range twice: %v", err)
	}
	// the collector itself and a computer with an agent at its site are known
	pc := e.device("pc-at-b", store.DeviceInput{Address: "192.168.88.20"})
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET agent_ip='203.0.113.7' WHERE id=ANY($1)`, []int64{siteB, pc}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Pool().Exec(ctx, `INSERT INTO discovered_hosts(address, collector_id, first_seen, last_seen) VALUES('10.0.0.6',$1,now(),now()), ('192.168.88.20',$1,now(),now())`, siteB); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		hs, err := e.st.DiscoveredHosts(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, h := range hs {
			out = append(out, h.Address.String()+"@"+h.Site)
		}
		return strings.Join(out, " ")
	}
	// site-a-dev has 192.168.88.1 at site A, hq has .10 at the console
	if got := list(); got != "192.168.88.1@ 192.168.88.1@site-b 192.168.88.10@site-a 192.168.88.10@site-b" {
		t.Fatalf("found: %s", got)
	}
	key := strconv.FormatInt(siteB, 10) + "/192.168.88.10"
	if b := c.get("/discovery").body; !strings.Contains(b, `value="`+key+`"`) || !strings.Contains(b, "site-b") {
		t.Fatal("the page does not tell the sites apart")
	}
	if r := c.post("/discovery/hosts", "do", "add", "addr", key, "group", "0"); r.loc != "/devices" {
		t.Fatalf("add: %d %s", r.code, r.loc)
	}
	var coll int64
	if err := e.st.Pool().QueryRow(ctx, `SELECT collector_id FROM devices WHERE address='192.168.88.10' AND name='nas'`).Scan(&coll); err != nil || coll != siteB {
		t.Fatalf("added at collector %d, want %d (%v)", coll, siteB, err)
	}
	if r := c.post("/discovery/hosts", "do", "dismiss", "addr", "192.168.88.1"); r.code != http.StatusSeeOther {
		t.Fatalf("hide: %d", r.code)
	}
	if got := list(); got != "192.168.88.1@site-b 192.168.88.10@site-a" {
		t.Fatalf("after adding and hiding: %s", got)
	}
	// a collector that stops, and one that is removed
	if err := e.st.SetCollector(ctx, siteA, false); err != nil {
		t.Fatal(err)
	}
	if r := c.post("/devices/" + strconv.FormatInt(siteB, 10) + "/delete"); r.code != http.StatusSeeOther {
		t.Fatalf("delete: %d", r.code)
	}
	if rs, err := e.st.DiscoveryRanges(ctx); err != nil || len(rs) != 1 || list() != "" {
		t.Fatalf("ranges %d, hosts %q, %v", len(rs), list(), err)
	}
}

// TestNothingWhileTheHelperWorks: while an update is being installed no
// second request is taken.
func TestNothingWhileTheHelperWorks(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	e.srv.HelperAvailable = func() bool { return true }
	c, _ := e.setupAdmin("192.168.1.10")
	write := func(status string) {
		b := fmt.Sprintf(`{"action":%q,"status":%q,"started":%q}`, helper.ActionUpdate, status, time.Now().UTC().Format(time.RFC3339))
		dir := filepath.Join(e.srv.DataDir, "helper")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, helper.ResultFile), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("running")
	ask := func() string {
		r := c.post("/settings/timezone", "timezone", "Europe/Belgrade")
		return c.get(r.loc).body
	}
	if b := ask(); helper.Pending(e.srv.DataDir) {
		t.Fatalf("a request was taken during an update: %s", b)
	}
	write("done")
	if ask(); !helper.Pending(e.srv.DataDir) {
		t.Fatal("no request taken after the update")
	}
}

// TestScheduledBackupAfterOneByHand: a backup made by hand before the hour
// does not take the place of the scheduled one.
func TestScheduledBackupAfterOneByHand(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	const pass = "a long backup passphrase"
	day := e.now.Local().Truncate(24 * time.Hour)
	e.now = time.Date(day.Year(), day.Month(), day.Day(), 0, 30, 0, 0, time.Local)
	c.post("/settings/console-backup", "enabled", "1", "hour", "2", "keep", "5", "passphrase", pass, "passphrase2", pass)
	runs := func() int64 { return e.count(`SELECT count(*) FROM audit_log WHERE action='backup.create'`) }
	n := runs()
	c.post("/settings/console-backup/run")
	waitFor(t, "the backup by hand", func() bool { return runs() > n })
	waitFor(t, "its end", func() bool { return !strings.Contains(c.get("/settings/console-backup").body, "A backup is running") })
	n = runs()
	e.now = e.now.Add(2 * time.Hour)
	e.srv.RunConsoleBackups(ctx)
	waitFor(t, "the scheduled backup", func() bool { return runs() > n })
}

// TestMailAllRefused: when nobody took the mail it is tried again; an
// address that is refused for good after the others got it is not.
func TestMailAllRefused(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	p := &pickySMTP{never: map[string]bool{}, later: map[string]int{"a@x.test": 2, "b@x.test": 1}}
	port := p.serve(t)
	c.post("/settings/notifications", "smtp_host", "127.0.0.1", "smtp_port", strconv.Itoa(port), "smtp_security", "none", "smtp_from", "wz@x.test")
	c.post("/settings/notifications/channels", "name", "M", "kind", "email", "target", "a@x.test, b@x.test", "min_severity", "info")
	e.srv.NotifyRetry = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	if err := e.srv.Notify(context.Background(), []alert.Event{problem(0, "one", e.now)}); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	p.mu.Lock()
	defer p.mu.Unlock()
	if fmt.Sprint(p.got) != "map[a@x.test:1 b@x.test:1]" {
		t.Fatalf("mails: %v", p.got)
	}
}

// manyProblems adds n open problems of a device and returns their events.
func manyProblems(e *env, n int) (evs []alert.Event) {
	e.t.Helper()
	dev := e.device("busy", store.DeviceInput{})
	for i := range n {
		var id int64
		title := fmt.Sprintf("n%03dn", i)
		if err := e.st.Pool().QueryRow(context.Background(), `INSERT INTO problems(key, title, severity, device_id, started_at) VALUES($1,$1,'critical',$2,$3) RETURNING id`, title, dev, e.now).Scan(&id); err != nil {
			e.t.Fatal(err)
		}
		evs = append(evs, problem(id, title, e.now))
	}
	return evs
}

// TestBadNumberDoesNotBlock: a phone number that never works, for good or
// because its service is away, holds up nobody else's messages, also when
// there are more than go into one.
func TestBadNumberDoesNotBlock(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusServiceUnavailable} {
		var mu sync.Mutex
		good, bad := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.FormValue("To") == "+381600000002" {
				bad++
				w.WriteHeader(status)
				return
			}
			good++
		}))
		web.SetChannelAPIs(srv.URL)
		e := newEnv(t)
		c, _ := e.setupAdmin("192.168.1.10")
		e.srv.NotifyRetry, e.srv.NotifyAgain = []time.Duration{time.Millisecond, time.Millisecond}, time.Hour
		c.post("/settings/notifications/channels", "name", "S", "kind", "twilio", "target", "+381600000001, +381600000002",
			"tw_sid", "AC"+strings.Repeat("a", 32), "tw_token", "tokentokentoken12", "tw_from", "+15551234567", "min_severity", "info")
		if err := e.srv.Notify(context.Background(), manyProblems(e, 120)); err != nil {
			t.Fatal(err)
		}
		e.srv.WaitNotifications()
		mu.Lock()
		if good != 3 || bad == 0 || bad > 9 {
			t.Errorf("status %d: the good number got %d messages, the bad one was tried %d times", status, good, bad)
		}
		mu.Unlock()
		if ids, _ := e.st.NoticeChannels(context.Background()); len(ids) != 0 {
			t.Errorf("status %d: still queued", status)
		}
		if sent, _ := e.st.Sent(context.Background(), e.now); len(sent) != 1 {
			t.Errorf("status %d: not recorded as told: %v", status, sent)
		}
		srv.Close()
	}
}

// TestRefusedMessageIsSplit: a message the service does not take is sent in
// smaller ones; an event it never takes is left out, the others go; a
// channel that is gone is not tried for a day.
func TestRefusedMessageIsSplit(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	gone := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if gone {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if strings.Count(string(b), `"event":`) > 7 || strings.Contains(string(b), "n010n") {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		for i := range 60 {
			if k := fmt.Sprintf("n%03dn", i); strings.Contains(string(b), k) {
				got[k]++
			}
		}
	}))
	defer srv.Close()
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	e.srv.NotifyRetry, e.srv.NotifyAgain = []time.Duration{time.Millisecond, time.Millisecond}, time.Hour
	c.post("/settings/notifications/channels", "name", "H", "kind", "webhook", "target", srv.URL, "min_severity", "info")
	evs := manyProblems(e, 60)
	if err := e.srv.Notify(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	mu.Lock()
	for i := range 60 {
		k, want := fmt.Sprintf("n%03dn", i), 1
		if i == 10 {
			want = 0
		}
		if got[k] != want {
			t.Errorf("%s came %d times, want %d", k, got[k], want)
		}
	}
	gone = true
	mu.Unlock()
	if err := e.srv.Notify(context.Background(), evs[:3]); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications() // (would wait an hour)
	if ids, _ := e.st.NoticeChannels(context.Background()); len(ids) != 0 {
		t.Error("a channel that does not exist any more is tried for a day")
	}
}
