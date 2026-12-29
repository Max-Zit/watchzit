package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
	"github.com/max-zit/watchzit/internal/webauthn/webauthntest"
)

// TestMenu: groups, templates and pictures are tabs of the page they belong
// to, whose menu entry is lit on them; the user guide is there for all.
func TestMenu(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	nav := regexp.MustCompile(`(?s)<aside.*?</aside>`)
	lit := regexp.MustCompile(`<a href="([^"]+)" class="on">`)
	c.post("/templates", "name", "T1", "kind", "server")
	for page, want := range map[string][]string{
		"/devices": {"/devices", "/devices"}, "/groups": {"/devices", "/groups"}, "/templates": {"/devices", "/templates"},
		"/maps": {"/maps", "/maps"}, "/pictures": {"/maps", "/pictures"}, "/templates/1": {"/devices"}, "/launcher": nil,
	} {
		var got []string
		for _, m := range lit.FindAllStringSubmatch(c.get(page).body, -1) {
			got = append(got, m[1])
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s lights %v, want %v", page, got, want)
		}
	}
	side := nav.FindString(c.get("/devices").body)
	for _, gone := range []string{"/groups", "/templates", "/pictures", "/launcher"} {
		if strings.Contains(side, `href="`+gone+`"`) {
			t.Errorf("%s is still in the menu", gone)
		}
	}
	for _, there := range []string{`href="/docs"`, `href="/users"`, `href="/licenses"`, `id="clock"`, "WatchZit "} {
		if !strings.Contains(side, there) {
			t.Errorf("the menu lacks %s", there)
		}
	}
	for _, page := range []string{"/account", "/settings/tools"} {
		if !strings.Contains(c.get(page).body, `href="/launcher"`) {
			t.Errorf("%s does not lead to the Launcher", page)
		}
	}
	c.post("/users", "username", "watcher", "password", "watcher password 1", "role", "viewer")
	v := e.client("192.168.1.30")
	v.post("/login", "username", "watcher", "password", "watcher password 1")
	e.enroll(v)
	v.post("/account/password", "current", "watcher password 1", "password", "new watcher pass 1", "password2", "new watcher pass 1")
	side = nav.FindString(v.get("/devices").body)
	if !strings.Contains(side, `href="/docs"`) || strings.Contains(side, `href="/users"`) {
		t.Errorf("menu of a viewer: %s", side)
	}
	if b := v.get("/maps").body; strings.Contains(b, `href="/pictures"`) {
		t.Error("a viewer is offered the picture library")
	}
	if b := v.get("/devices").body; !strings.Contains(b, `href="/templates"`) || !strings.Contains(b, `href="/groups"`) {
		t.Error("a viewer misses the tabs of the devices")
	}
}

// TestNewAppSecretShownOnce: a wrong code does not bring the key of the new
// app back on the page, the right one then still works.
func TestNewAppSecretShownOnce(t *testing.T) {
	e := newEnv(t)
	c, first := e.setupAdmin("192.168.1.10")
	e.tick()
	r := c.post("/account/2fa", "do", "add-app", "password", adminPass, "code", e.code(first))
	m := regexp.MustCompile(`id="app-secret">([A-Z2-7]+)<`).FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("no secret: %d", r.code)
	}
	bad := "000000"
	if e.code(m[1]) == bad {
		bad = "111111"
	}
	r = c.post("/account/2fa/app", "name", "Tablet", "code", bad)
	if r.code != http.StatusBadRequest || strings.Contains(r.body, m[1]) || strings.Contains(r.body, `class="qr"`) {
		t.Fatalf("a wrong code shows the key again: %d", r.code)
	}
	if !strings.Contains(r.body, `value="Tablet"`) || !strings.Contains(r.body, "/account/2fa?do=add-app") || strings.Contains(r.body, "data-key-get") {
		t.Fatalf("page after a wrong code: %s", r.body)
	}
	if r := c.get("/account/2fa?do=add-app"); strings.Contains(r.body, m[1]) {
		t.Fatal("opening the page shows the key")
	}
	if r := c.post("/account/2fa/app", "name", "Tablet", "code", e.code(m[1])); r.code != http.StatusSeeOther || len(e.apps("admin")) != 2 {
		t.Fatalf("the right code: %d %s", r.code, r.body)
	}
}

// TestLateKeyAnswer: an answer of a security key without a question that
// waits is refused, but no failed sign-in, however often it comes.
func TestLateKeyAnswer(t *testing.T) {
	e := newEnv(t)
	c, secret := e.setupAdmin("192.168.1.10")
	e.tick()
	r := c.post("/account/2fa", "do", "add-key", "password", adminPass, "code", e.code(secret))
	k := webauthntest.New(-7)
	reg, _ := json.Marshal(k.Register("wz.test", "http://wz.test", attr(t, r.body, "data-challenge")))
	c.post("/account/2fa/key", "name", "K", "registration", string(reg))

	o := signIn(e, "192.168.1.11", "admin", adminPass)
	page := o.get("/login/2fa").body
	ans, _ := json.Marshal(k.SignIn("wz.test", "http://wz.test", attr(t, page, "data-challenge")))
	for range 12 {
		e.now = e.now.Add(10*time.Minute + time.Second) // the question is over
		o = signIn(e, "192.168.1.11", "admin", adminPass)
		if r := o.post("/login/2fa", "key", string(ans)); r.code != http.StatusBadRequest || !strings.Contains(r.body, "took too long") {
			t.Fatalf("a late answer: %d %s", r.code, r.body)
		}
		if signedIn(o) {
			t.Fatal("signed in with a late answer")
		}
	}
	page = o.get("/login/2fa").body
	ans, _ = json.Marshal(k.SignIn("wz.test", "http://wz.test", attr(t, page, "data-challenge")))
	if r := o.post("/login/2fa", "key", string(ans)); r.code != http.StatusSeeOther || !signedIn(o) {
		t.Fatalf("the sign-in after them: %d %s", r.code, r.body)
	}
	// the same when a change is confirmed, without a question before
	id := mustKeys(e)[0].ID
	if r := o.post("/account/2fa", "do", "remove-key", "id", id, "password", adminPass, "key", string(ans)); r.code != http.StatusBadRequest || !strings.Contains(r.body, "took too long") || len(mustKeys(e)) != 1 {
		t.Fatalf("a late confirmation: %d", r.code)
	}
}

// TestFactorNameClean: a name cannot turn the text around it in a mail or
// the audit log.
func TestFactorNameClean(t *testing.T) {
	for in, want := range map[string]string{
		" Work\u202ephone\u2066 ": "Workphone", "a\u200bb\ufeff": "ab", "x\u0085y\u2028z": "xyz", "Телефон 📱": "Телефон 📱", "\x00\n": "",
	} {
		if got := store.FactorName(in); got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
}

// TestUnstorableText: a character PostgreSQL does not take is answered with
// a message, in forms, searches and the API.
func TestUnstorableText(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	for _, f := range [][]string{
		{"/groups", "name", "a\x00b"},
		{"/devices/new", "name", "a\x00b", "address", "10.0.0.1"},
		{"/devices/new", "name", "a\xffb", "address", "10.0.0.1"},
	} {
		if r := c.post(f[0], f[1:]...); r.code >= 500 || strings.Contains(r.body, "internal error") {
			t.Errorf("%s %q: %d %s", f[0], f[2], r.code, r.body)
		}
	}
	if r := c.post("/settings/logs", "syslog_port", "514", "trap_port", "162", "keep_days", "30", "communities", "a\x00b"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "cannot be stored") {
		t.Errorf("settings: %d %s", r.code, r.body)
	}
}

// TestSMSOnlyToThoseThatMissIt: when one number of a channel fails, the
// others get the message, once, and only that one is tried again.
func TestSMSOnlyToThoseThatMissIt(t *testing.T) {
	var mu sync.Mutex
	got, fails := map[string]int{}, 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := r.FormValue("To")
		mu.Lock()
		defer mu.Unlock()
		if n == "+381600000002" && fails > 0 {
			fails--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		got[n]++
	}))
	defer srv.Close()
	web.SetChannelAPIs(srv.URL)
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	e.srv.NotifyRetry = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond}
	if r := c.post("/settings/notifications/channels", "name", "S", "kind", "twilio", "target", "+381600000001, +381600000002, +381600000003",
		"tw_sid", "AC"+strings.Repeat("a", 32), "tw_token", "tokentokentoken12", "tw_from", "+15551234567", "min_severity", "info", "on_resolve", "1"); r.code != http.StatusSeeOther {
		t.Fatalf("channel: %d", r.code)
	}
	e.srv.Notify(context.Background(), []alert.Event{{Kind: alert.EventProblem, Problem: store.Problem{ID: 0, Severity: store.SeverityCritical, Title: "Device down", Device: "r1", StartedAt: e.now}}})
	e.srv.WaitNotifications()
	mu.Lock()
	defer mu.Unlock()
	for _, n := range []string{"+381600000001", "+381600000002", "+381600000003"} {
		if got[n] != 1 {
			t.Errorf("%s got %d messages, want 1 (%v)", n, got[n], got)
		}
	}
	if fails != 0 {
		t.Errorf("%d failures left: the number was not tried again", fails)
	}
}

// TestReplacedDeviceIsWhole: after the saved host key was forgotten another
// device may answer; that it does not end like the old one is no fault.
func TestReplacedDeviceIsWhole(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "sw", "address", "10.0.0.1", "ping", "1")
	c.post("/devices/1/backup", "method", "cisco", "user", "backup", "port", "22", "secret", "s3cret!", "enabled", "1")
	var res cfgbackup.Result
	old := web.FetchConfig
	web.FetchConfig = func(context.Context, cfgbackup.Target) (*cfgbackup.Result, error) { r := res; return &r, nil }
	defer func() { web.FetchConfig = old }()
	run := func(text, key string) (whole, cut int) {
		t.Helper()
		e.now = e.now.Add(time.Minute)
		res = cfgbackup.Result{Text: text, HostKey: key}
		c.post("/devices/1/backup/run")
		vs, err := e.st.ConfigVersions(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			if v.Incomplete {
				cut++
			} else {
				whole++
			}
		}
		return whole, cut
	}
	ios := "version 15.2\nhostname sw\ninterface Gi1/0/1\n switchport mode access\nend\n"
	run(ios, "k1")
	if w, n := run(ios[:50], "k1"); w != 1 || n != 1 {
		t.Fatalf("a cut configuration of the same device: %d whole, %d incomplete", w, n)
	}
	if err := e.st.ForgetHostKey(ctx, 1); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if w, n := run("hostname new\ninterface "+strconv.Itoa(i)+"\nexit\n", "k2"); w != 2+i || n != 1 {
			t.Fatalf("round %d of the new device: %d whole, %d incomplete", i, w, n)
		}
	}
}

// TestGuideLinksForViewers: the guide, in every menu now, leads nobody to a
// page of another role.
func TestGuideLinksForViewers(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	if b := c.get("/docs/devices").body; !strings.Contains(b, `href="/discovery"`) {
		t.Fatal("an administrator misses the link to Discovery")
	}
	c.post("/users", "username", "watcher", "password", "watcher password 1", "role", "viewer")
	v := e.client("192.168.1.30")
	v.post("/login", "username", "watcher", "password", "watcher password 1")
	e.enroll(v)
	v.post("/account/password", "current", "watcher password 1", "password", "new watcher pass 1", "password2", "new watcher pass 1")
	for _, p := range web.DocPages {
		b := v.get("/docs/" + p.Slug).body
		for _, bad := range []string{`href="/discovery"`, `href="/settings/`, `href="/users"`, `href="/audit"`} {
			if strings.Contains(b, bad) {
				t.Errorf("%s: %s for a viewer", p.Slug, bad)
			}
		}
	}
}
