package web_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// Tests of the FullZit connection (CONNECT v1), after the list in section
// 10 of the contract.

// fullzit is the other side: one attempt to connect.
type fullzit struct {
	e               *env
	origin          string
	access          string
	verifier, state string
}

const fullzitIP = "192.168.1.90"

func (e *env) fullzit() *fullzit {
	return &fullzit{e: e, origin: "https://fullzit.example.com", access: "read_act"}
}

func (f *fullzit) redirect() string { return f.origin + "/connect/callback" }

func (f *fullzit) query() url.Values {
	f.verifier, f.state = auth.RandomToken(32), auth.RandomToken(32)
	sum := sha256.Sum256([]byte(f.verifier))
	return url.Values{"client": {"fullzit"}, "v": {"1"}, "name": {"Office <b>FullZit</b>"}, "redirect_uri": {f.redirect()}, "state": {f.state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "access": {f.access}}
}

var connectReqRE = regexp.MustCompile(`name="req" value="([^"]+)"`)

func (f *fullzit) open(c *client) (string, string) {
	f.e.t.Helper()
	r := c.get("/connect?" + f.query().Encode())
	m := connectReqRE.FindStringSubmatch(r.body)
	if r.code != http.StatusOK || m == nil {
		f.e.t.Fatalf("connect page: %d %s", r.code, r.loc)
	}
	return html.UnescapeString(m[1]), r.body
}

// decide sends the form; the clock moves on, so the next code is a new one.
func (f *fullzit) decide(c *client, secret, req, action string, kv ...string) resp {
	r := c.post("/connect", append([]string{"req", req, "action", action, "confirm", f.e.code(secret)}, kv...)...)
	f.e.now = f.e.now.Add(31 * time.Second)
	return r
}

// allow presses Allow and returns the one-time code.
func (f *fullzit) allow(c *client, secret string, kv ...string) string {
	f.e.t.Helper()
	req, _ := f.open(c)
	r := f.decide(c, secret, req, "allow", append([]string{"addr", strings.TrimPrefix(f.origin, "https://")}, kv...)...)
	u, err := url.Parse(r.loc)
	if r.code != http.StatusSeeOther || err != nil || !strings.HasPrefix(r.loc, f.redirect()+"?") || u.Query().Get("state") != f.state || u.Query().Get("code") == "" {
		f.e.t.Fatalf("allow: %d %q", r.code, r.loc)
	}
	return u.Query().Get("code")
}

type grant struct {
	Product     string     `json:"product"`
	InstanceID  string     `json:"instance_id"`
	ReadToken   string     `json:"read_token"`
	ActionToken string     `json:"action_token"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Service     any        `json:"service"`
}

func (f *fullzit) body(code string) string {
	b, _ := json.Marshal(map[string]string{"code": code, "code_verifier": f.verifier, "redirect_uri": f.redirect()})
	return string(b)
}

func (f *fullzit) exchange(code string) grant {
	f.e.t.Helper()
	r := f.e.apiFrom(fullzitIP, "", "POST", "/api/v1/connect/token", f.body(code), nil)
	var g grant
	if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &g) != nil || g.ReadToken == "" || g.ExpiresAt == nil {
		f.e.t.Fatalf("exchange: %d", r.code)
	}
	return g
}

func (e *env) count(q string, args ...any) (n int64) {
	e.t.Helper()
	if err := e.st.Pool().QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestConnectWholeFlow(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	if r := e.apiFrom(fullzitIP, "", "GET", "/api/v1/connect", "", nil); r.code != 200 || strings.TrimSpace(r.body) != `{"version":1}` {
		t.Fatalf("offer: %d %s", r.code, r.body)
	}
	f := e.fullzit()
	req, page := f.open(c)
	if strings.Contains(page, "<b>FullZit</b>") || !strings.Contains(page, "&lt;b&gt;FullZit") || strings.Contains(page, "fullzit.example.com</b>") {
		t.Fatal("the name is not escaped, or an unknown address is offered for approval")
	}
	if !strings.Contains(page, `name="actions" value="1" checked`) || strings.Contains(page, `name="ops" value="1" checked`) {
		t.Fatal("ticks of a new connection")
	}
	// the address must be typed, and right
	for _, a := range []string{"", "fullzit.example.org", "http://fullzit.example.com", "fullzit.example.com:8443", "fullzit.example.com/x"} {
		if r := f.decide(c, sec, req, "allow", "addr", a); r.code != http.StatusBadRequest || r.loc != "" {
			t.Fatalf("typed %q: %d %s", a, r.code, r.loc)
		}
	}
	if n := e.count(`SELECT count(*) FROM connect_codes`); n != 0 {
		t.Fatal("a code without a right address")
	}
	// Cancel of an unknown address stays here
	if r := f.decide(c, sec, req, "cancel"); r.code != http.StatusSeeOther || r.loc != "/settings/fullzit" {
		t.Fatalf("cancel: %d %s", r.code, r.loc)
	}
	if r := f.decide(c, sec, req, "cancel", "addr", "FullZit.example.com"); !strings.HasPrefix(r.loc, f.redirect()+"?error=access_denied&state="+f.state) {
		t.Fatalf("cancel, typed: %s", r.loc)
	}
	// a wrong confirmation
	if r := c.post("/connect", "req", req, "action", "allow", "addr", "fullzit.example.com", "confirm", "000000"); r.code != http.StatusBadRequest {
		t.Fatalf("wrong code: %d", r.code)
	}
	code := f.allow(c, sec, "actions", "1")
	if n := e.count(`SELECT count(*) FROM connections`) + e.count(`SELECT count(*) FROM api_tokens`); n != 0 {
		t.Fatal("something changed before the exchange")
	}
	g := f.exchange(code)
	if g.Product != "watchzit" || g.InstanceID == "" || g.ActionToken == "" || g.Service != nil || g.ExpiresAt.Sub(e.now) < 364*24*time.Hour || g.ExpiresAt.Sub(e.now) > 367*24*time.Hour {
		t.Fatalf("grant of %s until %v", g.Product, g.ExpiresAt)
	}

	// known now: shown, Allow without typing, Cancel goes back
	req, page = f.open(c)
	if !strings.Contains(page, "<b>fullzit.example.com</b>") || strings.Contains(page, `name="addr"`) {
		t.Fatal("a known address must be shown")
	}
	if r := f.decide(c, sec, req, "cancel"); !strings.HasPrefix(r.loc, f.redirect()+"?error=access_denied") {
		t.Fatalf("cancel, known: %s", r.loc)
	}
	list := c.get("/settings/fullzit").body
	if !strings.Contains(list, "fullzit.example.com") || !strings.Contains(list, "Carry out actions") || strings.Contains(list, "Start network actions") {
		t.Fatal("the list of connections")
	}
	if !strings.Contains(c.get("/account").body, "FullZit fullzit.example.com") {
		t.Fatal("not in the token list")
	}

	// no secret in the audit log
	rows, _ := e.st.Pool().Query(context.Background(), `SELECT detail || target FROM audit_log`)
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		seen++
		for _, x := range []string{code, f.verifier, g.ReadToken, g.ActionToken} {
			if strings.Contains(s, x) {
				t.Fatal("a secret in the audit log")
			}
		}
	}
	if seen == 0 {
		t.Fatal("no audit entries")
	}
}

func TestConnectTokenRights(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	dev := e.device("sw", store.DeviceInput{Address: "10.0.0.1"})
	d := itoa64(dev)
	f := e.fullzit()
	g := f.exchange(f.allow(c, sec, "actions", "1"))
	call := func(tok, m, p string) int {
		body := ""
		if m == "POST" {
			body = `{}`
		}
		return e.apiFrom(fullzitIP, tok, m, p, body, map[string]string{"Idempotency-Key": "k1"}).code
	}
	allowed := []string{"POST /api/v1/problems/99/ack", "POST /api/v1/maintenance", "POST /api/v1/maintenance/99/end",
		"GET /api/v1/devices/" + d + "/port-forwards", "GET /api/v1/devices/" + d + "/config-changes", "GET /api/v1/ops/99"}
	for _, x := range allowed {
		m, p, _ := strings.Cut(x, " ")
		if code := call(g.ActionToken, m, p); code == http.StatusForbidden || code == http.StatusUnauthorized {
			t.Errorf("action token, %s: %d", x, code)
		}
	}
	for _, x := range []string{"GET /api/v1/status", "GET /api/v1/devices", "GET /api/v1/devices/" + d, "GET /api/v1/series/1", "GET /api/v1/problems", "GET /api/v1/maintenance",
		"GET /api/v1/zit/info", "GET /api/v1/devices/" + d + "/ops", "POST /api/v1/devices/" + d + "/ops", "DELETE /api/v1/connect"} {
		m, p, _ := strings.Cut(x, " ")
		if code := call(g.ActionToken, m, p); code != http.StatusForbidden {
			t.Errorf("action token, %s: %d", x, code)
		}
	}
	for _, x := range append(allowed[:4:4], "GET /api/v1/ops/99", "POST /api/v1/devices/"+d+"/ops") {
		m, p, _ := strings.Cut(x, " ")
		if code := call(g.ReadToken, m, p); code != http.StatusForbidden {
			t.Errorf("read token, %s: %d", x, code)
		}
	}
	if code := call(g.ReadToken, "GET", "/api/v1/zit/info"); code != 200 {
		t.Errorf("read token, info: %d", code)
	}
	// a token made by hand cannot end a connection
	if code := call(e.token("admin"), "DELETE", "/api/v1/connect"); code != http.StatusForbidden {
		t.Errorf("own token ends a connection: %d", code)
	}
	// End takes both
	if code := call(g.ReadToken, "DELETE", "/api/v1/connect"); code != http.StatusNoContent {
		t.Fatalf("end: %d", code)
	}
	if call(g.ReadToken, "GET", "/api/v1/status") != 401 || call(g.ActionToken, "GET", "/api/v1/ops/99") != 401 || e.count(`SELECT count(*) FROM connections`) != 0 {
		t.Fatal("still works after the end")
	}
}

func TestConnectRequests(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	f := e.fullzit()
	bad := map[string]func(url.Values){
		"client":    func(v url.Values) { v.Set("client", "other") },
		"version":   func(v url.Values) { v.Set("v", "2") },
		"access":    func(v url.Values) { v.Set("access", "admin") },
		"unknown":   func(v url.Values) { v.Set("public_key", "x") },
		"repeated":  func(v url.Values) { v.Add("state", v.Get("state")) },
		"state":     func(v url.Values) { v.Set("state", "short") },
		"challenge": func(v url.Values) { v.Set("code_challenge", v.Get("code_challenge")+"A") },
		"marker":    func(v url.Values) { v.Set("b", "2") },
		"http":      func(v url.Values) { v.Set("redirect_uri", "http://fullzit.example.com/connect/callback") },
		"path":      func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com/connect/callback/x") },
		"dots":      func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com/a/../connect/callback") },
		"user info": func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com@evil.example/connect/callback") },
		"query":     func(v url.Values) { v.Set("redirect_uri", f.redirect()+"?x=1") },
		"fragment":  func(v url.Values) { v.Set("redirect_uri", f.redirect()+"#x") },
		"backslash": func(v url.Values) {
			v.Set("redirect_uri", `https://evil.example\@fullzit.example.com/connect/callback`)
		},
		"CSP injection": func(v url.Values) { v.Set("redirect_uri", "https://a.example;script-src%20*/connect/callback") },
		"space in host": func(v url.Values) { v.Set("redirect_uri", "https://a.example https://b.example/connect/callback") },
		"IPv6":          func(v url.Values) { v.Set("redirect_uri", "https://[2001:db8::1]/connect/callback") },
		"port 0":        func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com:0/connect/callback") },
		"no host":       func(v url.Values) { v.Set("redirect_uri", "https:///connect/callback") },
		"wildcard":      func(v url.Values) { v.Set("redirect_uri", "https://*.example.com/connect/callback") },
		"too long": func(v url.Values) {
			v.Set("redirect_uri", "https://"+strings.Repeat("a.", 150)+"example/connect/callback")
		},
		"no redirect":      func(v url.Values) { v.Del("redirect_uri") },
		"protocol tricked": func(v url.Values) { v.Set("redirect_uri", "javascript://x/connect/callback") },
	}
	for name, change := range bad {
		v := f.query()
		change(v)
		for who, b := range map[string]*client{"administrator": c, "nobody": e.client("192.168.1.66")} {
			if r := b.get("/connect?" + v.Encode()); r.code != http.StatusBadRequest || r.loc != "" {
				t.Errorf("%s, %s: %d %s", name, who, r.code, r.loc)
			}
		}
	}
	// signed out: a small page that opens itself again, then the sign-in
	g := e.client("192.168.1.20")
	q := f.query()
	r := g.get("/connect?" + q.Encode())
	if r.code != 200 || !strings.Contains(r.body, `http-equiv="refresh"`) || !strings.Contains(r.body, "b=1") || strings.Contains(r.body, "<b>") || r.hdr.Get("Referrer-Policy") != "no-referrer" || r.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("bounce: %d %s", r.code, r.body)
	}
	to := html.UnescapeString(regexp.MustCompile(`url=([^"]+)"`).FindStringSubmatch(r.body)[1])
	if r = g.get(to); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login?next=%2Fconnect%3F") {
		t.Fatalf("sign-in: %d %s", r.code, r.loc)
	}
	if r = c.get(to); r.code != 200 || !connectReqRE.MatchString(r.body) {
		t.Fatalf("signed in after all: %d", r.code)
	}
	csp := r.hdr.Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://fullzit.example.com;") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP: %s", csp)
	}
	if strings.Contains(c.get("/settings/fullzit").hdr.Get("Content-Security-Policy"), "fullzit.example.com") {
		t.Fatal("other pages must keep form-action 'self'")
	}
	// only administrators
	op, opSec := newUserClient(t, e, c, "olga", "operator", "192.168.1.30")
	if r = op.get("/connect?" + f.query().Encode()); r.code != http.StatusForbidden {
		t.Fatalf("operator: %d", r.code)
	}
	req, _ := f.open(c)
	if r = f.decide(op, opSec, req, "allow", "addr", "fullzit.example.com"); r.code != http.StatusForbidden {
		t.Fatalf("operator allows: %d", r.code)
	}
	// the page of another administrator, a changed one, an old one
	other, otherSec := newUserClient(t, e, c, "boris", "admin", "192.168.1.31")
	req, _ = f.open(c)
	for name, p := range map[string]resp{
		"another administrator": f.decide(other, otherSec, req, "allow", "addr", "fullzit.example.com"),
		"changed":               f.decide(c, sec, req[:len(req)-6]+"AAAAAA", "allow", "addr", "fullzit.example.com"),
		"none":                  f.decide(c, sec, "", "allow", "addr", "fullzit.example.com"),
	} {
		if p.code != http.StatusBadRequest || p.loc != "" {
			t.Errorf("%s: %d %s", name, p.code, p.loc)
		}
	}
	e.now = e.now.Add(16 * time.Minute)
	if r = f.decide(c, sec, req, "allow", "addr", "fullzit.example.com"); r.code != http.StatusBadRequest {
		t.Fatalf("an old page: %d", r.code)
	}
	// from another site
	req, _ = f.open(c)
	if r = c.do("POST", "/connect", url.Values{"req": {req}, "action": {"allow"}, "addr": {"fullzit.example.com"}, "confirm": {e.code(sec)}}, map[string]string{"Origin": "https://evil.example"}); r.code != http.StatusForbidden {
		t.Fatalf("cross-site: %d", r.code)
	}
	// network actions only with actions; not more than was asked
	if r = f.decide(c, sec, req, "allow", "addr", "fullzit.example.com", "ops", "1"); r.code != http.StatusBadRequest {
		t.Fatalf("ops without actions: %d", r.code)
	}
	f.access = "read"
	if gr := f.exchange(f.allow(c, sec, "actions", "1", "ops", "1")); gr.ActionToken != "" {
		t.Fatal("more than FullZit asked for")
	}
}

func TestConnectExchange(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	boss, bossSec := newUserClient(t, e, c, "boris", "admin", "192.168.1.31")
	f := e.fullzit()
	try := func(body string) resp {
		e.now = e.now.Add(7 * time.Second) // under the limit
		return e.apiFrom(fullzitIP, "", "POST", "/api/v1/connect/token", body, nil)
	}
	wrong := func(name string, r resp) {
		t.Helper()
		if r.code != http.StatusBadRequest || strings.TrimSpace(r.body) != `{"error":"the code is not valid"}` {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	code := f.allow(c, sec)
	good := f.body(code)
	wrong("no JSON", try("x"))
	wrong("unknown field", try(strings.Replace(good, "{", `{"public_key":"x",`, 1)))
	wrong("two values", try(good+good))
	wrong("too long", try(good+strings.Repeat(" ", 5000)))
	wrong("another code", try(strings.Replace(good, code, auth.RandomToken(32), 1)))
	wrong("another verifier", try(strings.Replace(good, f.verifier, auth.RandomToken(32), 1)))
	wrong("another address", try(strings.Replace(good, "fullzit.example.com", "evil.example", 1)))
	if r := try(good); r.code != 200 {
		t.Fatalf("the right one after wrong ones: %d", r.code)
	}
	// twice within two minutes: the connection ends
	wrong("twice", try(good))
	if e.count(`SELECT count(*) FROM connections`)+e.count(`SELECT count(*) FROM api_tokens`) != 0 {
		t.Fatal("a code used twice must end what it made")
	}
	// late
	f = e.fullzit()
	good = f.body(f.allow(c, sec))
	e.now = e.now.Add(2 * time.Minute)
	wrong("late", try(good))
	// used, and again when it is too late: only the 400
	f = e.fullzit()
	good = f.body(f.allow(c, sec))
	try(good)
	e.now = e.now.Add(3 * time.Minute)
	wrong("late again", try(good))
	if e.count(`SELECT count(*) FROM connections`) != 1 {
		t.Fatal("a late second try ended the connection")
	}
	// the approver between Allow and the exchange
	uid := userID(t, e, "boris")
	for name, change := range map[string]func() error{
		"demoted":        func() error { return e.st.UpdateUser(context.Background(), uid, "", "operator", false) },
		"disabled":       func() error { return e.st.UpdateUser(context.Background(), uid, "", "admin", true) },
		"password reset": func() error { return e.st.SetPassword(context.Background(), uid, "a new password 12", true, "") },
	} {
		f = e.fullzit()
		f.origin = "https://second.example.com"
		body := f.body(f.allow(boss, bossSec))
		if err := change(); err != nil {
			t.Fatal(err)
		}
		wrong(name, try(body))
		if err := e.st.UpdateUser(context.Background(), uid, "", "admin", false); err != nil {
			t.Fatal(err)
		}
		if name != "demoted" {
			if _, err := e.st.Pool().Exec(context.Background(), `UPDATE users SET must_change_password=false WHERE id=$1`, uid); err != nil {
				t.Fatal(err)
			}
			tok, _, err := e.st.CreateSession(context.Background(), uid, store.StageFull, time.Hour, boss.ip, "test")
			if err != nil {
				t.Fatal(err)
			}
			boss.cookies["wzsession"] = tok
		}
	}
}

func TestConnectWrongCodesLimit(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	f := e.fullzit()
	f.query() // a verifier of the right form
	bad := f.body(auth.RandomToken(32))
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for range 30 {
		wg.Go(func() {
			r := e.apiFrom(fullzitIP, "", "POST", "/api/v1/connect/token", bad, nil)
			mu.Lock()
			got[r.code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if got[400] != 10 || got[429] != 20 {
		t.Fatalf("answers: %v", got)
	}
	// it never blocks the sign-in or other tokens of that address
	if b := e.client(fullzitIP); b.post("/login", "username", "admin", "password", "admin password 123").code != http.StatusSeeOther {
		t.Fatal("wrong codes blocked the sign-in")
	}
	if e.count(`SELECT count(*) FROM login_blocks`) != 0 {
		t.Fatal("wrong codes blocked the address")
	}
	e.now = e.now.Add(61 * time.Second)
	for range 12 { // right ones do not count
		f.exchange(f.allow(c, sec))
	}
}

func TestConnectAgain(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	boss, bossSec := newUserClient(t, e, c, "boris", "admin", "192.168.1.31")
	f := e.fullzit()
	one := f.exchange(f.allow(c, sec, "actions", "1", "ops", "1"))
	ids := func() (r, a int64) {
		return e.count(`SELECT id FROM api_tokens WHERE kind='read'`), e.count(`SELECT COALESCE(max(id), 0) FROM api_tokens WHERE kind='action'`)
	}
	r1, a1 := ids()
	if ok, err := e.st.OpsTokenValid(ctx, a1); err != nil || !ok {
		t.Fatal("network actions were allowed", err)
	}
	// the other administrator sees a notice until opening the list
	if !strings.Contains(boss.get("/maps").body, "Another administrator connected FullZit at fullzit.example.com") || strings.Contains(c.get("/maps").body, "Another administrator connected") {
		t.Fatal("the notice")
	}
	boss.get("/settings/fullzit")
	if strings.Contains(boss.get("/maps").body, "Another administrator connected") {
		t.Fatal("the notice stays")
	}
	// a change made with a key is not made again after a renewal
	body := `{"name":"w","starts_at":"2026-10-27T10:00:00Z","ends_at":"2026-10-27T12:00:00Z","device_ids":[` + itoa64(e.device("d", store.DeviceInput{Address: "10.0.0.9"})) + `]}`
	key := map[string]string{"Idempotency-Key": "same"}
	if r := e.apiFrom(fullzitIP, one.ActionToken, "POST", "/api/v1/maintenance", body, key); r.code >= 300 {
		t.Fatalf("maintenance: %d %s", r.code, r.body)
	}
	_, page := f.open(boss)
	if strings.Contains(page, `name="ops" value="1" checked`) || !strings.Contains(page, "It may start network actions now") {
		t.Fatal("the extra right must be off, and the page must say so")
	}
	two := f.exchange(f.allow(boss, bossSec, "actions", "1"))
	r2, a2 := ids()
	if r1 != r2 || a1 != a2 || one.ReadToken == two.ReadToken || e.count(`SELECT count(*) FROM connections`) != 1 {
		t.Fatal("a renewal must keep the records and change the secrets")
	}
	if e.count(`SELECT count(*) FROM api_tokens WHERE user_id=$1`, userID(t, e, "boris")) != 2 {
		t.Fatal("the tokens must belong to who allowed them last")
	}
	if ok, _ := e.st.OpsTokenValid(ctx, a2); ok {
		t.Fatal("network actions without the check mark")
	}
	if r := e.apiFrom(fullzitIP, one.ReadToken, "GET", "/api/v1/status", "", nil); r.code != 401 {
		t.Fatalf("the old secret: %d", r.code)
	}
	if r := e.apiFrom(fullzitIP, two.ActionToken, "POST", "/api/v1/maintenance", body, key); r.code >= 300 || e.count(`SELECT count(*) FROM maintenance`) != 1 {
		t.Fatalf("the retry after a renewal: %d", r.code)
	}
	// a token taken away by hand comes back with the next renewal
	c.post("/users/" + itoa64(userID(t, e, "boris")) + "/tokens/" + itoa64(r2) + "/delete")
	if !strings.Contains(c.get("/settings/fullzit").body, "Connect again") {
		t.Fatal("the list must say that the token is gone")
	}
	three := f.exchange(f.allow(c, sec))
	if three.ActionToken != "" || e.count(`SELECT count(*) FROM api_tokens`) != 1 {
		t.Fatal("read only now")
	}
	// the approver is no administrator any more: the tokens end for good
	f.exchange(f.allow(boss, bossSec, "actions", "1"))
	uid := userID(t, e, "boris")
	for _, role := range []string{"operator", "admin"} {
		if err := e.st.UpdateUser(ctx, uid, "", role, false); err != nil {
			t.Fatal(err)
		}
		if e.count(`SELECT count(*) FROM api_tokens`) != 0 {
			t.Fatalf("tokens after the role became %s", role)
		}
	}
	// End on the console
	id := e.count(`SELECT id FROM connections`)
	if r := c.post("/settings/fullzit/" + itoa64(id) + "/end"); r.code != http.StatusSeeOther || e.count(`SELECT count(*) FROM connections`) != 0 {
		t.Fatalf("end: %d", r.code)
	}
	if _, page = f.open(c); !strings.Contains(page, `name="addr"`) {
		t.Fatal("after the end the address is unknown again")
	}
}

// TestConnectSSO: a single sign-on account confirms with a fresh sign-in,
// but not with one at the FullZit that asks.
func TestConnectSSO(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	sso, _ := directoryClient(t, e, store.SourceSSO, "ana", "admin", "192.168.1.40")
	set := func(x web.SSOSettings) {
		if err := e.st.SetSetting(context.Background(), "sso", x); err != nil {
			t.Fatal(err)
		}
	}
	f := e.fullzit()
	set(web.SSOSettings{Protocol: "oidc", Issuer: "https://FullZit.example.com:9443/oidc"})
	req, page := f.open(sso)
	if strings.Contains(page, `value="allow"`) || !strings.Contains(page, "local administrator") {
		t.Fatal("FullZit must not approve itself")
	}
	if r := f.decide(sso, sec, req, "allow", "addr", "fullzit.example.com"); r.code != http.StatusBadRequest || e.count(`SELECT count(*) FROM connect_codes`) != 0 {
		t.Fatalf("FullZit approved itself: %d", r.code)
	}
	f.exchange(f.allow(c, sec)) // a local administrator the first time
	g := f.exchange(f.allow(sso, sec))
	if d := g.ExpiresAt.Sub(e.now); d < 88*24*time.Hour || d > 91*24*time.Hour {
		t.Fatalf("a single sign-on account gives 90 days, not %v", d)
	}
	e.now = e.now.Add(5 * time.Minute)
	req, page = f.open(sso)
	if strings.Contains(page, `value="allow"`) || !strings.Contains(page, "/login/sso?next=%2Fconnect%3F") {
		t.Fatal("an old sign-in must be renewed")
	}
	if r := f.decide(sso, sec, req, "allow"); r.code != http.StatusBadRequest {
		t.Fatalf("an old sign-in: %d", r.code)
	}
}

// TestConnectMail: a new address is mailed to the other administrators, a
// renewal is not.
func TestConnectMail(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	port, mails := fakeSMTP(t)
	c.post("/settings/notifications", "smtp_host", "127.0.0.1", "smtp_port", strconv.Itoa(port), "smtp_security", "none", "smtp_from", "watchzit@example.com", "lang", "")
	for name, role := range map[string]string{"ana": "admin", "olga": "operator"} {
		if _, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: store.SourceLDAP, Username: name, Email: name + "@example.com", Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	f := e.fullzit()
	f.exchange(f.allow(c, sec))
	f.exchange(f.allow(c, sec))
	e.srv.WaitNotifications()
	if n := len(mails); n != 1 {
		t.Fatalf("%d mails", n)
	}
	if m := <-mails; !strings.Contains(m, "ana@example.com") || !strings.Contains(m, "FullZit was connected") || !strings.Contains(m, "https://fullzit.example.com") {
		t.Fatalf("mail: %s", m)
	}
}

// TestConnectSelfSSOWithCode: a second factor in WatchZit does not let the
// FullZit that made the account approve itself.
func TestConnectSelfSSOWithCode(t *testing.T) {
	e := newEnv(t)
	_, sec := e.setupAdmin("192.168.1.10")
	sso, id := directoryClient(t, e, store.SourceSSO, "ana", "admin", "192.168.1.40")
	if _, err := e.st.Pool().Exec(context.Background(), `UPDATE users SET totp_enabled=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(context.Background(), "sso", web.SSOSettings{Protocol: "oidc", Issuer: "https://fullzit.example.com"}); err != nil {
		t.Fatal(err)
	}
	f := e.fullzit()
	req, page := f.open(sso)
	if strings.Contains(page, `value="allow"`) {
		t.Fatal("Allow is offered")
	}
	if r := f.decide(sso, sec, req, "allow", "addr", "fullzit.example.com"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "local administrator") {
		t.Fatalf("%d", r.code)
	}
}
