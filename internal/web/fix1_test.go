package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestOperatorCannotSwitchTLSOffForSecret: a check that sends a saved
// password over HTTPS stays on HTTPS for an operator (the password would
// cross the network unencrypted); an administrator may switch it off, and
// an operator who types a new password sends their own.
func TestOperatorCannotSwitchTLSOffForSecret(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	op := signInOperator(t, e, admin)

	srv, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "win", Address: "10.0.0.5", Kind: "server"})
	cid, err := e.st.CreateCheck(ctx, srv, store.CheckInput{Type: store.CheckWinRM, Params: store.CheckParams{User: "mon", Secret: "admin password", Port: 5986, TLS: true}})
	if err != nil {
		t.Fatal(err)
	}
	tls := func() bool {
		c, _ := e.st.CheckByID(ctx, cid)
		return c.Params.TLS
	}
	form := []string{"name", "winrm", "user", "mon", "port", "5986", "interval", "60", "timeout_ms", "5000"}
	op.post("/checks/"+itoa64(cid), form...)
	if !tls() {
		t.Fatal("operator switched HTTPS off for a saved password")
	}
	body := op.get("/devices/" + itoa64(srv)).body
	if !strings.Contains(body, "Only an administrator can switch HTTPS off") || !strings.Contains(body, `<input type="hidden" name="tls" value="1">`) {
		t.Fatal("the operator's check form is not locked")
	}
	// saving the locked form as it is keeps HTTPS on and works
	op.post("/checks/"+itoa64(cid), "name", "winrm", "user", "mon", "port", "5986", "interval", "120", "timeout_ms", "5000", "tls", "1")
	if c, _ := e.st.CheckByID(ctx, cid); !c.Params.TLS || c.IntervalS != 120 {
		t.Fatalf("operator could not save the check: %+v", c)
	}
	// an administrator may
	admin.post("/checks/"+itoa64(cid), form...)
	if tls() {
		t.Fatal("administrator could not switch HTTPS off")
	}
	// switching it on is always fine
	op.post("/checks/"+itoa64(cid), append(form, "tls", "1")...)
	if !tls() {
		t.Fatal("operator could not switch HTTPS on")
	}
	// an operator with a new password of their own may switch it off
	op.post("/checks/"+itoa64(cid), append(form, "secret", "own password")...)
	if tls() {
		t.Fatal("operator with their own password could not switch HTTPS off")
	}
}

// TestPasswordChecksPerClient: the limit of password checks in flight counts
// an IPv6 client by its /64, and one client never holds every hash slot.
func TestPasswordChecksPerClient(t *testing.T) {
	if n := web.PasswordChecksPerClient(); n < 1 || (auth.HashSlots() > 1 && n >= auth.HashSlots()) {
		t.Fatalf("one client may hold %d of %d hash slots", n, auth.HashSlots())
	}
	for ip, want := range map[string]string{
		"192.168.1.5":             "192.168.1.5",
		"::ffff:192.168.1.5":      "192.168.1.5",
		"2001:db8:1:2:aaaa::1":    "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:1:2:3": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":         "2001:db8:1:3::/64",
		"fe80::1%eth0":            "fe80::/64",
		"not an address":          "not an address",
	} {
		if got := web.PasswordCheckKey(ip); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}

	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	admin.post("/users", "username", "ana", "password", "ana password 123", "role", "viewer")
	release := web.HoldPasswordChecks("fd12:3456:789a:1::1")
	defer release()
	if r := e.client("[fd12:3456:789a:1::99]").post("/login", "username", "ana", "password", "ana password 123"); r.code != http.StatusServiceUnavailable {
		t.Fatalf("same /64: %d", r.code)
	}
	if r := e.client("[fd12:3456:789a:2::1]").post("/login", "username", "ana", "password", "ana password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("another /64: %d", r.code)
	}
}

// TestAgentUpdateResultClipped: what an agent reports of a failed update is
// clipped (version, message by runes), and the same failure is audited once
// rather than on every report.
func TestAgentUpdateResultClipped(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	const dev = 987654
	audits := func() []store.AuditEntry {
		es, err := e.st.AuditEntries(ctx, store.AuditFilter{Query: "agent.update.failed", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return es
	}
	long := strings.Repeat("é", 400)
	e.srv.AgentUpdateFailedForTest(ctx, dev, strings.Repeat("9", 100)+"\n<script>", long)
	es := audits()
	if len(es) != 1 {
		t.Fatalf("%d audit rows", len(es))
	}
	if !strings.Contains(es[0].Detail, "agent did not install ?: ") || !utf8.ValidString(es[0].Detail) || strings.Count(es[0].Detail, "é") != 300 {
		t.Fatalf("detail not clipped: %q", es[0].Detail)
	}
	if got := web.AgentUpdateFailures()[dev]; !utf8.ValidString(got) || utf8.RuneCountInString(got) != 301 {
		t.Fatalf("shown failure: %d runes", utf8.RuneCountInString(got))
	}
	// the same failure again: no new row; another one: a new row
	for i := 0; i < 5; i++ {
		e.srv.AgentUpdateFailedForTest(ctx, dev, "x", long)
	}
	if n := len(audits()); n != 1 {
		t.Fatalf("repeated failure audited %d times", n)
	}
	e.srv.AgentUpdateFailedForTest(ctx, dev, "9.9.9", "disk full")
	if es := audits(); len(es) != 2 || !strings.Contains(es[0].Detail, "agent did not install 9.9.9: disk full") {
		t.Fatalf("a new failure was not audited: %+v", es)
	}
	web.ClearAgentUpdateFailure(dev)
}

// TestIdempotentPanicAndHeaders: a handler that panics does not leave its
// Idempotency-Key "running" (the retry runs again), and a replay carries
// the Location and Content-Type of the first answer.
func TestIdempotentPanicAndHeaders(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin("192.168.1.10")
	users, err := e.st.Users(ctx)
	if err != nil || len(users) != 1 {
		t.Fatal(users, err)
	}
	tid, _, err := e.st.CreateAPIToken(ctx, users[0].ID, "t", "admin", 30)
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	h := e.srv.IdempotentForTest(tid, func(w http.ResponseWriter, r *http.Request) {
		runs++
		if runs == 1 {
			panic("boom")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Location", "/api/v1/things/7")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("made"))
	})
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/things", strings.NewReader(`{"a":1}`))
		r.Header.Set("Idempotency-Key", "k-1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the panic was swallowed")
			}
		}()
		call()
	}()
	w := call()
	if w.Code != http.StatusCreated || runs != 2 {
		t.Fatalf("retry after a panic: %d, runs %d", w.Code, runs)
	}
	w = call()
	if runs != 2 || w.Code != http.StatusCreated || w.Body.String() != "made" || w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("not replayed: %d %q runs %d", w.Code, w.Body.String(), runs)
	}
	if w.Header().Get("Location") != "/api/v1/things/7" || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("replay headers: %v", w.Header())
	}
}
