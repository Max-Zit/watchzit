package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

// apiFrom calls the REST API from an address with extra headers.
func (e *env) apiFrom(ip, token, method, path, body string, hdr map[string]string) resp {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, "http://wz.test"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, "http://wz.test"+path, nil)
	}
	r.RemoteAddr = ip + ":40000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return resp{code: w.Code, body: w.Body.String(), hdr: w.Header()}
}

// newUserClient adds a user and signs it in from ip (with its own
// authenticator); it returns the browser and the authenticator secret.
func newUserClient(t *testing.T, e *env, admin *client, name, role, ip string) (*client, string) {
	t.Helper()
	admin.post("/users", "username", name, "password", name+" password 1", "role", role)
	c := e.client(ip)
	c.post("/login", "username", name, "password", name+" password 1")
	sec := e.enroll(c)
	if r := c.post("/account/password", "current", name+" password 1", "password", name+" new pass 12", "password2", name+" new pass 12"); r.code != http.StatusSeeOther {
		t.Fatalf("password change of %s: %d", name, r.code)
	}
	return c, sec
}

// makeToken creates a token on the account page, confirmed with a fresh
// authenticator code.
func (e *env) makeToken(c *client, secret, name, role, days string) (string, resp) {
	r := c.post("/account/tokens", "name", name, "role", role, "days", days, "confirm", e.code(secret))
	e.now = e.now.Add(31 * time.Second) // the next code is a new one
	return apiTokenRE.FindString(r.body), r
}

// directoryClient is a signed-in browser of a directory or single sign-on
// account (its session made directly: no directory in the tests).
func directoryClient(t *testing.T, e *env, source, name, role, ip string) (*client, int64) {
	t.Helper()
	ctx := context.Background()
	u, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: source, Username: name, Role: role})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, ip, "test")
	if err != nil {
		t.Fatal(err)
	}
	c := e.client(ip)
	c.cookies["wzsession"] = tok
	return c, u.ID
}

// TestAPITokenStepUp: a token needs a current authenticator code; a wrong
// or replayed code is refused and counted, and five wrong answers end the
// session. Local accounts without the second factor confirm with their
// password.
func TestAPITokenStepUp(t *testing.T) {
	e := newEnv(t)
	c, secret := e.setupAdmin("192.168.1.10")
	if r := c.get("/account"); !strings.Contains(r.body, `name="confirm"`) || !strings.Contains(r.body, `autocomplete="one-time-code"`) {
		t.Fatal("no code field for a new token")
	}
	for _, confirm := range []string{"", "000000"} {
		r := c.post("/account/tokens", "name", "A", "role", "admin", "days", "30", "confirm", confirm)
		if r.code != http.StatusBadRequest || apiTokenRE.MatchString(r.body) || !strings.Contains(r.body, "The code is wrong or was already used.") {
			t.Fatalf("token without a right code: %d", r.code)
		}
	}
	code := e.code(secret)
	r := c.post("/account/tokens", "name", "A", "role", "admin", "days", "30", "confirm", code)
	if r.code != http.StatusOK || !apiTokenRE.MatchString(r.body) {
		t.Fatalf("token with the code: %d", r.code)
	}
	// the same code a second time: refused (no replay)
	if r := c.post("/account/tokens", "name", "B", "role", "admin", "days", "30", "confirm", code); r.code != http.StatusBadRequest || apiTokenRE.MatchString(r.body) {
		t.Fatalf("replayed code: %d", r.code)
	}
	if a := c.get("/audit?q=api.token").body; !strings.Contains(a, "created with role admin") {
		t.Fatal("token creation not audited")
	}
	if a := c.get("/audit?q=account.confirm").body; strings.Count(a, "wrong confirmation for API token") != 3 {
		t.Fatal("wrong confirmations not audited")
	}
	// a bad name is refused before the code is used up
	e.now = e.now.Add(31 * time.Second)
	code = e.code(secret)
	if r := c.post("/account/tokens", "name", "", "role", "admin", "days", "30", "confirm", code); r.code != http.StatusBadRequest {
		t.Fatalf("empty name: %d", r.code)
	}
	if _, r := e.makeToken(c, secret, "C", "admin", "30"); r.code != http.StatusOK {
		t.Fatalf("code after a refused name: %d", r.code)
	}

	// five wrong answers in one session end it (here before the address
	// block, which is set higher)
	c.post("/settings/security", "session_hours", "12", "idle_minutes", "60", "max_attempts", "50", "window_minutes", "15", "block_minutes", "30")
	e.now = e.now.Add(31 * time.Second)
	g := e.client("192.168.1.11")
	g.post("/login", "username", "admin", "password", "admin password 123")
	if r := g.post("/login/2fa", "code", e.code(secret)); r.code != http.StatusSeeOther {
		t.Fatalf("second session: %d", r.code)
	}
	for i := 1; i <= 5; i++ {
		r := g.post("/account/tokens", "name", "G", "role", "viewer", "days", "1", "confirm", "111111")
		if i < 5 && r.code != http.StatusBadRequest {
			t.Fatalf("wrong answer %d: %d", i, r.code)
		}
		if i == 5 && (r.code != http.StatusSeeOther || r.loc != "/login") {
			t.Fatalf("session not ended after 5 wrong answers: %d %s", r.code, r.loc)
		}
	}
	if r := g.get("/account"); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login") {
		t.Fatalf("session still open: %d", r.code)
	}

	// a local account without the second factor (development server):
	// its password
	e.srv.DevNo2FA = true
	c.post("/users", "username", "dev", "password", "dev password 123", "role", "operator")
	d := e.client("192.168.1.12")
	d.post("/login", "username", "dev", "password", "dev password 123")
	d.post("/account/password", "current", "dev password 123", "password", "dev new password 1", "password2", "dev new password 1")
	if r := d.get("/account"); !strings.Contains(r.body, `autocomplete="current-password"`) {
		t.Fatal("no password field for a new token")
	}
	if r := d.post("/account/tokens", "name", "D", "role", "operator", "days", "1", "confirm", "not the password"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "The password is wrong.") {
		t.Fatalf("wrong password: %d", r.code)
	}
	if r := d.post("/account/tokens", "name", "D", "role", "operator", "days", "1", "confirm", "dev new password 1"); r.code != http.StatusOK || !apiTokenRE.MatchString(r.body) {
		t.Fatalf("password confirmation: %d", r.code)
	}
}

// TestAPITokenDirectoryAccounts: directory accounts confirm with their
// directory password (a directory that cannot be reached is not counted);
// single sign-on accounts with a sign-in of the last minutes; their tokens
// last at most 90 days.
func TestAPITokenDirectoryAccounts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin("192.168.1.10")

	l, _ := directoryClient(t, e, store.SourceLDAP, "lena", store.RoleOperator, "192.168.1.40")
	if r := l.get("/account"); !strings.Contains(r.body, "Your directory password") || !strings.Contains(r.body, `max="90"`) {
		t.Fatal("no directory password field or no 90-day limit")
	}
	for range 7 {
		if r := l.post("/account/tokens", "name", "L", "role", "operator", "days", "30", "confirm", "secret"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "cannot be reached") {
			t.Fatalf("directory down: %d", r.code)
		}
	}
	if r := l.get("/account"); r.code != http.StatusOK {
		t.Fatalf("an unreachable directory counted as wrong answers: %d", r.code)
	}

	s, sid := directoryClient(t, e, store.SourceSSO, "sam", store.RoleOperator, "192.168.1.41")
	if r := s.post("/account/tokens", "name", "S", "role", "operator", "days", "0"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "90 days") {
		t.Fatalf("SSO token without an end: %d", r.code)
	}
	if r := s.post("/account/tokens", "name", "S", "role", "operator", "days", "91"); r.code != http.StatusBadRequest {
		t.Fatalf("SSO token for 91 days: %d", r.code)
	}
	if r := s.post("/account/tokens", "name", "S", "role", "operator", "days", "90"); r.code != http.StatusOK || !apiTokenRE.MatchString(r.body) {
		t.Fatalf("fresh single sign-on: %d %s", r.code, r.body)
	}
	e.now = e.now.Add(11 * time.Minute)
	for range 6 {
		if r := s.post("/account/tokens", "name", "S2", "role", "operator", "days", "30"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "new single sign-on") {
			t.Fatalf("old single sign-on: %d", r.code)
		}
	}
	if r := s.get("/account"); r.code != http.StatusOK || !strings.Contains(r.body, `href="/login/sso?next=%2Faccount%23api"`) {
		t.Fatalf("no way to sign in again: %d", r.code)
	}
	ts, _ := e.st.APITokens(ctx, sid)
	if len(ts) != 1 || ts[0].ExpiresAt == nil || ts[0].ExpiresAt.Sub(e.now) > 90*24*time.Hour {
		t.Fatalf("SSO tokens: %+v", ts)
	}
	// local accounts keep tokens without an end
	if _, _, err := e.st.CreateAPIToken(ctx, userID(t, e, "admin"), "forever", "admin", 0); err != nil {
		t.Fatalf("local token without an end: %v", err)
	}
	if _, _, err := e.st.CreateAPIToken(ctx, sid, "x", "operator", 3650); err == nil {
		t.Fatal("a directory token for 10 years")
	}
}

// TestAPITokenRole: a token has its own role, at most its user's, and acts
// with the lower of its role and the user's current role.
func TestAPITokenRole(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, asec := e.setupAdmin("192.168.1.10")
	admin.post("/devices/new", "name", "core", "address", "10.0.0.1")
	op, osec := newUserClient(t, e, admin, "op", "operator", "192.168.1.31")
	opID := userID(t, e, "op")
	if r := op.get("/account"); strings.Contains(r.body, `<option value="admin"`) || !strings.Contains(r.body, `<option value="operator"`) {
		t.Fatal("the role choice is not limited to the user's role")
	}
	if tok, r := e.makeToken(op, osec, "Up", "admin", "30"); tok != "" || r.code != http.StatusBadRequest {
		t.Fatalf("token above the user's role: %d", r.code)
	}
	if _, _, err := e.st.CreateAPIToken(ctx, opID, "x", "admin", 30); err == nil {
		t.Fatal("the store made a token above the user's role")
	}
	write, _ := e.makeToken(op, osec, "Write", "operator", "30")
	read, _ := e.makeToken(op, osec, "Read", "viewer", "30")
	if write == "" || read == "" {
		t.Fatal("tokens not made")
	}
	if r := op.get("/account"); !strings.Contains(r.body, "<td class=\"small\">Viewer</td>") || !strings.Contains(r.body, "<td class=\"small\">Operator</td>") {
		t.Fatal("the token list does not show the roles")
	}
	end := e.now.Add(2 * time.Hour).Format(time.RFC3339)
	body := `{"name":"MW","ends_at":"` + end + `","device_ids":[1]}`
	if r := e.api(read, "POST", "/api/v1/maintenance", body); r.code != http.StatusForbidden {
		t.Fatalf("viewer token wrote: %d", r.code)
	}
	if r := e.api(read, "GET", "/api/v1/maintenance", ""); r.code != http.StatusOK {
		t.Fatalf("viewer token read: %d", r.code)
	}
	if r := e.api(write, "POST", "/api/v1/maintenance", body); r.code != http.StatusCreated {
		t.Fatalf("operator token: %d %s", r.code, r.body)
	}
	// an admin's viewer token only reads
	av, _ := e.makeToken(admin, asec, "AdminRead", "viewer", "30")
	if r := e.api(av, "POST", "/api/v1/maintenance", body); r.code != http.StatusForbidden {
		t.Fatalf("admin's viewer token wrote: %d", r.code)
	}
	// the user becomes a viewer: the operator token only reads now
	admin.post("/users/"+itoa64(opID), "display_name", "", "role", "viewer")
	if r := e.api(write, "POST", "/api/v1/maintenance", body); r.code != http.StatusForbidden {
		t.Fatalf("token kept the old role: %d", r.code)
	}
	// and back: the token gets at most its own role, never more
	admin.post("/users/"+itoa64(opID), "display_name", "", "role", "admin")
	if r := e.api(write, "POST", "/api/v1/maintenance", body); r.code != http.StatusCreated {
		t.Fatalf("operator token after the upgrade: %d", r.code)
	}
	if r := e.api(read, "POST", "/api/v1/maintenance", body); r.code != http.StatusForbidden {
		t.Fatalf("viewer token grew with its user: %d", r.code)
	}
	if store.EffectiveRole("admin", "operator") != "operator" || store.EffectiveRole("viewer", "admin") != "viewer" || store.EffectiveRole("bogus", "admin") != "viewer" {
		t.Fatal("EffectiveRole")
	}
}

// TestTrustedAPIClients: a trusted address is never blocked for wrong API
// tokens but is limited per minute; its browser sign-ins stay protected;
// other addresses are blocked as before. Every 401 says why.
func TestTrustedAPIClients(t *testing.T) {
	e := newEnv(t)
	c, secret := e.setupAdmin("192.168.1.10")
	tok, _ := e.makeToken(c, secret, "Central", "viewer", "30")
	short, _ := e.makeToken(c, secret, "Short", "viewer", "1")

	for _, bad := range []string{"192.168.1.0/24", "2001:db8::/64", "not-an-address", "0.0.0.0"} {
		c.post("/settings/security/trusted-api", "addresses", bad)
		if r := c.get("/settings/security"); !strings.Contains(r.body, "is not a single address") {
			t.Fatalf("%s accepted", bad)
		}
	}
	if r := c.post("/settings/security/trusted-api", "addresses", "192.168.1.77/32\n2001:db8::5/128, 192.168.1.77"); r.code != http.StatusSeeOther {
		t.Fatalf("save: %d", r.code)
	}
	if r := c.get("/settings/security"); !strings.Contains(r.body, "192.168.1.77\n2001:db8::5\n") {
		t.Fatal("trusted clients not shown")
	}
	if a := c.get("/audit?q=settings.trusted_api").body; !strings.Contains(a, "trusted API clients: 192.168.1.77, 2001:db8::5") {
		t.Fatal("change not audited")
	}

	const trusted, other = "192.168.1.77", "192.168.1.78"
	for i := range 29 {
		r := e.apiFrom(trusted, "wzat_wrong"+strconv.Itoa(i), "GET", "/api/v1/status", "", nil)
		if r.code != http.StatusUnauthorized || r.hdr.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatalf("bad token %d from a trusted address: %d %q", i, r.code, r.hdr.Get("WWW-Authenticate"))
		}
	}
	if r := e.apiFrom(trusted, tok, "GET", "/api/v1/status", "", nil); r.code != http.StatusOK {
		t.Fatalf("trusted address blocked: %d", r.code)
	}
	e.apiFrom(trusted, "wzat_wrong", "GET", "/api/v1/status", "", nil) // the 30th
	r := e.apiFrom(trusted, tok, "GET", "/api/v1/status", "", nil)
	if r.code != http.StatusTooManyRequests || r.hdr.Get("Retry-After") == "" {
		t.Fatalf("no limit after 30 failures in a minute: %d", r.code)
	}
	e.now = e.now.Add(61 * time.Second)
	if r := e.apiFrom(trusted, tok, "GET", "/api/v1/status", "", nil); r.code != http.StatusOK {
		t.Fatalf("limit after a minute: %d", r.code)
	}
	// the browser sign-in from the trusted address is still guarded
	w := e.client(trusted)
	for range 5 {
		w.post("/login", "username", "admin", "password", "wrong password 1")
	}
	if r := w.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusTooManyRequests {
		t.Fatalf("browser sign-in from a trusted address not blocked: %d", r.code)
	}
	// its API still works
	if r := e.apiFrom(trusted, tok, "GET", "/api/v1/status", "", nil); r.code != http.StatusOK {
		t.Fatalf("API of a trusted address blocked by its browser sign-ins: %d", r.code)
	}
	// other addresses: blocked after the failed attempts, with the header
	for range 5 {
		if r := e.apiFrom(other, "wzat_wrong", "GET", "/api/v1/status", "", nil); r.hdr.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatal("no WWW-Authenticate for other addresses")
		}
	}
	if r := e.apiFrom(other, tok, "GET", "/api/v1/status", "", nil); r.code != http.StatusTooManyRequests {
		t.Fatalf("untrusted address not blocked: %d", r.code)
	}
	// once the list is cleared, the block of its browser sign-ins applies
	// to the address's API requests too
	c.post("/settings/security/trusted-api", "addresses", "")
	if r := e.apiFrom(trusted, tok, "GET", "/api/v1/status", "", nil); r.code != http.StatusTooManyRequests {
		t.Fatalf("address still trusted after the list was cleared: %d", r.code)
	}
	// an expired token says so; a request without a token is told to send one
	e.now = e.now.Add(48 * time.Hour)
	if r := e.apiFrom("192.168.1.79", short, "GET", "/api/v1/status", "", nil); r.code != http.StatusUnauthorized || r.hdr.Get("WWW-Authenticate") != `Bearer error="expired_token"` {
		t.Fatalf("expired token: %d %q", r.code, r.hdr.Get("WWW-Authenticate"))
	}
	if r := e.apiFrom("192.168.1.79", "", "GET", "/api/v1/status", "", nil); r.code != http.StatusUnauthorized || r.hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("no token: %d %q", r.code, r.hdr.Get("WWW-Authenticate"))
	}
}

var idRE = regexp.MustCompile(`"id":(\d+)`)

// TestAPIIdempotency: a retry with the same Idempotency-Key gets the same
// answer and changes nothing; another request with the key is refused; a
// running window can be ended over the API, again and again.
func TestAPIIdempotency(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, secret := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "core", "address", "10.0.0.1")
	tok, _ := e.makeToken(c, secret, "A", "operator", "30")
	tok2, _ := e.makeToken(c, secret, "B", "operator", "30")
	end := e.now.Add(2 * time.Hour).Format(time.RFC3339)
	body := `{"name":"Patch night","ends_at":"` + end + `","device_ids":[1]}`
	key := map[string]string{"Idempotency-Key": "fz-0001"}

	r1 := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", body, key)
	r2 := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", body, key)
	if r1.code != http.StatusCreated || r2.code != http.StatusCreated || r1.body != r2.body || r2.hdr.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("retry: %d %s / %d %s", r1.code, r1.body, r2.code, r2.body)
	}
	if ms, _ := e.st.Maintenances(ctx, e.now); len(ms) != 1 {
		t.Fatalf("%d windows after a retry", len(ms))
	}
	if r := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", strings.Replace(body, "Patch", "Other", 1), key); r.code != http.StatusUnprocessableEntity {
		t.Fatalf("key with another body: %d", r.code)
	}
	if r := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", body, map[string]string{"Idempotency-Key": strings.Repeat("k", 201)}); r.code != http.StatusBadRequest {
		t.Fatalf("long key: %d", r.code)
	}
	if r := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", body, map[string]string{"Idempotency-Key": strings.Repeat("k", 200)}); r.code != http.StatusCreated {
		t.Fatalf("200-character key: %d", r.code)
	}
	// keys belong to a token
	if r := e.apiFrom("192.168.1.77", tok2, "POST", "/api/v1/maintenance", body, key); r.code != http.StatusCreated || r.body == r1.body {
		t.Fatalf("another token's key: %d %s", r.code, r.body)
	}
	// without a key every request is new
	e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", body, nil)
	if ms, _ := e.st.Maintenances(ctx, e.now); len(ms) != 4 {
		t.Fatalf("%d windows", len(ms))
	}

	// ending a running window now; ending it again gives the same answer
	id := idRE.FindStringSubmatch(r1.body)[1]
	e.now = e.now.Add(10 * time.Minute)
	e1 := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance/"+id+"/end", "", nil)
	var m struct {
		EndsAt time.Time `json:"ends_at"`
	}
	if e1.code != http.StatusOK || json.Unmarshal([]byte(e1.body), &m) != nil || !m.EndsAt.Equal(e.now) {
		t.Fatalf("end: %d %s", e1.code, e1.body)
	}
	e.now = e.now.Add(time.Minute)
	if e2 := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance/"+id+"/end", "", nil); e2.code != http.StatusOK || e2.body != e1.body {
		t.Fatalf("second end: %d %s", e2.code, e2.body)
	}
	if e3 := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance/"+id+"/end", "", map[string]string{"Idempotency-Key": "end-1"}); e3.code != http.StatusOK || e3.body != e1.body {
		t.Fatalf("end with a key: %d %s", e3.code, e3.body)
	}
	if a := c.get("/audit?q=maintenance.end").body; strings.Count(a, "Patch night") != 1 {
		t.Fatal("end not audited once")
	}
	planned := `{"name":"Later","starts_at":"` + e.now.Add(time.Hour).Format(time.RFC3339) + `","ends_at":"` + e.now.Add(2*time.Hour).Format(time.RFC3339) + `","device_ids":[1]}`
	pid := idRE.FindStringSubmatch(e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", planned, nil).body)[1]
	if r := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance/"+pid+"/end", "", nil); r.code != http.StatusConflict {
		t.Fatalf("planned window ended: %d", r.code)
	}
	if r := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance/999/end", "", nil); r.code != http.StatusNotFound {
		t.Fatalf("unknown window: %d", r.code)
	}

	// answers are kept 24 hours
	e.now = e.now.Add(25 * time.Hour)
	if err := e.st.PurgeIdempotency(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM api_idempotency`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("old answers left: %d %v", n, err)
	}
	later := `{"name":"Next","ends_at":"` + e.now.Add(time.Hour).Format(time.RFC3339) + `","device_ids":[1]}`
	if r := e.apiFrom("192.168.1.77", tok, "POST", "/api/v1/maintenance", later, key); r.code != http.StatusCreated {
		t.Fatalf("key after 24 hours: %d %s", r.code, r.body)
	}
}

// TestAccountChangesEndTokens: resetting the second factor or disabling a
// user deletes the user's API tokens; an administrator sees a user's tokens
// and revokes them.
func TestAccountChangesEndTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	op, osec := newUserClient(t, e, admin, "op", "operator", "192.168.1.31")
	id := userID(t, e, "op")
	tok, _ := e.makeToken(op, osec, "Nightly script", "operator", "30")
	page := admin.get("/users/" + itoa64(id))
	if !strings.Contains(page.body, "Nightly script") || !strings.Contains(page.body, "/tokens/1/delete") {
		t.Fatal("the administrator does not see the user's tokens")
	}
	if r := admin.post("/users/" + itoa64(id) + "/tokens/1/delete"); r.code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", r.code)
	}
	if r := e.api(tok, "GET", "/api/v1/status", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("revoked token works: %d", r.code)
	}
	if a := admin.get("/audit?q=api.token.revoke").body; !strings.Contains(a, "Nightly script") {
		t.Fatal("revoke not audited")
	}
	if r := admin.post("/users/" + itoa64(id) + "/tokens/1/delete"); r.code != http.StatusNotFound {
		t.Fatalf("revoking twice: %d", r.code)
	}
	if !strings.Contains(admin.get("/users/"+itoa64(id)).body, "This user has no API tokens.") {
		t.Fatal("empty token list")
	}
	// an operator cannot revoke other users' tokens
	_, atok, _ := e.st.CreateAPIToken(ctx, userID(t, e, "admin"), "admin's", "admin", 30)
	if r := op.post("/users/1/tokens/2/delete"); r.code != http.StatusForbidden {
		t.Fatalf("operator revoked: %d", r.code)
	}
	if r := e.api(atok, "GET", "/api/v1/status", ""); r.code != http.StatusOK {
		t.Fatalf("admin token: %d", r.code)
	}

	// two-factor reset
	_, t1, _ := e.st.CreateAPIToken(ctx, id, "one", "operator", 30)
	if r := admin.post("/users/" + itoa64(id) + "/reset-2fa"); r.code != http.StatusSeeOther {
		t.Fatalf("reset: %d", r.code)
	}
	if r := e.api(t1, "GET", "/api/v1/status", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("token after the 2FA reset: %d", r.code)
	}
	// disabling, and enabling again: the tokens stay gone
	_, t2, _ := e.st.CreateAPIToken(ctx, id, "two", "operator", 30)
	admin.post("/users/"+itoa64(id), "display_name", "", "role", "operator", "disabled", "1")
	admin.post("/users/"+itoa64(id), "display_name", "", "role", "operator")
	if r := e.api(t2, "GET", "/api/v1/status", ""); r.code != http.StatusUnauthorized {
		t.Fatalf("token after disabling: %d", r.code)
	}
	if ts, _ := e.st.APITokens(ctx, id); len(ts) != 0 {
		t.Fatalf("tokens left: %d", len(ts))
	}
}

// TestTokenRoleMigration: tokens made before 1.11 get the role their user
// has when the database is updated.
func TestTokenRoleMigration(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	files, _ := filepath.Glob(filepath.Join("..", "store", "migrations", "*.sql"))
	sort.Strings(files)
	if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		v, _ := strconv.Atoi(strings.SplitN(filepath.Base(f), "_", 2)[0])
		if v > 46 {
			break
		}
		b, err := os.ReadFile(f) // #nosec G304 -- the repository's own migrations
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, v); err != nil {
			t.Fatal(err)
		}
	}
	for i, role := range []string{"admin", "operator", "viewer"} {
		var uid int64
		if err := conn.QueryRow(ctx, `INSERT INTO users(username, password_hash, role) VALUES($1,'!',$2) RETURNING id`, "u"+strconv.Itoa(i), role).Scan(&uid); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO api_tokens(user_id, name, token_hash) VALUES($1,$2,$3)`, uid, role, "h"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.Pool().Query(ctx, `SELECT t.name, t.role FROM api_tokens t`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name, role string
		if err := rows.Scan(&name, &role); err != nil {
			t.Fatal(err)
		}
		if name != role {
			t.Errorf("token of a %s user got role %s", name, role)
		}
		n++
	}
	if n != 3 {
		t.Fatalf("%d tokens", n)
	}
}

// TestDirectoryTokenExpiryMigration: API tokens that directory (LDAP, SSO)
// users made before 1.11 expire within 90 days of the update; an earlier
// expiry stays, and tokens of local users are left alone.
func TestDirectoryTokenExpiryMigration(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	files, _ := filepath.Glob(filepath.Join("..", "store", "migrations", "*.sql"))
	sort.Strings(files)
	if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		v, _ := strconv.Atoi(strings.SplitN(filepath.Base(f), "_", 2)[0])
		if v > 48 {
			break
		}
		b, err := os.ReadFile(f) // #nosec G304 -- the repository's own migrations
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, v); err != nil {
			t.Fatal(err)
		}
	}
	tokens := []struct {
		name, source string
		expires      *time.Time
	}{
		{"local-never", "local", nil},
		{"ldap-never", "ldap", nil},
		{"sso-year", "sso", ptrTime(time.Now().Add(365 * 24 * time.Hour))},
		{"ldap-week", "ldap", ptrTime(time.Now().Add(7 * 24 * time.Hour))},
	}
	for i, tk := range tokens {
		var uid int64
		if err := conn.QueryRow(ctx, `INSERT INTO users(username, password_hash, role, source) VALUES($1,'!','operator',$2) RETURNING id`, "u"+strconv.Itoa(i), tk.source).Scan(&uid); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO api_tokens(user_id, name, token_hash, expires_at) VALUES($1,$2,$3,$4)`, uid, tk.name, "h"+strconv.Itoa(i), tk.expires); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	limit := time.Now().Add(90*24*time.Hour + time.Minute)
	for _, tk := range tokens {
		var exp *time.Time
		if err := st.Pool().QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE name = $1`, tk.name).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		switch tk.name {
		case "local-never":
			if exp != nil {
				t.Errorf("local token got an expiry: %v", exp)
			}
		case "ldap-week":
			if exp == nil || exp.Sub(*tk.expires).Abs() > time.Second {
				t.Errorf("earlier expiry changed: %v", exp)
			}
		default:
			if exp == nil || exp.After(limit) || exp.Before(limit.Add(-2*time.Hour)) { // (90 days can hold a change to summer time)
				t.Errorf("%s: expiry %v, want about 90 days", tk.name, exp)
			}
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }
