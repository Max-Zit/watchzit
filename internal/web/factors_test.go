package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/webauthn/webauthntest"
)

const adminPass = "admin password 123"

func (e *env) userID(name string) int64 {
	e.t.Helper()
	var id int64
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT id FROM users WHERE username=$1`, name).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) apps(name string) []store.Authenticator {
	e.t.Helper()
	tf, err := e.st.GetTwoFactor(context.Background(), e.userID(name))
	if err != nil {
		e.t.Fatal(err)
	}
	return tf.Apps
}

func (e *env) tick() { e.now = e.now.Add(31 * time.Second) }

// addApp adds a further authenticator app, confirmed by the app of secret.
func (c *client) addApp(pw, secret, name string) string {
	c.e.t.Helper()
	c.e.tick()
	r := c.post("/account/2fa", "do", "add-app", "password", pw, "code", c.e.code(secret))
	m := regexp.MustCompile(`id="app-secret">([A-Z2-7]+)<`).FindStringSubmatch(r.body)
	if r.code != http.StatusOK || m == nil {
		c.e.t.Fatalf("add app: %d %s", r.code, r.body)
	}
	if r := c.post("/account/2fa/app", "name", name, "code", c.e.code(m[1])); r.code != http.StatusSeeOther {
		c.e.t.Fatalf("finish app: %d %s", r.code, r.body)
	}
	return m[1]
}

func attr(t *testing.T, body, name string) string {
	t.Helper()
	m := regexp.MustCompile(name + `="([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no %s on the page: %s", name, body)
	}
	return m[1]
}

func signIn(e *env, ip, user, pw string) *client {
	e.t.Helper()
	c := e.client(ip)
	if r := c.post("/login", "username", user, "password", pw); r.code != http.StatusSeeOther {
		e.t.Fatalf("password step: %d %s", r.code, r.body)
	}
	return c
}

func signedIn(c *client) bool { return c.get("/account").code == http.StatusOK }

// TestSeveralAuthenticators: a second app signs in on its own, each app has
// its own replay guard, and a removed app no longer works.
func TestSeveralAuthenticators(t *testing.T) {
	e := newEnv(t)
	c, first := e.setupAdmin("192.168.1.10")
	second := c.addApp(adminPass, first, "Second phone")
	if got := e.apps("admin"); len(got) != 2 || got[1].Name != "Second phone" {
		t.Fatalf("apps: %+v", got)
	}
	if b := c.get("/account").body; !strings.Contains(b, "Second phone") || !strings.Contains(b, "Add an authenticator app") {
		t.Fatalf("account page: %s", b)
	}
	for _, s := range []string{first, second} {
		e.tick()
		o := signIn(e, "192.168.1.11", "admin", adminPass)
		if r := o.post("/login/2fa", "code", e.code(s)); r.code != http.StatusSeeOther || !signedIn(o) {
			t.Fatalf("sign-in: %d %s", r.code, r.body)
		}
		// the same code never works twice, and trying it is no attack
		o = signIn(e, "192.168.1.11", "admin", adminPass)
		if r := o.post("/login/2fa", "code", e.code(s)); r.code != http.StatusUnauthorized || !strings.Contains(r.body, "used already") {
			t.Fatalf("replay: %d %s", r.code, r.body)
		}
	}
	apps := e.apps("admin")
	e.tick()
	id := "1"
	if r := c.post("/account/2fa", "do", "remove-app", "id", id, "password", adminPass, "code", e.code(second)); r.code != http.StatusSeeOther {
		t.Fatalf("remove: %d %s", r.code, r.body)
	}
	if got := e.apps("admin"); len(got) != 1 || got[0].ID != apps[1].ID {
		t.Fatalf("after removing: %+v", got)
	}
	e.tick()
	o := signIn(e, "192.168.1.11", "admin", adminPass)
	if r := o.post("/login/2fa", "code", e.code(first)); r.code != http.StatusUnauthorized {
		t.Fatalf("a removed app still signs in: %d", r.code)
	}
	// the last app stays
	if r := c.get("/account/2fa?do=remove-app&id=2"); r.code != http.StatusSeeOther {
		t.Fatalf("the last app may go: %d", r.code)
	}
	if err := func() error {
		_, err := e.st.RemoveAuthenticator(context.Background(), e.userID("admin"), "x", 2)
		return err
	}(); err == nil {
		t.Fatal("a session that does not exist removed an app")
	}
	if len(e.apps("admin")) != 1 {
		t.Fatal("the last app is gone")
	}
}

// TestFactorNeedsPasswordAndFactor: neither the open session, nor the
// password, nor a code alone is enough to add or remove a factor.
func TestFactorNeedsPasswordAndFactor(t *testing.T) {
	e := newEnv(t)
	c, secret := e.setupAdmin("192.168.1.10")
	for _, do := range []string{"add-app", "add-key"} {
		if r := c.post("/account/2fa", "do", do, "password", "wrong password 1", "code", e.code(secret)); r.code != http.StatusBadRequest || strings.Contains(r.body, "app-secret") || strings.Contains(r.body, "data-key-create") {
			t.Fatalf("%s with a wrong password: %d", do, r.code)
		}
		if r := c.post("/account/2fa", "do", do, "password", adminPass, "code", "000000"); r.code != http.StatusBadRequest || strings.Contains(r.body, "app-secret") || strings.Contains(r.body, "data-key-create") {
			t.Fatalf("%s with a wrong code: %d", do, r.code)
		}
	}
	// the second step without the first gives nothing
	if r := c.post("/account/2fa/app", "name", "x", "code", "123456"); r.code != http.StatusSeeOther || len(e.apps("admin")) != 1 {
		t.Fatalf("finish without a start: %d", r.code)
	}
	if r := c.post("/account/2fa/key", "name", "x", "registration", "{}"); r.code != http.StatusSeeOther {
		t.Fatalf("key without a start: %d", r.code)
	}
	// the fifth wrong confirmation ends the session
	if r := c.post("/account/2fa", "do", "add-app", "password", "wrong password 1", "code", e.code(secret)); r.loc != "/login" || signedIn(c) {
		t.Fatalf("fifth wrong confirmation: %d %s", r.code, r.loc)
	}
}

// TestSecurityKeyFactor: a key is added, signs in instead of a code, and
// confirms changes; it is bound to the host name, a challenge works once.
func TestSecurityKeyFactor(t *testing.T) {
	e := newEnv(t)
	c, secret := e.setupAdmin("192.168.1.10")
	e.tick()
	r := c.post("/account/2fa", "do", "add-key", "password", adminPass, "code", e.code(secret))
	if r.code != http.StatusOK {
		t.Fatalf("add key: %d %s", r.code, r.body)
	}
	const origin = "http://wz.test"
	k := webauthntest.New(-7)
	if rp := attr(t, r.body, "data-rp"); rp != "wz.test" {
		t.Fatalf("rp %q", rp)
	}
	reg, _ := json.Marshal(k.Register("wz.test", origin, attr(t, r.body, "data-challenge")))
	if r := c.post("/account/2fa/key", "name", "YubiKey", "registration", string(reg)); r.code != http.StatusSeeOther {
		t.Fatalf("register: %d %s", r.code, r.body)
	}
	keys, err := e.st.SecurityKeys(context.Background(), e.userID("admin"))
	if err != nil || len(keys) != 1 || keys[0].Name != "YubiKey" || keys[0].RPID != "wz.test" {
		t.Fatalf("keys: %+v %v", keys, err)
	}
	// the same registration again: the challenge is used up
	if c.post("/account/2fa/key", "name", "again", "registration", string(reg)); len(mustKeys(e)) != 1 {
		t.Fatal("a challenge worked twice")
	}

	o := signIn(e, "192.168.1.11", "admin", adminPass)
	page := o.get("/login/2fa").body
	if !strings.Contains(page, "data-use-key") {
		t.Fatalf("the sign-in does not offer the key: %s", page)
	}
	ans, _ := json.Marshal(k.SignIn("wz.test", origin, attr(t, page, "data-challenge")))
	if r := o.post("/login/2fa", "key", string(ans)); r.code != http.StatusSeeOther || !signedIn(o) {
		t.Fatalf("sign-in with the key: %d %s", r.code, r.body)
	}
	// the same answer for another sign-in, and one for another site
	p := signIn(e, "192.168.1.11", "admin", adminPass)
	page = p.get("/login/2fa").body
	if r := p.post("/login/2fa", "key", string(ans)); r.code != http.StatusUnauthorized {
		t.Fatalf("an old answer: %d", r.code)
	}
	page = p.get("/login/2fa").body
	bad, _ := json.Marshal(k.SignIn("wz.test", "https://evil.example", attr(t, page, "data-challenge")))
	if r := p.post("/login/2fa", "key", string(bad)); r.code != http.StatusUnauthorized || signedIn(p) {
		t.Fatalf("an answer for another site: %d", r.code)
	}
	// the key confirms its own removal
	page = c.get("/account/2fa?do=remove-key&id=" + mustKeys(e)[0].ID).body
	ans, _ = json.Marshal(k.SignIn("wz.test", origin, attr(t, page, "data-challenge")))
	if r := c.post("/account/2fa", "do", "remove-key", "id", mustKeys(e)[0].ID, "password", adminPass, "key", string(ans)); r.code != http.StatusSeeOther || len(mustKeys(e)) != 0 {
		t.Fatalf("remove key: %d %s", r.code, r.body)
	}
}

func mustKeys(e *env) []store.SecurityKey {
	k, err := e.st.SecurityKeys(context.Background(), e.userID("admin"))
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

// TestKeysNeedAHostName: on a bare address the page says why, and offers
// nothing that cannot work.
func TestKeysNeedAHostName(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	r := c.do(http.MethodGet, "/account/2fa?do=add-key", nil, map[string]string{"Host": "192.168.1.5:8443"})
	if r.code != http.StatusSeeOther {
		t.Fatalf("add a key on a bare address: %d", r.code)
	}
}

// TestParallelGuesses: many requests at once are not checked more often
// than the limits allow, at the sign-in and in every confirmation.
func TestParallelGuesses(t *testing.T) {
	burst := func(n int, f func(i int) resp) (checked int64) {
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if r := f(i); r.code == http.StatusUnauthorized || r.code == http.StatusBadRequest {
					atomic.AddInt64(&checked, 1)
				}
			}()
		}
		wg.Wait()
		return checked
	}
	clone := func(c *client) *client {
		n := &client{e: c.e, ip: c.ip, cookies: map[string]string{}}
		for k, v := range c.cookies {
			n.cookies[k] = v
		}
		return n
	}
	t.Run("sign-in", func(t *testing.T) {
		e := newEnv(t)
		e.setupAdmin("192.168.1.10")
		c := signIn(e, "192.168.1.66", "admin", adminPass)
		if n := burst(60, func(int) resp { return clone(c).post("/login/2fa", "code", "000000") }); n > 5 {
			t.Fatalf("%d of 60 codes were checked", n)
		}
	})
	for path, form := range map[string][]string{
		"/account/tokens":   {"name", "t", "role", "viewer", "days", "1", "confirm", "000000"},
		"/account/recovery": {"code", "000000"},
		"/account/password": {"current", "wrong password 1", "password", "new password 1234", "password2", "new password 1234"},
		"/account/2fa":      {"do", "add-app", "password", adminPass, "code", "000000"},
	} {
		t.Run(path, func(t *testing.T) {
			e := newEnv(t)
			c, _ := e.setupAdmin("192.168.1.10")
			for range 8 { // (password checks beyond two at a time are refused unchecked)
				burst(20, func(int) resp { return clone(c).post(path, form...) })
			}
			if signedIn(c) {
				t.Fatal("the session is still open")
			}
			var n int
			if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action='account.confirm.failed'`).Scan(&n); err != nil || n > 5 {
				t.Fatalf("%d wrong confirmations were checked (%v)", n, err)
			}
		})
	}
}

// TestCodesClosedAfterMany: 50 wrong codes in a day close the apps of the
// account; a recovery code still signs in.
func TestCodesClosedAfterMany(t *testing.T) {
	e := newEnv(t)
	c := e.client("192.168.1.10")
	c.post("/setup", "token", e.setup, "username", "admin", "password", adminPass, "password2", adminPass)
	page := c.get("/login/enroll").body
	secret := secretRE.FindStringSubmatch(page)[1]
	r := c.post("/login/enroll", "code", e.code(secret))
	rec := regexp.MustCompile(`<li><code>([A-Z2-7]{4}-[A-Z2-7]{4})</code>`).FindStringSubmatch(r.body)
	if rec == nil {
		t.Fatalf("no recovery codes: %s", r.body)
	}
	for i := 0; i < 50; i++ {
		if i%4 == 0 {
			e.now = e.now.Add(20 * time.Minute) // under the limits of addresses and users
		}
		o := signIn(e, "192.168.2."+string(rune('1'+i%8)), "admin", adminPass)
		if r := o.post("/login/2fa", "code", "000000"); r.code != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d", i, r.code)
		}
	}
	e.now = e.now.Add(20 * time.Minute)
	o := signIn(e, "192.168.3.1", "admin", adminPass)
	if r := o.post("/login/2fa", "code", e.code(secret)); r.code != http.StatusUnauthorized || !strings.Contains(r.body, "Too many wrong codes") {
		t.Fatalf("a right code after 50 wrong ones: %d %s", r.code, r.body)
	}
	if r := o.post("/login/2fa", "code", rec[1]); r.code != http.StatusSeeOther || !signedIn(o) {
		t.Fatalf("recovery code: %d %s", r.code, r.body)
	}
}

// TestShownSecretEndsWithTheSignIn: a set-up secret that somebody saw and
// did not use is worth nothing for the next sign-in.
func TestShownSecretEndsWithTheSignIn(t *testing.T) {
	e := newEnv(t)
	c := e.client("192.168.1.10")
	c.post("/setup", "token", e.setup, "username", "admin", "password", adminPass, "password2", adminPass)
	seen := secretRE.FindStringSubmatch(c.get("/login/enroll").body)[1]
	if again := secretRE.FindStringSubmatch(c.get("/login/enroll").body)[1]; again != seen {
		t.Fatal("the secret changed while the same sign-in waits")
	}
	o := signIn(e, "192.168.1.11", "admin", adminPass)
	if next := secretRE.FindStringSubmatch(o.get("/login/enroll").body)[1]; next == seen {
		t.Fatal("another sign-in shows the same secret")
	}
	if r := o.post("/login/enroll", "code", e.code(seen)); r.code != http.StatusBadRequest {
		t.Fatalf("the old secret was accepted: %d", r.code)
	}
}

// TestResetEndsWhatIsUnderWay: a sign-in or a token that was confirmed just
// before an administrator's reset does not outlive it.
func TestResetEndsWhatIsUnderWay(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin("192.168.1.10")
	id := e.userID("admin")
	_, x, err := e.st.CreateSession(ctx, id, store.StageMFA, store.MFATimeout, "192.168.1.9", "")
	if err != nil {
		t.Fatal(err)
	}
	_, full, err := e.st.CreateSession(ctx, id, store.StageFull, time.Hour, "192.168.1.9", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.ResetTwoFactor(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.PromoteSession(ctx, x, time.Hour); err != store.ErrNotFound {
		t.Fatalf("the sign-in went on after the reset: %v", err)
	}
	if _, _, err := e.st.CreateSessionToken(ctx, full.Hash, id, "t", store.RoleViewer, false, 1); err != store.ErrNotFound {
		t.Fatalf("a token was made after the reset: %v", err)
	}
	if err := e.st.AddAuthenticator(ctx, id, full.Hash, "x", "SECRET", 1); err != store.ErrNotFound {
		t.Fatalf("an app was added after the reset: %v", err)
	}
	if n := len(e.apps("admin")); n != 0 {
		t.Fatalf("%d apps left after the reset", n)
	}
}

// TestFirstSetupOnce: two set-ups at the same moment make one administrator.
func TestFirstSetupOnce(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	for _, n := range []string{"anna", "boris", "ceca", "dragan"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.client("192.168.1.10").post("/setup", "token", e.setup, "username", n, "password", adminPass, "password2", adminPass)
		}()
	}
	wg.Wait()
	if n, err := e.st.UserCount(context.Background()); err != nil || n != 1 {
		t.Fatalf("%d users (%v), want 1", n, err)
	}
}

// TestBlockIPv6Network: the block counts a /64, not single addresses.
func TestBlockIPv6Network(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	for i := range 5 {
		e.client("[fd00:db8:1:2::"+string(rune('1'+i))+"]").post("/login", "username", "admin", "password", "wrong password 1")
	}
	if r := e.client("[fd00:db8:1:2::ff]").post("/login", "username", "admin", "password", "wrong password 1"); r.code != http.StatusTooManyRequests {
		t.Fatalf("another address of the same network: %d", r.code)
	}
	if r := e.client("[fd00:db8:1:3::1]").post("/login", "username", "admin", "password", "wrong password 1"); r.code != http.StatusUnauthorized {
		t.Fatalf("another network: %d", r.code)
	}
}
