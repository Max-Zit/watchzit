package web_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/store"
)

// killRead waits until a query on the settings table hangs on the lock,
// ends its connection (as a database restart or failover does) and frees
// the table. With all it ends every such query until run returns.
func killRead(t *testing.T, e *env, all bool, run func()) {
	t.Helper()
	ctx := context.Background()
	var cs [2]*pgx.Conn
	for i := range cs {
		c, err := pgx.ConnectConfig(ctx, e.st.Pool().Config().ConnConfig.Copy())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		cs[i] = c
	}
	tx, err := cs[0].Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE settings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { run(); close(done) }()
	hit := false
	kill := func() {
		var n int
		_ = cs[1].QueryRow(ctx, `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%FROM settings%'`).Scan(&n)
		hit = hit || n > 0
		time.Sleep(10 * time.Millisecond)
	}
	if all {
		for running := true; running; {
			select {
			case <-done:
				running = false
			default:
				kill()
			}
		}
	}
	for i := 0; i < 400 && !hit; i++ {
		kill()
	}
	_ = tx.Rollback(ctx)
	<-done
	if !hit {
		t.Fatal("no settings were read")
	}
}

func setting(e *env, k string) (s string) {
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT value::text FROM settings WHERE key=$1`, k).Scan(&s)
	return s
}

// TestFailedReadIsNotDefaults: when the database fails while a job or a
// form reads its settings, nothing is written with default values: no
// unencrypted console backup, no lost password.
func TestFailedReadIsNotDefaults(t *testing.T) {
	t.Run("console backup", func(t *testing.T) {
		e := newEnv(t)
		e.srv.DataDir = t.TempDir()
		_ = os.MkdirAll(filepath.Join(e.srv.DataDir, "tls"), 0o700)
		admin, _ := e.setupAdmin("192.168.1.10")
		admin.post("/settings/console-backup", "enabled", "1", "hour", "4", "keep", "30", "passphrase", "a long backup passphrase", "passphrase2", "a long backup passphrase")
		killRead(t, e, false, func() { e.srv.RunBackupNow(context.Background()) })
		if got := e.srv.LocalBackupsEncrypted(); len(got) != 0 {
			t.Fatalf("a backup was written without its settings: encrypted %v", got)
		}
		b := e.srv.ConsoleBackupSettingsForTest(context.Background())
		if b.LastOK || b.LastError == "" || b.Keep != 30 || b.Hour != 4 || b.Passphrase == "" {
			t.Fatalf("after the failed run: %+v", b)
		}
		e.now = e.now.Add(time.Hour)
		e.srv.RunBackupNow(context.Background())
		if got := e.srv.LocalBackupsEncrypted(); len(got) != 1 || !got[0] {
			t.Fatalf("the next backup: %v", got)
		}
	})
	t.Run("configuration backups", func(t *testing.T) {
		e := newEnv(t)
		const saved = `{"hour": 0, "keep": 500}`
		if _, err := e.st.Pool().Exec(context.Background(), `INSERT INTO settings(key, value) VALUES('config_backup', $1)`, saved); err != nil {
			t.Fatal(err)
		}
		killRead(t, e, true, func() { e.srv.NightlyBackups(context.Background()) })
		if got := setting(e, "config_backup"); got != saved {
			t.Fatalf("the nightly run wrote %s", got)
		}
	})
	t.Run("forms", func(t *testing.T) {
		e := newEnv(t)
		admin, _ := e.setupAdmin("192.168.1.10")
		admin.post("/settings/sso", "protocol", "oidc", "issuer", "https://id.example.com", "client_id", "watchzit", "client_secret", "s3cret", "default_role", "viewer")
		before := setting(e, "sso")
		if !strings.Contains(before, "client_secret") {
			t.Fatalf("not saved: %s", before)
		}
		var r resp
		killRead(t, e, true, func() {
			r = admin.post("/settings/sso", "protocol", "oidc", "issuer", "https://id.example.com", "client_id", "other", "default_role", "viewer")
		})
		if r.code != http.StatusInternalServerError || setting(e, "sso") != before {
			t.Fatalf("saved over settings that were not read: %d %s", r.code, setting(e, "sso"))
		}
	})
}

// TestEmptyAgentListLetsAgentsIn: saving the network settings with an empty
// agent list means every address, at once and not only after a restart.
func TestEmptyAgentListLetsAgentsIn(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	save := func(list string) {
		t.Helper()
		if r := c.post("/settings/network", "mgmt_listen", ":8443", "mgmt_allowed", "192.168.0.0/16", "agent_listen", ":8444", "agent_allowed", list); r.code != http.StatusSeeOther {
			t.Fatalf("save: %d %s", r.code, r.body)
		}
	}
	save("")
	if !e.srv.AgentACL.AllowsAddr("203.0.113.9:4000") {
		t.Fatal("an agent is refused although the list is empty")
	}
	save("10.0.0.0/8")
	if e.srv.AgentACL.AllowsAddr("203.0.113.9:4000") || !e.srv.AgentACL.AllowsAddr("10.1.1.1:4000") {
		t.Fatal("the list is not used")
	}
}

// TestSavedCheckPasswordStays: an operator cannot point a check with a saved
// password at another port, user or SSH host key; with a password of their
// own, or as an administrator, it works.
func TestSavedCheckPasswordStays(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	admin.post("/users", "username", "olga", "password", "operator pass 123", "role", "operator")
	op := signIn(e, "192.168.1.20", "olga", "operator pass 123")
	e.enroll(op)
	op.post("/account/password", "current", "operator pass 123", "password", "operator pass 456", "password2", "operator pass 456")
	dev, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "srv", Address: "10.0.0.5", Kind: "server"})
	if err != nil {
		t.Fatal(err)
	}
	const key1, key2 = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	id, err := e.st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckSSH, Params: store.CheckParams{User: "mon", Secret: "saved", Port: 22, HostKey: key1}})
	if err != nil {
		t.Fatal(err)
	}
	path := "/checks/" + itoa64(id)
	form := func(kv ...string) []string {
		f := map[string]string{"name": "SSH", "interval": "60", "user": "mon", "port": "22", "host_key": key1}
		for i := 0; i < len(kv); i += 2 {
			f[kv[i]] = kv[i+1]
		}
		var out []string
		for k, v := range f {
			out = append(out, k, v)
		}
		return out
	}
	cur := func() store.CheckParams {
		c, err := e.st.CheckByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return c.Params
	}
	for _, ch := range [][]string{{"port", "2222"}, {"user", "root"}, {"host_key", key2}, {"new_key", "1"}} {
		op.post(path, form(ch...)...)
		if p := cur(); p.Port != 22 || p.User != "mon" || p.HostKey != key1 {
			t.Fatalf("an operator changed %v: %+v", ch, p)
		}
	}
	op.post(path, form("port", "2222", "secret", "my own")...)
	if p := cur(); p.Port != 2222 {
		t.Fatalf("with an own password: %+v", p)
	}
	admin.post(path, form("port", "2223")...)
	if p := cur(); p.Port != 2223 {
		t.Fatalf("administrator: %+v", p)
	}
	if a := admin.get("/audit?q=check.update").body; !strings.Contains(a, "port 2222 → 2223") {
		t.Fatal("the change is not in the audit log")
	}
}

// TestSSOIdentity: a single sign-on account follows the identity of the
// provider, not its user name; an administrator can remove the link; and
// switching single sign-on off signs its users out.
func TestSSOIdentity(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	f := newFakeOIDC(t)
	defer f.srv.Close()
	conf := []string{"protocol", "oidc", "issuer", f.srv.URL, "client_id", "watchzit", "client_secret", "s3cret", "ca_cert", f.caPEM(), "admin_group", "wz-admins", "operator_group", "wz-ops"}
	c.post("/settings/sso", conf...)
	in := func(user, sub string) *client {
		g := e.client("192.168.1.20")
		u, _ := url.Parse(g.get("/login/sso").loc)
		f.nonce, f.user, f.sub, f.groups = u.Query().Get("nonce"), user, sub, []string{"wz-ops"}
		g.get("/login/sso/callback?state=" + url.QueryEscape(u.Query().Get("state")) + "&code=good-code")
		return g
	}
	// an account from before 1.14 has no link: its next sign-in makes it
	if _, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: store.SourceSSO, Username: "mira", Role: store.RoleOperator}); err != nil {
		t.Fatal(err)
	}
	if !signedIn(in("mira", "id-1")) {
		t.Fatal("an existing account is locked out")
	}
	// renamed at the provider: the same account
	g := in("mira.new", "id-1")
	if !signedIn(g) {
		t.Fatal("after a new name")
	}
	if n, _ := e.st.UserCount(ctx); n != 2 {
		t.Fatalf("%d accounts, want 2", n)
	}
	// somebody else with the old name does not get it
	if signedIn(in("mira", "id-2")) {
		t.Fatal("another identity got the account of the same name")
	}
	id := e.userID("mira")
	// disabled stays disabled under every name
	if err := e.st.UpdateUser(ctx, id, "", store.RoleOperator, true); err != nil {
		t.Fatal(err)
	}
	if signedIn(in("mira.third", "id-1")) {
		t.Fatal("a disabled account came back under another name")
	}
	if err := e.st.UpdateUser(ctx, id, "", store.RoleOperator, false); err != nil {
		t.Fatal(err)
	}
	// the administrator lets the new identity have it
	if r := c.post("/users/" + itoa64(id) + "/unlink"); r.code != http.StatusSeeOther {
		t.Fatalf("unlink: %d", r.code)
	}
	g = in("mira", "id-2")
	if !signedIn(g) {
		t.Fatal("after removing the link")
	}
	c.post("/settings/sso", "protocol", "")
	if signedIn(g) {
		t.Fatal("still signed in after single sign-on was switched off")
	}
	if !signedIn(c) {
		t.Fatal("the local administrator was signed out")
	}
}
