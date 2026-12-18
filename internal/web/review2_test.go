package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestOperatorCannotRepointBackupSecrets: a configuration backup with a saved
// password or key runs with the administrator's credentials, so an operator
// may run it and switch it on or off but not change what it runs (method,
// command, user, port) or forget the host key. The same holds for accepting
// untrusted certificates on a check with a saved password.
func TestOperatorCannotRepointBackupSecrets(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	op := signInOperator(t, e, admin)

	rt, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "edge", Address: "10.0.0.1", Kind: "router"})
	if err := e.st.SaveDeviceBackup(ctx, store.DeviceBackup{DeviceID: rt, Enabled: true, Method: "mikrotik", Port: 22, User: "backup", Secret: "admin secret"}, false, false); err != nil {
		t.Fatal(err)
	}
	_ = e.st.BackupRan(ctx, rt, e.now, "SHA256:abc", nil)
	dev := "/devices/" + itoa64(rt)
	save := func(c *client, kv ...string) {
		c.post(dev+"/backup", kv...)
	}
	got := func() *store.DeviceBackup {
		b, err := e.st.DeviceBackupOf(ctx, rt)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	save(op, "method", "command", "command", "cat /etc/shadow", "user", "backup", "port", "22", "enabled", "1")
	save(op, "method", "mikrotik", "user", "root", "port", "22", "enabled", "1")
	save(op, "method", "mikrotik", "user", "backup", "port", "2222", "enabled", "1")
	if b := got(); b.Method != "mikrotik" || b.User != "backup" || b.Port != 22 || b.Command != "" || !b.HasSecret {
		t.Fatalf("operator changed the backup: %+v", b)
	}
	op.post(dev+"/backup/run", "do", "forget-key")
	if b := got(); b.HostKey != "SHA256:abc" {
		t.Fatal("operator forgot the host key")
	}
	// switching it off and on as it is set up is fine
	save(op, "method", "mikrotik", "user", "backup", "port", "22")
	if b := got(); b.Enabled || !b.HasSecret {
		t.Fatalf("operator could not switch it off: %+v", b)
	}
	if body := op.get(dev).body; !strings.Contains(body, "Only an administrator can change how the backup runs") || strings.Contains(body, `value="forget-key"`) {
		t.Fatal("the operator's backup form is not locked")
	}
	// an administrator may
	admin.post(dev+"/backup/run", "do", "forget-key")
	save(admin, "method", "command", "command", "/export", "user", "root", "port", "2222", "enabled", "1")
	if b := got(); b.Method != "command" || b.User != "root" || b.Port != 2222 || b.HostKey != "" {
		t.Fatalf("administrator could not change the backup: %+v", b)
	}

	// an operator who replaces the saved credentials brings their own
	plain, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "sw", Address: "10.0.0.2", Kind: "switch"})
	op.post("/devices/"+itoa64(plain)+"/backup", "method", "cisco", "user", "ro", "port", "22", "secret", "own password", "enabled", "1")
	op.post("/devices/"+itoa64(plain)+"/backup", "method", "command", "command", "show run", "user", "ro2", "port", "22", "secret", "own password 2", "enabled", "1")
	if b, err := e.st.DeviceBackupOf(ctx, plain); err != nil || b.Method != "command" || b.User != "ro2" || b.Secret != "own password 2" {
		t.Fatalf("operator's own backup: %+v %v", b, err)
	}
	// a new password alone is not enough while the administrator's key stays
	_ = e.st.SaveDeviceBackup(ctx, store.DeviceBackup{DeviceID: plain, Enabled: true, Method: "cisco", Port: 22, User: "ro", Key: "admin key"}, false, false)
	op.post("/devices/"+itoa64(plain)+"/backup", "method", "command", "command", "id", "user", "ro", "port", "22", "secret", "own password 3", "enabled", "1")
	if b, _ := e.st.DeviceBackupOf(ctx, plain); b.Method != "cisco" {
		t.Fatalf("operator changed the backup that holds the administrator's key: %+v", b)
	}

	// checks: no "accept any certificate" for an operator on a saved password
	srv, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "api", Address: "10.0.0.3", Kind: "server"})
	cid, err := e.st.CreateCheck(ctx, srv, store.CheckInput{Type: store.CheckJSON, Params: store.CheckParams{URL: "https://10.0.0.3/status", Auth: "bearer", Secret: "token", Path: "status"}})
	if err != nil {
		t.Fatal(err)
	}
	insecure := func() bool {
		c, _ := e.st.CheckByID(ctx, cid)
		return c.Params.Insecure
	}
	form := []string{"name", "status", "url", "https://10.0.0.3/status", "path", "status", "auth", "bearer", "interval", "60", "timeout_ms", "5000"}
	op.post("/checks/"+itoa64(cid), append(form, "insecure", "1")...)
	if insecure() {
		t.Fatal("operator accepted any certificate for a saved password")
	}
	if body := op.get("/devices/" + itoa64(srv)).body; !strings.Contains(body, "Only an administrator can accept untrusted certificates") {
		t.Fatal("the operator's check form is not locked")
	}
	admin.post("/checks/"+itoa64(cid), append(form, "insecure", "1")...)
	if !insecure() {
		t.Fatal("administrator could not accept any certificate")
	}
	// switching it off again is always fine
	op.post("/checks/"+itoa64(cid), form...)
	if insecure() {
		t.Fatal("operator could not switch it off")
	}
}

// TestSignInBusy: one address has at most two password checks in flight;
// more are answered at once with 503 "busy", not queued and not counted as
// failures, and other addresses still sign in.
func TestSignInBusy(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	admin.post("/users", "username", "ana", "password", "ana password 123", "role", "viewer")
	release := web.HoldPasswordChecks("192.168.1.50")
	flood := e.client("192.168.1.50")
	for i := 0; i < 20; i++ {
		r := flood.post("/login", "username", "ana", "password", "ana password 123")
		if r.code != http.StatusServiceUnavailable || !strings.Contains(r.body, "The server is busy; try again in a moment.") {
			t.Fatalf("burst sign-in %d: %d", i, r.code)
		}
	}
	// others are not held up, and the busy answers were no failed attempts
	if r := e.client("192.168.1.77").post("/login", "username", "ana", "password", "ana password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("sign-in from another address: %d %s", r.code, r.body)
	}
	release()
	if r := flood.post("/login", "username", "ana", "password", "ana password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("sign-in after the burst: %d", r.code)
	}
	// translated
	r := e.client("192.168.1.51")
	release = web.HoldPasswordChecks("192.168.1.51")
	defer release()
	if b := r.do(http.MethodPost, "/login", url.Values{"username": {"ana"}, "password": {"x"}}, map[string]string{"Accept-Language": "de"}).body; !strings.Contains(b, "Der Server ist ausgelastet") {
		t.Fatal("busy text not translated")
	}
}
