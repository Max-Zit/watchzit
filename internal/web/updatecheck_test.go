package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/update"
	"github.com/max-zit/watchzit/internal/web"
)

// restart replaces the console with a new one on the same database, as
// after a restart of the service, and runs its update loop. The returned
// function stops the loop and waits for it, so the test may move the clock.
func (e *env) restart(t *testing.T) (stop func()) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := web.New(context.Background(), e.st, e.db, poller.New(e.st, e.db, log), log)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetClock(func() time.Time { return e.now })
	srv.Version = e.srv.Version
	srv.HelperAvailable = func() bool { return false }
	e.srv, e.h = srv, srv.Handler()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.RunUpdates(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

// newest is the newest release the Updates page shows.
func newest(c *client) string {
	b := c.get("/settings/version").body
	i := strings.Index(b, "Newest release")
	if i < 0 {
		return ""
	}
	b = b[i:]
	if j := strings.Index(b, "<b>"); j >= 0 {
		b = b[j+3:]
		if k := strings.Index(b, "</b>"); k >= 0 {
			return b[:k]
		}
	}
	return ""
}

func TestUpdateCheckAfterRestart(t *testing.T) {
	e := newEnv(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	t.Cleanup(func() { update.TrustedKeys = old })
	dir := t.TempDir()
	t.Setenv("WATCHZIT_UPDATE_SOURCE", "file://"+filepath.ToSlash(dir))
	e.srv.Version = "1.4.1"
	admin, secret := e.setupAdmin("192.168.1.10")

	release(t, dir, priv, "1.5.0")
	e.srv.CheckUpdate(context.Background())
	release(t, dir, priv, "1.5.1") // the source has moved on since

	// a restart within six hours does not ask the source; the last check is back
	e.now = e.now.Add(30 * time.Minute) // within the idle time of the session
	stop := e.restart(t)
	time.Sleep(500 * time.Millisecond)
	if v := newest(admin); v != "1.5.0" {
		t.Fatalf("after a restart within 6 h the page shows %q, want the saved 1.5.0", v)
	}
	if r := admin.get("/devices"); !strings.Contains(r.body, "WatchZit 1.5.0 is available") {
		t.Fatal("no update notice from the saved check after a restart")
	}

	// a restart after six hours asks the source at once
	stop()
	e.now = e.now.Add(6 * time.Hour)
	stop = e.restart(t)
	admin = e.client("192.168.1.12")
	admin.post("/login", "username", "admin", "password", "admin password 123")
	if r := admin.post("/login/2fa", "code", e.code(secret), "next", "/devices"); r.loc != "/devices" {
		t.Fatalf("sign-in: %d %s", r.code, r.loc)
	}
	deadline := time.Now().Add(10 * time.Second)
	for newest(admin) != "1.5.1" {
		if time.Now().After(deadline) {
			t.Fatalf("after 6.5 h the page still shows %q, want 1.5.1", newest(admin))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// another update source counts as no check: asked at once
	dir2 := t.TempDir()
	release(t, dir2, priv, "1.6.0")
	stop()
	t.Setenv("WATCHZIT_UPDATE_SOURCE", "file://"+filepath.ToSlash(dir2))
	e.restart(t)
	deadline = time.Now().Add(10 * time.Second)
	for newest(admin) != "1.6.0" {
		if time.Now().After(deadline) {
			t.Fatalf("after a change of source the page shows %q, want 1.6.0", newest(admin))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if r := admin.get("/settings/version"); r.code != http.StatusOK {
		t.Fatalf("version page: %d", r.code)
	}
}
