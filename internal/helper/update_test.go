package helper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// updateTo prepares an update of newHelper's 0.3.0 to 0.4.0 whose
// installation replaces the program.
func updateTo(t *testing.T, source bool) (*Helper, *fakeSys) {
	t.Helper()
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	t.Cleanup(done)
	env := "WATCHZIT_DB=postgres://cz:pw@localhost/cz\n"
	if source {
		env += "WATCHZIT_UPDATE_SOURCE=" + src + "\n"
	}
	_ = os.WriteFile(filepath.Join(h.Root, "etc/watchzit/server.env"), []byte(env), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	h.Free = func(string) (uint64, error) { return 1 << 40, nil }
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" {
			_ = os.WriteFile(h.path(h.Binary), []byte("new program"), 0o755)
		}
		return fs.run(ctx, name, args...)
	}
	return h, fs
}

func backups(h *Helper) (out []string) {
	l, _ := os.ReadDir(filepath.Join(h.CacheDir, "backups"))
	for _, e := range l {
		out = append(out, e.Name())
	}
	return out
}

// The version that was rolled back is remembered until one is installed.
func TestFailedUpdateRemembered(t *testing.T) {
	h, _ := updateTo(t, true)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	noted := false
	run := h.Run
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && args[0] == "start" {
			f, err := ReadFailedUpdate(h.DataDir)
			noted = err == nil && f.Version == "0.4.0"
		}
		return run(ctx, name, args...)
	}
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "rolled-back" || !noted {
		t.Fatalf("result %+v, noted before the old version starts: %v", r, noted)
	}
	// another request does not clear it
	h.submit(t, Request{Action: ActionTimeZone, TimeZone: "UTC"})
	if f, err := ReadFailedUpdate(h.DataDir); err != nil || f.Version != "0.4.0" || !strings.Contains(f.Message, "no answer") {
		t.Fatalf("%+v %v", f, err)
	}
	h.Healthy = func(context.Context) error { return nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "done" {
		t.Fatalf("result %+v", r)
	}
	if _, err := ReadFailedUpdate(h.DataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("still remembered after it was installed: %v", err)
	}
}

// An installation the package manager refused changed nothing: the console
// went on, so its data is not put back and the version may be tried again.
func TestInstallRefusedChangesNothing(t *testing.T) {
	h, fs := updateTo(t, true)
	h.Restore = func(context.Context, string, string) error { t.Fatal("restored"); return nil }
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		_, _ = fs.run(ctx, name, args...)
		if name == "env" {
			return nil, errors.New("could not get lock")
		}
		return []byte("watchzit-server 0.3.0"), nil
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "failed" || !strings.Contains(r.Message, "nothing was changed") || !strings.Contains(r.Message, "could not get lock") {
		t.Fatalf("result %+v", r)
	}
	if fs.ran("systemctl") {
		t.Fatalf("the console was touched: %v", fs.cmds)
	}
	if _, err := ReadFailedUpdate(h.DataDir); err == nil {
		t.Fatal("remembered as rolled back")
	}
}

// Without room nothing begins; a disk that fills up during the backup ends
// it, and no part of it stays.
func TestUpdateNeedsRoom(t *testing.T) {
	h, fs := updateTo(t, true)
	h.Free = func(string) (uint64, error) { return 100 << 20, nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "failed" || !strings.Contains(r.Message, "100 MB free") {
		t.Fatalf("result %+v", r)
	}
	if b := backups(h); len(b) != 0 || fs.ran("apt-get") {
		t.Fatalf("began anyway: %v %v", b, fs.cmds)
	}

	old := spaceEvery
	spaceEvery = 10 * time.Millisecond
	t.Cleanup(func() { spaceEvery = old })
	_ = os.WriteFile(filepath.Join(h.CacheDir, "backups", "watchzit-0.2.0-x.dump.part"), []byte("cut"), 0o600)
	var full atomic.Bool
	h.Free = func(string) (uint64, error) {
		if full.Load() {
			return 1 << 20, nil
		}
		return 1 << 40, nil
	}
	h.Dump = func(ctx context.Context, _, path string) error {
		_ = os.WriteFile(path, []byte("half"), 0o600)
		full.Store(true)
		select {
		case <-ctx.Done():
			return errors.New("signal: killed")
		case <-time.After(10 * time.Second):
			return nil
		}
	}
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "failed" || !strings.Contains(r.Message, "nothing was changed") || !strings.Contains(r.Message, "not enough free space") {
		t.Fatalf("result %+v", r)
	}
	if b := backups(h); len(b) != 0 || fs.ran("apt-get") {
		t.Fatalf("left behind: %v %v", b, fs.cmds)
	}
	if l, _ := os.ReadDir(filepath.Join(h.CacheDir, "packages")); len(l) > 1 {
		t.Fatalf("packages %v", l)
	}
}

// A rollback goes on when the time of the update is over.
func TestRollbackOutlivesUpdate(t *testing.T) {
	h, _ := updateTo(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	h.Healthy = func(context.Context) error { cancel(); return errors.New("no answer") }
	h.Restore = func(ctx context.Context, _, _ string) error { return ctx.Err() }
	if err := Submit(h.DataDir, Request{Action: ActionUpdate, Version: "0.4.0"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := ReadResult(h.DataDir); r.Status != "rolled-back" {
		t.Fatalf("result %+v", r)
	}
}

// healthy waits for a version that says it is preparing its database, but
// neither for ever nor for one that starts over and over.
func TestHealthyWaitsForMigration(t *testing.T) {
	oldW, oldS := healthWait, healthStep
	healthWait, healthStep = 400*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { healthWait, healthStep = oldW, oldS })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	listen := strings.TrimPrefix(srv.URL, "https://")
	info := func(h *Helper, i ServerInfo) {
		if err := WriteServerInfo(h.DataDir, i); err != nil {
			t.Error(err)
		}
	}

	h, fs := newHelper(t)
	info(h, ServerInfo{Version: "0.3.0", MgmtListen: listen})
	start := time.Now()
	info(h, ServerInfo{Version: "0.4.0", State: StateStarting, Started: start})
	if i, err := h.serverInfo(); err != nil || i.MgmtListen != listen {
		t.Fatalf("the address is not kept: %+v %v", i, err)
	}
	go func() {
		time.Sleep(3 * healthWait)
		info(h, ServerInfo{Version: "0.4.0", MgmtListen: listen, Started: start})
	}()
	if err := h.healthy(context.Background(), "0.4.0"); err != nil {
		t.Fatalf("a long migration: %v", err)
	}
	if time.Since(start) < 3*healthWait {
		t.Fatal("not waited")
	}

	// it stops and starts over
	h, _ = newHelper(t)
	done := make(chan error, 1)
	go func() { done <- h.healthy(context.Background(), "0.4.0") }()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		info(h, ServerInfo{Version: "0.4.0", State: StateStarting, Started: time.Now()})
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("healthy without an answer")
			}
		default:
			if time.Now().After(end) {
				t.Fatal("waits for ever for a version that keeps stopping")
			}
			continue
		}
		break
	}

	// its service gave up
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		_, _ = fs.run(ctx, name, args...)
		return []byte("failed\n"), nil
	}
	info(h, ServerInfo{Version: "0.4.0", State: StateStarting, Started: start})
	start = time.Now()
	if err := h.healthy(context.Background(), "0.4.0"); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("a service that failed: %v", err)
	}
	// another version answers there
	info(h, ServerInfo{Version: "0.3.0", MgmtListen: listen})
	if err := h.healthy(context.Background(), "0.4.0"); err == nil {
		t.Fatal("the old version counts as the new one")
	}
}

// uploadRelease puts the release of a test server into the helper's folder,
// as the console does with an uploaded one.
func uploadRelease(t *testing.T, h *Helper, src string) string {
	t.Helper()
	dir := filepath.Join(h.DataDir, "helper", UploadDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	get := func(name string) []byte {
		r, err := http.Get(src + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		_ = os.WriteFile(filepath.Join(dir, name), b, 0o600)
		return b
	}
	var m struct {
		Files []struct{ Name string }
	}
	_ = json.Unmarshal(get("manifest.json"), &m)
	get("manifest.json.sig")
	get(m.Files[0].Name)
	return filepath.Join(dir, m.Files[0].Name)
}

func TestUploadedRelease(t *testing.T) {
	h, _ := updateTo(t, false)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	uploadRelease(t, h, src)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0", Upload: true}); r.Status != "done" {
		t.Fatalf("result %+v", r)
	}
	if _, err := os.Stat(filepath.Join(h.DataDir, "helper", UploadDir)); err == nil {
		t.Fatal("the uploaded files stay")
	}
	// the release is another one than was asked for
	h, fs := updateTo(t, false)
	src2, done2 := releaseServer(t, "0.4.0", []byte("new package"))
	defer done2()
	uploadRelease(t, h, src2)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.5.0", Upload: true}); r.Status != "failed" || !strings.Contains(r.Message, "is 0.4.0, not 0.5.0") {
		t.Fatalf("another version: %+v", r)
	}
	// the package was exchanged
	pkg := uploadRelease(t, h, src2)
	_ = os.WriteFile(pkg, []byte("bad package"), 0o600)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0", Upload: true}); r.Status != "failed" || !strings.Contains(r.Message, "does not match") {
		t.Fatalf("exchanged package: %+v", r)
	}
	// half of it is missing
	pkg = uploadRelease(t, h, src2)
	_ = os.Remove(filepath.Join(filepath.Dir(pkg), "manifest.json.sig"))
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0", Upload: true}); r.Status != "failed" || !strings.Contains(r.Message, "incomplete") {
		t.Fatalf("without the signature: %+v", r)
	}
	if fs.ran("apt-get") {
		t.Fatalf("installed: %v", fs.cmds)
	}
}

// A release without a package for this system is refused.
func TestUpdateNoPackage(t *testing.T) {
	h, fs := updateTo(t, true)
	_ = os.Remove(filepath.Join(h.Root, "usr/bin/dpkg")) // an rpm system, the release has a deb
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "failed" || !strings.Contains(r.Message, "no rpm package") {
		t.Fatalf("result %+v", r)
	}
	if fs.ran("dnf") {
		t.Fatalf("installed: %v", fs.cmds)
	}
}

func TestInstalledVersion(t *testing.T) {
	h, _ := newHelper(t)
	for out, want := range map[string]string{"watchzit-server 1.2.3\n": "1.2.3", "": "0.0.0", " \n": "0.0.0"} {
		h.Run = func(context.Context, string, ...string) ([]byte, error) { return []byte(out), nil }
		if v := h.installedVersion(context.Background()); v != want {
			t.Errorf("%q: %s", out, v)
		}
	}
}

func TestEnvFile(t *testing.T) {
	h, _ := newHelper(t)
	_ = os.WriteFile(filepath.Join(h.Root, "etc/watchzit/server.env"), []byte("\n# WATCHZIT_DB=old\nWATCHZIT_DB = \"postgres://a\"\nnothing\n"), 0o600)
	if e := h.env(); len(e) != 1 || e["WATCHZIT_DB"] != "postgres://a" {
		t.Fatalf("%v", e)
	}
}

// The PostgreSQL programs reach the same database as the console, also one
// on another server or behind a socket.
func TestPgEnv(t *testing.T) {
	for u, want := range map[string][]string{
		"postgres://wz:p%40w@127.0.0.1:5433/wz?sslmode=disable":                                          {"PGHOST=127.0.0.1", "PGPORT=5433", "PGUSER=wz", "PGPASSWORD=p@w", "PGDATABASE=wz", "PGSSLMODE=disable"},
		"postgresql://wz@[2001:db8::5]/wz":                                                               {"PGHOST=2001:db8::5", "PGPORT=5432", "PGPASSWORD="},
		"postgres://wz@db.example.com/wz?sslmode=verify-full&sslrootcert=/etc/watchzit/ca.pem&port=6432": {"PGHOST=db.example.com", "PGPORT=6432", "PGSSLMODE=verify-full", "PGSSLROOTCERT=/etc/watchzit/ca.pem"},
		"postgres:///wz?host=/run/postgresql&user=watchzit":                                              {"PGHOST=/run/postgresql", "PGUSER=watchzit", "PGDATABASE=wz"},
	} {
		env, err := pgEnv(u)
		if err != nil {
			t.Fatal(u, err)
		}
		for _, w := range append(want, "PATH=/usr/sbin:/usr/bin:/sbin:/bin") {
			if !slices.Contains(env, w) {
				t.Errorf("%s: no %s in %v", u, w, env)
			}
		}
	}
	for _, u := range []string{"", "mysql://a@b/c", "host=localhost dbname=wz", "postgres://a:b c@d:x/"} {
		if _, err := pgEnv(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

// An update begins only when a rollback would have room for the database;
// nobody is stopped when its size or place is not known.
func TestUpdateNeedsRoomForRollback(t *testing.T) {
	for _, x := range []struct {
		name, db   string
		size, free uint64
		sizeErr    error
		folder     bool
		ok         bool
	}{
		{"room", "localhost", 5 << 30, 6 << 30, nil, true, true},
		{"no room", "localhost", 5 << 30, 5 << 30, nil, true, false},
		{"no room, socket", "", 5 << 30, 5 << 30, nil, true, false},
		{"no room, loopback", "127.0.0.1", 5 << 30, 5 << 30, nil, true, false},
		{"another computer", "db.example.com", 5 << 30, 5 << 30, nil, true, true},
		{"size unknown", "localhost", 0, 5 << 30, errors.New("no answer"), true, true},
		{"place unknown", "localhost", 5 << 30, 5 << 30, nil, false, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			h, fs := updateTo(t, true)
			env := h.env()
			_ = os.WriteFile(filepath.Join(h.Root, "etc/watchzit/server.env"),
				[]byte("WATCHZIT_DB=postgres://cz:pw@"+x.db+"/cz\nWATCHZIT_UPDATE_SOURCE="+env["WATCHZIT_UPDATE_SOURCE"]+"\n"), 0o600)
			if x.folder {
				_ = os.MkdirAll(filepath.Join(h.Root, "var/lib/postgresql/17/main/base"), 0o700)
			}
			h.Free = func(string) (uint64, error) { return x.free, nil }
			h.DBSize = func(context.Context, string) (uint64, error) { return x.size, x.sizeErr }
			r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
			if x.ok && r.Status != "done" {
				t.Fatalf("result %+v", r)
			}
			if !x.ok && (r.Status != "failed" || !strings.Contains(r.Message, "nothing was changed") || !strings.Contains(r.Message, "going back") || len(backups(h)) != 0 || fs.ran("apt-get")) {
				t.Fatalf("result %+v, backups %v, commands %v", r, backups(h), fs.cmds)
			}
		})
	}
}

// A rollback brings the database back before the program: when the computer
// goes down in between, no program runs with a database it does not know.
func TestRollbackOrder(t *testing.T) {
	h, _ := updateTo(t, true)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	h.Restore = func(context.Context, string, string) error {
		if b, _ := os.ReadFile(h.path(h.Binary)); string(b) != "new program" {
			t.Errorf("the program was put back first: %q", b)
		}
		if f, err := ReadFailedUpdate(h.DataDir); err != nil || f.Version != "0.4.0" {
			t.Errorf("not remembered before the restore: %v", err)
		}
		if r := Running(h.DataDir); r == nil || r.Action != ActionUpdate {
			t.Errorf("running: %+v", r)
		}
		return nil
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "rolled-back" || !strings.Contains(r.Message, "0.3.0 is running again") {
		t.Fatalf("result %+v", r)
	}
	if b, _ := os.ReadFile(h.path(h.Binary)); string(b) != "old program" {
		t.Fatalf("program %q", b)
	}
	if Running(h.DataDir) != nil {
		t.Fatal("still running")
	}
}

// What was running when the computer went down is over.
func TestRunningAfterReboot(t *testing.T) {
	h, _ := newHelper(t)
	old := bootTime
	t.Cleanup(func() { bootTime = old })
	_ = os.MkdirAll(filepath.Join(h.DataDir, "helper"), 0o755)
	start := time.Now().Add(-time.Hour)
	if err := h.write(Result{Action: ActionUpdate, Status: "running", Started: start}); err != nil {
		t.Fatal(err)
	}
	bootTime = func() time.Time { return start.Add(-time.Hour) }
	if Running(h.DataDir) == nil {
		t.Fatal("not running")
	}
	bootTime = func() time.Time { return start.Add(time.Minute) }
	if Running(h.DataDir) != nil {
		t.Fatal("still running after a reboot")
	}
}
