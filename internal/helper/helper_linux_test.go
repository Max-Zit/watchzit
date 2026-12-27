//go:build linux

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRequestLink: a link the console user plants as request.json (here to
// a file it cannot read itself) is not followed, and the target stays.
func TestRequestLink(t *testing.T) {
	h, fs := newHelper(t)
	d := filepath.Join(h.DataDir, "helper")
	_ = os.MkdirAll(d, 0o750)
	secret := filepath.Join(h.Root, "secret.json")
	_ = os.WriteFile(secret, []byte(`{"action":"timezone","timezone":"Europe/Belgrade"}`), 0o600)
	if err := os.Symlink(secret, filepath.Join(d, RequestFile)); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m := refused(t, h); !strings.Contains(m, "regular") {
		t.Fatalf("link: %q", m)
	}
	if fs.ran("timedatectl") || Pending(h.DataDir) {
		t.Fatalf("link followed or kept: %v", fs.cmds)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Fatal("the link's target was removed")
	}
	if IsAppliance(h.Root) {
		t.Fatal("appliance")
	}
	// a link as the appliance marker does not count either
	_ = os.Symlink(secret, filepath.Join(h.Root, ApplianceMarker))
	if IsAppliance(h.Root) {
		t.Fatal("a link counts as the appliance marker")
	}
}

// TestRequestFIFO: a FIFO in place of request.json does not block the helper.
func TestRequestFIFO(t *testing.T) {
	h, _ := newHelper(t)
	d := filepath.Join(h.DataDir, "helper")
	_ = os.MkdirAll(d, 0o750)
	if err := syscall.Mkfifo(filepath.Join(d, RequestFile), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Handle(context.Background()) }()
	select {
	case err := <-done:
		if err != nil || refused(t, h) == "" {
			t.Fatalf("FIFO accepted: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the helper hangs on a FIFO")
	}
}

// TestHelperLock: a second run waits for the first one.
func TestHelperLock(t *testing.T) {
	h, _ := newHelper(t)
	lp := h.path(LockFile)
	_ = os.MkdirAll(filepath.Dir(lp), 0o755)
	unlock, err := lockFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Handle(context.Background()) }()
	select {
	case <-done:
		t.Fatal("the second run did not wait for the lock")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second run never got the lock")
	}
}

// A link in place of the helper's folder does not lead the helper elsewhere.
func TestFolderLink(t *testing.T) {
	h, fs := newHelper(t)
	other := filepath.Join(h.Root, "etc/cron.d")
	_ = os.MkdirAll(other, 0o755)
	_ = os.MkdirAll(h.DataDir, 0o700)
	_ = os.WriteFile(filepath.Join(other, RequestFile), []byte(`{"action":"timezone","timezone":"Europe/Belgrade"}`), 0o600)
	if err := os.Symlink(other, filepath.Join(h.DataDir, "helper")); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background()); err == nil {
		t.Fatal("followed the link")
	}
	if l, _ := os.ReadDir(other); len(l) != 1 || fs.ran("timedatectl") {
		t.Fatalf("folder %v, commands %v", l, fs.cmds)
	}
}

// Uploaded files and server.json are read as carefully as a request.
func TestOwnFiles(t *testing.T) {
	h, fs := updateTo(t, false)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	secret := filepath.Join(h.Root, "secret")
	_ = os.WriteFile(secret, []byte("{}"), 0o600)
	fifo := func(p string) error { return syscall.Mkfifo(p, 0o600) }
	link := func(p string) error { return os.Symlink(secret, p) }
	for _, name := range []string{"manifest.json", "manifest.json.sig", "package"} {
		for kind, make := range map[string]func(string) error{"fifo": fifo, "link": link} {
			pkg := uploadRelease(t, h, src)
			p := filepath.Join(filepath.Dir(pkg), name)
			if name == "package" {
				p = pkg
			}
			_ = os.Remove(p)
			if err := make(p); err != nil {
				t.Fatal(err)
			}
			if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0", Upload: true}); r.Status != "failed" || !strings.Contains(r.Message, "not a regular file") {
				t.Errorf("%s as a %s: %+v", name, kind, r)
			}
		}
	}
	if fs.ran("apt-get") {
		t.Fatalf("installed: %v", fs.cmds)
	}
	p := filepath.Join(h.DataDir, "helper", ServerFile)
	_ = fifo(p)
	if _, err := h.serverInfo(); err == nil || !strings.Contains(err.Error(), "regular") {
		t.Errorf("server.json as a FIFO: %v", err)
	}
	_ = os.Remove(p)
	_ = os.WriteFile(p, make([]byte, maxRequest+1), 0o600)
	if _, err := h.serverInfo(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a huge server.json: %v", err)
	}
}

// Only the console user's files (or root's) count, by the file that was
// opened, and only up to the limit also when a file says it is smaller.
func TestOwnFileOpened(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root's files always count")
	}
	mine := t.TempDir()
	_ = os.WriteFile(filepath.Join(mine, "x"), []byte("x"), 0o600)
	dir, err := os.OpenRoot(mine)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if _, err := (&Helper{DataDir: "/"}).readOwn(dir, "x", 10); err == nil || !strings.Contains(err.Error(), "another user") {
		t.Errorf("another user's file: %v", err)
	}
	h := &Helper{DataDir: mine}
	if b, err := h.readOwn(dir, "x", 10); err != nil || string(b) != "x" {
		t.Errorf("own file: %q %v", b, err)
	}
	// what was opened is a FIFO, whatever Lstat saw before
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if err := h.checkOwn(r, "x", 10); err == nil || !strings.Contains(err.Error(), "regular") {
		t.Errorf("a pipe: %v", err)
	}
	proc, err := os.OpenRoot("/proc/self")
	if err != nil {
		t.Skip(err)
	}
	defer proc.Close()
	if _, err := h.readOwn(proc, "maps", 10); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a file longer than its size: %v", err)
	}
}

// The PostgreSQL programs run as the owner of the data directory. Needs
// root (as the helper has it).
func TestToolsRunAsOwner(t *testing.T) {
	const uid = 65534 // nobody
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	data := t.TempDir()
	if err := os.Chown(data, uid, uid); err != nil {
		t.Fatal(err)
	}
	h := &Helper{DataDir: data}
	cmd, err := h.pgTool(context.Background(), []string{"PATH=/usr/bin:/bin"}, "sh", "-c", `echo "$(id -u) $(id -g)"; cat; ls "$0" 2>&1`, "/root")
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup") // readable by root only
	_ = os.WriteFile(backup, []byte("backup\n"), 0o600)
	out, _ := withInput(cmd, backup, cmd.CombinedOutput)
	if s := string(out); !strings.HasPrefix(s, "65534 65534\nbackup\n") || !strings.Contains(s, "ermission denied") {
		t.Fatalf("%s", s)
	}
}

func TestToolsHome(t *testing.T) {
	h := &Helper{DataDir: t.TempDir()}
	env := []string{"PGHOST=x"}
	cmd, err := h.pgTool(context.Background(), env, "psql")
	if err != nil || cmd.Dir != "/" || len(cmd.Env) != 2 || !strings.HasPrefix(cmd.Env[1], "HOME=/") {
		t.Fatalf("%v %+v", err, cmd)
	}
}

func TestSystemTimeZone(t *testing.T) {
	for target, want := range map[string]string{"/usr/share/zoneinfo/Europe/Belgrade": "Europe/Belgrade", "../usr/share/zoneinfo/UTC": "UTC",
		"/usr/share/zoneinfo/No/Where": "UTC", "/srv/clock": "UTC"} {
		root := t.TempDir()
		_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		if err := os.Symlink(target, filepath.Join(root, "etc/localtime")); err != nil {
			t.Fatal(err)
		}
		if z := SystemTimeZone(root); z != want {
			t.Errorf("%s: %s", target, z)
		}
	}
	if z := SystemTimeZone(t.TempDir()); z != "UTC" {
		t.Errorf("none set: %s", z)
	}
}
