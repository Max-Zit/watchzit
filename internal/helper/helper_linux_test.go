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
