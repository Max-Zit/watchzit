package web_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/helper"
)

// A version that was rolled back is not installed automatically again; the
// next one is, and a person may still try it.
func TestRolledBackUpdateNotRepeated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	e.srv.Version, e.srv.DataDir = "1.0.0", t.TempDir()
	e.srv.HelperAvailable = func() bool { return true }
	c.post("/settings/version/settings", "auto", "1", "hour", "3")
	note, _ := json.Marshal(helper.FailedUpdate{Version: "1.0.1", Message: "the update to 1.0.1 failed (no answer)", At: e.now})
	_ = os.MkdirAll(filepath.Join(e.srv.DataDir, "helper"), 0o750)
	// (with a status of the system, or the page asks the helper for one)
	status, _ := json.Marshal(helper.OSStatus{Checked: time.Now()})
	for name, b := range map[string][]byte{helper.FailedFile: note, helper.OSStatusFile: status} {
		if err := os.WriteFile(filepath.Join(e.srv.DataDir, "helper", name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if e.srv.AutoInstall(ctx, "1.0.1") || helper.Pending(e.srv.DataDir) {
		t.Fatal("tries the version again that was rolled back")
	}
	b := c.get("/settings/version").body
	if !strings.Contains(b, "was rolled back. It is not tried again automatically") || !strings.Contains(b, "failed (no answer)") || !strings.Contains(b, "Install 1.0.1") {
		t.Fatal("the page does not say it, or offers no installation")
	}
	if e.srv.AutoInstall(ctx, "1.0.2"); !helper.Pending(e.srv.DataDir) {
		t.Fatal("the next version is not installed")
	}
	if b := c.get("/settings/version").body; strings.Contains(b, "was rolled back. It") {
		t.Fatal("the note is shown for another version")
	}
}
