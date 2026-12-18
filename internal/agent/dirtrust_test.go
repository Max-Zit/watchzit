package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A data folder moved aside is written to the agent's log, in the new
// folder.
func TestEnsureDirLogsMoveAside(t *testing.T) {
	oldT, oldP := TrustDir, ProtectDir
	t.Cleanup(func() { TrustDir, ProtectDir = oldT, oldP })
	TrustDir = func(string) (string, error) {
		return `C:\ProgramData\WatchZit Agent.untrusted-1 (it is owned by PC\eve)`, nil
	}
	ProtectDir = func(string) error { return nil }
	dir := filepath.Join(t.TempDir(), "WatchZit Agent")
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, LogFile))
	if err != nil || !strings.Contains(string(b), "moved aside") || !strings.Contains(string(b), `PC\\eve`) {
		t.Fatalf("log: %q %v", b, err)
	}
}

// A data folder that cannot be made safe stops the agent.
func TestEnsureDirRefusesWhenTrustFails(t *testing.T) {
	oldT, oldP := TrustDir, ProtectDir
	t.Cleanup(func() { TrustDir, ProtectDir = oldT, oldP })
	TrustDir = func(string) (string, error) { return "", os.ErrPermission }
	ProtectDir = func(string) error { return nil }
	dir := filepath.Join(t.TempDir(), "WatchZit Agent")
	if err := EnsureDir(dir); err == nil {
		t.Fatal("used a folder that could not be moved aside")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("made the folder anyway")
	}
}
