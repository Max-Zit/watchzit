//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot make a junction here: %v %s", err, out)
	}
}

// A junction in place of the data folder is moved aside, never followed,
// and a real, protected folder takes its place.
func TestTrustDirJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := []byte(`{"server_url":"https://evil.example:8444","fingerprint":"x","agent_id":"y"}`)
	_ = os.WriteFile(filepath.Join(target, configFile), planted, 0o600)
	dir := filepath.Join(base, "WatchZit Agent")
	junction(t, dir, target)
	if dirProblem(dir) == "" {
		t.Fatal("a junction counts as a usable folder")
	}
	oldP := ProtectDir
	t.Cleanup(func() { ProtectDir = oldP })
	ProtectDir = func(string) error { return nil } // owner changes need SYSTEM or an elevated run
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil || isReparse(fi) || !fi.IsDir() {
		t.Fatalf("no real folder in place of the junction: %v", err)
	}
	if _, err := LoadConfig(dir); err != ErrNotEnrolled {
		t.Fatalf("the planted configuration is still read: %v", err)
	}
	ents, _ := os.ReadDir(base)
	moved := false
	for _, e := range ents {
		moved = moved || strings.HasPrefix(e.Name(), "WatchZit Agent.untrusted-")
	}
	if !moved {
		t.Fatal("the junction was not moved aside")
	}
	if b, _ := os.ReadFile(filepath.Join(target, configFile)); string(b) != string(planted) {
		t.Fatal("the junction's target was changed")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, LogFile)); !strings.Contains(string(b), "junction") {
		t.Fatalf("the move is not in the log: %q", b)
	}
}

// The folder the agent makes is protected from the start: no access for
// Users or Everyone, nothing inherited from its parent.
func TestMakeDataDirProtected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "WatchZit Agent")
	if err := makeDataDir(dir); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	if !strings.Contains(s, "D:P") || strings.Contains(s, ";;;BU)") || strings.Contains(s, ";;;WD)") || strings.Contains(s, ";;;AU)") {
		t.Fatalf("data folder permissions: %s", s)
	}
	// an existing usable folder is kept
	if err := makeDataDir(dir); err != nil {
		t.Fatal(err)
	}
}

// agent.json, agent.key and a pending enrollment must be plain files: a
// folder or junction in their place is refused, a missing one is fine.
func TestCheckOwnFile(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, keyFile)
	_ = os.WriteFile(file, []byte("x"), 0o600)
	if err := checkOwnFile(file); err != nil {
		t.Fatal(err)
	}
	if err := checkOwnFile(filepath.Join(base, "missing")); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(base, "folder")
	_ = os.MkdirAll(folder, 0o700)
	if checkOwnFile(folder) == nil {
		t.Fatal("a folder counts as a plain file")
	}
	dir := filepath.Join(base, "agent")
	_ = os.MkdirAll(dir, 0o700)
	junction(t, filepath.Join(dir, configFile), folder)
	if _, err := LoadConfig(dir); err == nil || err == ErrNotEnrolled {
		t.Fatalf("a junction as agent.json: %v", err)
	}
	junction(t, filepath.Join(dir, keyFile), folder)
	if _, err := LoadOrCreateKey(dir); err == nil {
		t.Fatal("a junction as agent.key was used")
	}
}

// Elevated or as SYSTEM (run on the Windows test machine): a folder owned
// by someone else is moved aside, files owned by someone else are refused,
// and protectDir gives the folder to SYSTEM or Administrators.
func TestOwnerChecksElevated(t *testing.T) {
	if !privileged() {
		t.Skip("needs an elevated prompt or SYSTEM")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "WatchZit Agent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// give the folder and a file to a plain account (Users group as owner
	// needs SeRestorePrivilege, which elevated administrators have)
	users, _ := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	cfg := filepath.Join(dir, configFile)
	_ = os.WriteFile(cfg, []byte("{}"), 0o600)
	setOwner := func(p string) {
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil); err != nil {
			t.Skipf("cannot give %s to Users here: %v", p, err)
		}
	}
	setOwner(cfg)
	if err := checkOwnFile(cfg); err == nil {
		t.Fatal("agent.json owned by Users was accepted")
	}
	setOwner(dir)
	if dirProblem(dir) == "" {
		t.Fatal("a folder owned by Users counts as usable")
	}
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	o, err := ownerOf(dir)
	if err != nil || !trustedOwner(o) {
		t.Fatalf("owner of the new folder: %v %v", sidName(o), err)
	}
	if _, err := os.Stat(filepath.Join(dir, configFile)); err == nil {
		t.Fatal("the planted agent.json is in the new folder")
	}
}
