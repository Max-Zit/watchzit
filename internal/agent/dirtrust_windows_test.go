//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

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
	cleared := fakeEnrollMark(t, true)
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
	if !*cleared {
		t.Fatal("the registry mark of the enrollment was kept although the folder was moved aside")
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
	cleared := fakeEnrollMark(t, false)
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
	if !*cleared {
		t.Fatal("the registry mark was kept")
	}
}

// fakeEnrollMark replaces the registry mark of an enrollment: it reads as
// marked, and the returned flag tells whether it was cleared.
func fakeEnrollMark(t *testing.T, marked bool) *bool {
	t.Helper()
	cleared := false
	oldC, oldM := clearEnrolled, enrolledMarked
	clearEnrolled = func() { cleared = true }
	enrolledMarked = func() bool { return marked && !cleared }
	t.Cleanup(func() { clearEnrolled, enrolledMarked = oldC, oldM })
	return &cleared
}

// The built-in Administrator account (always a member) counts as a local
// administrator; Users, Everyone and an unknown account do not.
func TestLocalAdmin(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Skip(err)
	}
	machine, _, typ, err := windows.LookupSID("", host)
	if err != nil || typ != windows.SidTypeDomain {
		t.Skipf("no local account domain here: %v", err)
	}
	admin, err := windows.StringToSid(machine.String() + "-500")
	if err != nil {
		t.Fatal(err)
	}
	if !localAdmin(admin) || !trustedOwner(admin) {
		t.Fatalf("%s (the built-in Administrator) is no administrator", sidName(admin))
	}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinUsersSid, windows.WinWorldSid, windows.WinAuthenticatedUserSid} {
		s, _ := windows.CreateWellKnownSid(kind)
		if localAdmin(s) || trustedOwner(s) {
			t.Fatalf("%s counts as an administrator", sidName(s))
		}
	}
	unknown, _ := windows.StringToSid(machine.String() + "-424242")
	if localAdmin(unknown) {
		t.Fatal("an unknown account counts as an administrator")
	}
}

// legacyLayout recognises exactly the permissions 1.10.1 gave the folder.
func TestLegacyLayout(t *testing.T) {
	self := processUser()
	if self == nil {
		t.Skip("runs as SYSTEM")
	}
	mk := func(sddl string) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "WatchZit Agent")
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := windows.UTF16PtrFromString(dir)
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa))
		if err := windows.CreateDirectory(p, sa); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	me := self.String()
	base := "O:" + me + "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if o, ok := legacyLayout(mk(base + "(A;OICI;FA;;;" + me + ")")); !ok || !o.Equals(self) {
		t.Fatal("1.10.1's layout (SYSTEM, Administrators, its user) not recognised")
	}
	if _, ok := legacyLayout(mk(base)); !ok {
		t.Fatal("1.10.1's layout as the service not recognised")
	}
	for name, sddl := range map[string]string{
		"Users can read":   base + "(A;OICI;FA;;;" + me + ")(A;OICI;FR;;;BU)",
		"not protected":    "O:" + me + "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + ")",
		"no SYSTEM":        "O:" + me + "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + ")",
		"less than full":   "O:" + me + "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;" + me + ")",
		"a deny entry too": base + "(D;OICI;FW;;;WD)(A;OICI;FA;;;" + me + ")",
	} {
		if _, ok := legacyLayout(mk(sddl)); ok {
			t.Errorf("%s: taken for 1.10.1's layout", name)
		}
	}
}

// Elevated or as SYSTEM: the folder of an enrolled 1.10.1 agent with
// 1.10.1's permissions is taken over, also when its owner is no
// administrator (an account removed since); without the enrollment mark the
// same folder is moved aside and the mark cleared.
func TestAdoptLegacyElevated(t *testing.T) {
	if !privileged() {
		t.Skip("needs an elevated prompt or SYSTEM")
	}
	users, _ := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	mk := func() string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "WatchZit Agent")
		sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := windows.UTF16PtrFromString(dir)
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa))
		if err := windows.CreateDirectory(p, sa); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, configFile), []byte(`{"server_url":"https://wz.example:8444"}`), 0o600)
		for _, p := range []string{filepath.Join(dir, configFile), dir} {
			if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil); err != nil {
				t.Skipf("cannot give %s to Users here: %v", p, err)
			}
		}
		return dir
	}
	oldP := ProtectDir
	t.Cleanup(func() { ProtectDir = oldP })
	ProtectDir = func(string) error { return nil } // keep the test's own access

	dir := mk()
	cleared := fakeEnrollMark(t, true)
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if *cleared {
		t.Fatal("the enrollment mark was cleared")
	}
	if o, err := ownerOf(dir); err != nil || !trustedOwner(o) {
		t.Fatalf("folder owner after the take-over: %s %v", sidName(o), err)
	}
	if err := checkOwnFile(filepath.Join(dir, configFile)); err != nil {
		t.Fatalf("agent.json after the take-over: %v", err)
	}

	dir = mk()
	cleared = fakeEnrollMark(t, false)
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if !*cleared {
		t.Fatal("moved aside without clearing the mark")
	}
	if _, err := os.Stat(filepath.Join(dir, configFile)); err == nil {
		t.Fatal("a folder without the enrollment mark was taken over")
	}
}
