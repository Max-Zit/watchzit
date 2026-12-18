//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The agent's data folder (ProgramData\WatchZit Agent) holds its private
// key and the server it trusts, and the service reads and runs files from
// it as SYSTEM. Any local user may create folders in ProgramData, and the
// owner of a folder can always change its permissions, so a folder made
// before the installation by someone else is never used: it is moved aside
// and made anew, owned by SYSTEM (the service) or Administrators (an
// elevated prompt), with access for those two only.

// runsAsSystem reports the agent running as LocalSystem (the service).
func runsAsSystem() bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// privileged reports the service or an elevated prompt. Only then are
// owners checked and set: a plain user's run (a test) owns its folders and
// could not give them to SYSTEM anyway.
func privileged() bool {
	return runsAsSystem() || windows.GetCurrentProcessToken().IsElevated()
}

// processUser is the user the agent runs as, unless that is SYSTEM: it
// keeps access to the folder it made (an elevated prompt, a test run).
func processUser() *windows.SID {
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && !tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return tu.User.Sid
	}
	return nil
}

// ownerSID is the owner the agent gives its folder: SYSTEM for the
// service, Administrators for an elevated prompt, nil (leave it) otherwise.
func ownerSID() *windows.SID {
	var kind windows.WELL_KNOWN_SID_TYPE
	switch {
	case runsAsSystem():
		kind = windows.WinLocalSystemSid
	case windows.GetCurrentProcessToken().IsElevated():
		kind = windows.WinBuiltinAdministratorsSid
	default:
		return nil
	}
	s, err := windows.CreateWellKnownSid(kind)
	if err != nil {
		return nil
	}
	return s
}

// trustedOwner: SYSTEM, the Administrators group or one of its members (an
// administrator's elevated prompt can own what it made, and 1.10.1 made the
// folder and its files that way).
func trustedOwner(s *windows.SID) bool {
	return s != nil && (s.IsWellKnown(windows.WinLocalSystemSid) || s.IsWellKnown(windows.WinBuiltinAdministratorsSid) || localAdmin(s))
}

func ownerOf(path string) (*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	o, _, err := sd.Owner()
	return o, err
}

func sidName(s *windows.SID) string {
	if s == nil {
		return "nobody"
	}
	if acc, dom, _, err := s.LookupAccount(""); err == nil {
		if dom != "" {
			return dom + `\` + acc
		}
		return acc
	}
	return s.String()
}

// isReparse reports a junction, symbolic link or other reparse point.
func isReparse(fi os.FileInfo) bool {
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return true
	}
	a, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// dirProblem says why an existing data folder must not be used ("" when
// it may): a reparse point, not a folder, or (privileged) an owner other
// than SYSTEM or Administrators.
func dirProblem(dir string) string {
	fi, err := os.Lstat(dir) // #nosec G304 -- the agent's own data folder
	if err != nil {
		return err.Error()
	}
	if isReparse(fi) {
		return "it is a junction or link"
	}
	if !fi.IsDir() {
		return "it is not a folder"
	}
	if !privileged() {
		return ""
	}
	o, err := ownerOf(dir)
	if err != nil {
		return "its owner cannot be read: " + err.Error()
	}
	if !trustedOwner(o) {
		return "it is owned by " + sidName(o)
	}
	return ""
}

// trustDir moves an existing data folder that must not be used aside (a
// rename with a suffix, so nothing in it is read and nothing is lost) and
// returns where it went ("" when nothing was moved). A folder moved aside
// takes the enrollment with it, so the registry mark the installer reads
// is cleared too. An enrolled 1.10.1 folder is adopted instead (adoptLegacy).
func trustDir(dir string) (string, error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	why := dirProblem(dir)
	if why == "" {
		return "", nil
	}
	if adoptLegacy(dir) {
		return "", nil
	}
	aside := fmt.Sprintf("%s.untrusted-%s", dir, time.Now().UTC().Format("20060102-150405"))
	if err := os.Rename(dir, aside); err != nil {
		return "", fmt.Errorf("%s cannot be used (%s) and cannot be moved aside: %w", dir, why, err)
	}
	// the enrollment went with it: the next installer run asks for a code
	clearEnrolled()
	return aside + " (" + why + ")", nil
}

// dataDirSD is the data folder's protected descriptor: full control for
// SYSTEM, Administrators and the agent's own user (when not SYSTEM),
// nothing inherited from ProgramData; the owner when one is given.
func dataDirSD(owner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	sddl := ""
	if owner != nil {
		sddl = "O:" + owner.String()
	}
	sddl += "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if u := processUser(); u != nil {
		sddl += "(A;OICI;FA;;;" + u.String() + ")"
	}
	return windows.SecurityDescriptorFromString(sddl)
}

// makeDataDir creates a missing data folder already protected (there is
// no moment in which it inherits "Users: create files" from ProgramData).
// An existing one is used only when it may be: one that appeared after
// trustDir, or someone else's made in between, is refused.
func makeDataDir(dir string) error {
	if _, err := os.Lstat(dir); err == nil {
		if why := dirProblem(dir); why != "" {
			return fmt.Errorf("%s cannot be used (%s); remove it and start the agent again", dir, why)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil { // #nosec G301 -- only missing parents (ProgramData exists); the data folder itself is protected
		return err
	}
	sd, err := dataDirSD(ownerSID())
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa)) // #nosec G103 G115 -- Win32 structure size
	if err := windows.CreateDirectory(p, sa); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if why := dirProblem(dir); why != "" {
				return fmt.Errorf("%s cannot be used (%s); remove it and start the agent again", dir, why)
			}
			return nil
		}
		return err
	}
	return nil
}

// protectDir gives only SYSTEM, Administrators (and the agent's own user
// when it is not SYSTEM) access, nothing inherited, and sets the owner
// too: an owner keeps the right to change the permissions.
func protectDir(dir string) error {
	owner := ownerSID()
	sd, err := dataDirSD(nil)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil)
}

// checkOwnFile refuses agent.json, agent.key or a pending enrollment that
// is not a plain file, or (privileged) is not owned by SYSTEM or
// Administrators: someone else could have planted it (another server, a
// known key). A missing file is fine.
func checkOwnFile(path string) error {
	fi, err := os.Lstat(path) // #nosec G304 -- fixed names in the data folder
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if isReparse(fi) || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file; the agent does not use it (remove it and enroll the agent again)", path)
	}
	if !privileged() {
		return nil
	}
	o, err := ownerOf(path)
	if err != nil {
		return fmt.Errorf("%s: owner cannot be read: %w", path, err)
	}
	if !trustedOwner(o) {
		return fmt.Errorf("%s is owned by %s, not SYSTEM or Administrators; the agent does not use it (remove it and enroll the agent again)", path, sidName(o))
	}
	return nil
}
