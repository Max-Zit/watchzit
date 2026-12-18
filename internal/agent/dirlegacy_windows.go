//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// An upgrade from 1.10.1 must not lose a legitimate enrollment. 1.10.1
// made the data folder with whatever owner the process had (SYSTEM for the
// service, Administrators or the administrator's own account for an
// elevated prompt) and then gave it a protected DACL for SYSTEM and
// Administrators (and the account that ran it). Such a folder is used:
// an owner that is a member of the local Administrators group counts as
// trusted (trustedOwner), and a folder of an enrolled agent (the registry
// mark only administrators can write) whose DACL is exactly that layout is
// taken over even when its owner can no longer be resolved (an account
// removed since).

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetUserGetLocalGroups   = netapi32.NewProc("NetUserGetLocalGroups")

	adminMu    sync.Mutex
	adminKnown = map[string]bool{} // SIDs found to be administrators
)

const (
	maxPreferredLength = 0xFFFFFFFF
	lgIncludeIndirect  = 1
	fileAllAccess      = 0x1F01FF // FILE_ALL_ACCESS, "FA" in SDDL
	enrolledKey        = `SOFTWARE\MaxZit\WatchZit Agent`
)

// clearEnrolled removes the registry mark the installer reads (tests
// replace it).
var clearEnrolled = func() { markEnrolled(false) }

// enrolledMarked reports the registry mark of an enrolled agent (tests
// replace it).
var enrolledMarked = func() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, enrolledKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue("Enrolled")
	return err == nil && v == "1"
}

// localAdmin reports a member of the local Administrators group, directly
// or through a (domain) group. Positive answers are remembered.
func localAdmin(s *windows.SID) bool {
	if s == nil {
		return false
	}
	key := s.String()
	adminMu.Lock()
	known := adminKnown[key]
	adminMu.Unlock()
	if known {
		return true
	}
	name, err := adminsGroupName()
	if err != nil {
		return false
	}
	if !directAdmin(s, name) && !indirectAdmin(s, name) {
		return false
	}
	adminMu.Lock()
	adminKnown[key] = true
	adminMu.Unlock()
	return true
}

// adminsGroupName is the (localized) name of BUILTIN\Administrators.
func adminsGroupName() (string, error) {
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return "", err
	}
	name, _, _, err := ba.LookupAccount("")
	return name, err
}

// directAdmin: s is one of the group's own members (works offline, also
// for an account whose name cannot be looked up).
func directAdmin(s *windows.SID, group string) bool {
	g, err := windows.UTF16PtrFromString(group)
	if err != nil {
		return false
	}
	var buf *byte
	var read, total uint32
	var resume uintptr
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&buf)), maxPreferredLength, // #nosec G103 -- Win32 call
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume))) // #nosec G103 -- Win32 call
	if buf != nil {
		defer func() { _ = windows.NetApiBufferFree(buf) }()
	}
	if r != 0 || buf == nil {
		return false
	}
	// LOCALGROUP_MEMBERS_INFO_0: one SID pointer each
	for _, m := range unsafe.Slice((**windows.SID)(unsafe.Pointer(buf)), read) { // #nosec G103 -- the API's array
		if m != nil && s.Equals(m) {
			return true
		}
	}
	return false
}

// indirectAdmin: a user account that belongs to the group through another
// group (Domain Admins, for one).
func indirectAdmin(s *windows.SID, group string) bool {
	acc, dom, typ, err := s.LookupAccount("")
	if err != nil || typ != windows.SidTypeUser {
		return false
	}
	user := acc
	if dom != "" {
		user = dom + `\` + acc
	}
	u, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return false
	}
	var buf *byte
	var read, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(u)), 0, lgIncludeIndirect, uintptr(unsafe.Pointer(&buf)), maxPreferredLength, // #nosec G103 -- Win32 call
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total))) // #nosec G103 -- Win32 call
	if buf != nil {
		defer func() { _ = windows.NetApiBufferFree(buf) }()
	}
	if r != 0 || buf == nil {
		return false
	}
	// LOCALGROUP_USERS_INFO_0: one name pointer each
	for _, n := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read) { // #nosec G103 -- the API's array
		if n != nil && strings.EqualFold(windows.UTF16PtrToString(n), group) {
			return true
		}
	}
	return false
}

// legacyLayout reports the DACL 1.10.1 gave the data folder: protected,
// full control for SYSTEM and Administrators, and for nobody else but the
// folder's owner; it returns that owner.
func legacyLayout(dir string) (*windows.SID, bool) {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil, false
	}
	ctrl, _, err := sd.Control()
	if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
		return nil, false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil { // no DACL: everyone has access
		return nil, false
	}
	var sy, ba bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return nil, false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != fileAllAccess {
			return nil, false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			sy = true
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			ba = true
		case sid.Equals(owner):
		default:
			return nil, false
		}
	}
	if !sy || !ba {
		return nil, false
	}
	return owner, true
}

// adoptLegacy takes over the data folder of an enrolled 1.10.1 agent whose
// owner is not (or no longer) trusted but whose DACL is exactly what
// 1.10.1 set: the folder and its agent files owned by that same owner are
// given to SYSTEM (or Administrators). Only privileged, only with the
// registry mark of an enrolled agent, never a junction. Reports whether
// the folder is usable now.
func adoptLegacy(dir string) bool {
	if !privileged() || !enrolledMarked() {
		return false
	}
	fi, err := os.Lstat(dir) // #nosec G304 -- the agent's own data folder
	if err != nil || isReparse(fi) || !fi.IsDir() {
		return false
	}
	old, ok := legacyLayout(dir)
	if !ok || trustedOwner(old) {
		return false
	}
	to := ownerSID()
	if to == nil {
		return false
	}
	if windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, to, nil, nil, nil) != nil {
		return false
	}
	for _, name := range []string{configFile, keyFile, pendingFile} {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p) // #nosec G304 -- fixed names in the data folder
		if err != nil || isReparse(fi) || !fi.Mode().IsRegular() {
			continue // checkOwnFile decides on these
		}
		if o, err := ownerOf(p); err == nil && o.Equals(old) {
			_ = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, to, nil, nil, nil)
		}
	}
	if dirProblem(dir) != "" {
		return false
	}
	noteLog(dir, "the data folder of the enrolled agent was owned by "+sidName(old)+"; it was taken over (its permissions were already the agent's own)")
	return true
}
