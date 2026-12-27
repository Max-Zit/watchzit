package main

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust       = windows.NewLazySystemDLL("wintrust.dll")
	procProvData   = wintrust.NewProc("WTHelperProvDataFromStateData")
	procProvSigner = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	procProvCert   = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

// provCert is the start of CRYPT_PROVIDER_CERT.
type provCert struct {
	_    uint32 // its size
	cert *windows.CertContext
}

// signedBy tells whether a program carries a valid Authenticode signature
// of a company whose certificate has this name (lower case, a part of it).
// Windows checks the signature and its chain (revocation is not asked: it
// would make every start wait for the internet).
func signedBy(path, company string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	file := windows.WinTrustFileInfo{FilePath: p}
	file.Size = uint32(unsafe.Sizeof(file))
	data := windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file), StateAction: windows.WTD_STATEACTION_VERIFY} // #nosec G103 -- the Windows API wants a pointer
	data.Size = uint32(unsafe.Sizeof(data))
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	}()
	if err != nil {
		return false
	}
	prov, _, _ := procProvData.Call(uintptr(data.StateData))
	if prov == 0 {
		return false
	}
	signer, _, _ := procProvSigner.Call(prov, 0, 0, 0)
	if signer == 0 {
		return false
	}
	r, _, _ := procProvCert.Call(signer, 0)
	if r == 0 {
		return false
	}
	pc := *(**provCert)(unsafe.Pointer(&r)) // #nosec G103 -- the address Windows returned
	if pc.cert == nil {
		return false
	}
	name := make([]uint16, 512)
	n := windows.CertGetNameString(pc.cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], uint32(len(name))) // #nosec G115 -- 512
	if n <= 1 {
		return false
	}
	got := strings.ToLower(windows.UTF16ToString(name))
	return strings.Contains(strings.ReplaceAll(got, "ī", "i"), company)
}
