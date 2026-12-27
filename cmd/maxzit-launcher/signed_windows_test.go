package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Only a program with a whole signature of the right company counts.
func TestSignedBy(t *testing.T) {
	edge := firstExisting(`%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe`, `%ProgramFiles%\Microsoft\Edge\Application\msedge.exe`)
	if edge == "" {
		t.Skip("no signed program here")
	}
	if !signedBy(edge, "microsoft corporation") {
		t.Fatal("a signed program is refused")
	}
	if signedBy(edge, "mikrotikls") {
		t.Fatal("another company's signature counts")
	}
	b, err := os.ReadFile(edge)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	changed := filepath.Join(t.TempDir(), "msedge.exe")
	if err := os.WriteFile(changed, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if signedBy(changed, "microsoft corporation") {
		t.Fatal("a changed program counts as signed")
	}
	plain := filepath.Join(t.TempDir(), "winbox64.exe")
	if err := os.WriteFile(plain, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if signedBy(plain, "mikrotikls") {
		t.Fatal("a program without a signature counts as signed")
	}
}
