package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/connect"
)

// A console program (ssh) can write to its window and read from it, opened
// by the extension or by a watchzit: link. With redirected handles the
// window stays black.
func TestConsoleProgramHasItsWindow(t *testing.T) {
	t.Run("extension", func(t *testing.T) {
		consoleProbe(t, func(prog string, args []string) error {
			return runAction(&connect.Action{Program: prog, Console: true, Args: args})
		})
	})
	t.Run("link", func(t *testing.T) { consoleProbe(t, start) })
}

func consoleProbe(t *testing.T, run func(prog string, args []string) error) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("no PowerShell here")
	}
	out := filepath.Join(t.TempDir(), "a b.txt") // a space: the arguments are quoted
	script := filepath.Join(t.TempDir(), "probe.ps1")
	if err := os.WriteFile(script, []byte(`param($out)
$r = "$([Console]::IsInputRedirected) $([Console]::IsOutputRedirected) $([Console]::IsErrorRedirected)"
[IO.File]::WriteAllText("$out.part", $r)
[IO.File]::Move("$out.part", $out)
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(ps, []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, out}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if b, err := os.ReadFile(out); err == nil {
			if got := strings.TrimSpace(string(b)); got != "False False False" {
				t.Fatalf("input, output, errors redirected: %s", got)
			}
			return
		}
	}
	t.Fatal("the program did not run")
}
