//go:build !windows

package checks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestScriptWithDeadFileServer: df waits for ever for a network file system
// whose server is gone; the script asks for local ones only, and for all
// only where df does not know -l.
func TestScriptWithDeadFileServer(t *testing.T) {
	for name, df := range map[string]string{
		"with -l":    `case "$*" in *-l*) echo "Filesystem 1024-blocks Used Available Capacity Mounted on"; echo "/dev/sda1 100 50 50 50% /";; *) sleep 60;; esac`,
		"without -l": `case "$*" in *-l*) echo "df: invalid option -- 'l'" >&2; exit 1;; *) echo "/dev/sda1 100 50 50 50% /";; esac`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "df"), []byte("#!/bin/sh\n"+df+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", sshScript)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		cmd.WaitDelay = time.Second
		out, _ := cmd.Output()
		cancel()
		parts := strings.Split(string(out), "@@")
		if len(parts) != 6 || !strings.Contains(parts[4], "/dev/sda1") || !strings.Contains(parts[5], "Linux") {
			t.Errorf("%s: %d parts: %q", name, len(parts), out)
		}
	}
}
