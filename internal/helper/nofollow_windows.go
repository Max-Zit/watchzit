//go:build windows

package helper

import (
	"os"
	"os/exec"
)

// The helper runs only on Linux; these let the tests run on Windows.
const nonBlock = 0

func asOwner(*exec.Cmd, string) error { return nil }

func ownedBy(_, _ os.FileInfo) bool { return true }

func lockFile(string) (func(), error) { return func() {}, nil }
