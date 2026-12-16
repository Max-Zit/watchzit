//go:build windows

package helper

import "os"

// The helper runs only on Linux; these let the tests run on Windows.
const (
	noFollow = 0
	nonBlock = 0
)

func ownedBy(_, _ os.FileInfo) bool { return true }

func lockFile(string) (func(), error) { return func() {}, nil }
