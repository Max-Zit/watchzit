//go:build !windows

package agent

import "os"

// On Linux and other systems the data directory lives under /var/lib,
// where only root creates directories.

func trustDir(string) (string, error) { return "", nil }

func makeDataDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func checkOwnFile(string) error { return nil }
