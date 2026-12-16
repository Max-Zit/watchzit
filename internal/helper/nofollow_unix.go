//go:build !windows

package helper

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// noFollow makes OpenFile refuse a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// nonBlock keeps an open from hanging on a FIFO planted in place of a file.
const nonBlock = syscall.O_NONBLOCK

// ownedBy reports whether fi belongs to root or to the owner of ref (the
// console's data directory, i.e. the watchzit user).
func ownedBy(fi, ref os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	rst, rok := ref.Sys().(*syscall.Stat_t)
	return ok && rok && (st.Uid == 0 || st.Uid == rst.Uid)
}

// lockFile takes an exclusive lock on path (created root-only, never through
// a link), waiting for another helper run to finish.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|noFollow, 0o600) // #nosec G304 -- fixed path in /run
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX) // #nosec G115 -- a file descriptor
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
