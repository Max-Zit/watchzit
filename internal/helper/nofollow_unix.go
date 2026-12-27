//go:build !windows

package helper

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// nonBlock keeps an open from hanging on a FIFO planted in place of a file.
const nonBlock = syscall.O_NONBLOCK

// ownedBy reports whether fi belongs to root or to the owner of ref (the
// console's data directory, i.e. the watchzit user).
func ownedBy(fi, ref os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	rst, rok := ref.Sys().(*syscall.Stat_t)
	return ok && rok && (st.Uid == 0 || st.Uid == rst.Uid)
}

// asOwner has a program run by root run as the user who owns dir (the
// console's data directory, i.e. the watchzit user), with that user's
// groups and home folder. It is root's own when dir is.
func asOwner(cmd *exec.Cmd, dir string) error {
	cmd.Dir = "/"
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the owner of " + dir + " is unknown")
	}
	home := dir
	cred := &syscall.Credential{Uid: st.Uid, Gid: st.Gid, Groups: []uint32{}}
	if u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil {
		if u.HomeDir != "" {
			home = u.HomeDir
		}
		ids, _ := u.GroupIds()
		for _, s := range ids {
			if g, err := strconv.ParseUint(s, 10, 32); err == nil {
				cred.Groups = append(cred.Groups, uint32(g))
			}
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+home)
	if os.Geteuid() == 0 && st.Uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	return nil
}

// lockFile takes an exclusive lock on path (created root-only, never through
// a link), waiting for another helper run to finish.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- fixed path in /run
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
