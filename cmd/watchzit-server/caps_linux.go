package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// raiseCaps makes the permitted capabilities effective. The program in the
// container image carries ping (raw ICMP sockets for the network path) and
// ports below 1024 (syslog, traps) as permitted file capabilities without
// the effective bit, so the image still starts where a container is given
// fewer capabilities (only what it was given is raised then). Under systemd
// the service has them as ambient capabilities already.
//
// Capabilities belong to each thread, so the change is made on all threads
// of the program at once; threads started later inherit it.
func raiseCaps() {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if unix.Capget(&hdr, &data[0]) != nil {
		return
	}
	if data[0].Effective == data[0].Permitted && data[1].Effective == data[1].Permitted {
		return
	}
	data[0].Effective, data[1].Effective = data[0].Permitted, data[1].Permitted
	_, _, _ = syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0) // #nosec G103 -- the capset system call takes these pointers
}
