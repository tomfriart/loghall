package main

import "syscall"

// dropPrivileges switches every thread of the process to uid:gid, with gid
// as the only group (Go applies set*id to all threads on Linux).
func dropPrivileges(uid, gid int) error {
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}
