package main

import "syscall"

// dropPrivileges switches every thread of the process to uid:gid, keeping
// only the groups of runGroups (Go applies set*id to all threads on Linux).
func dropPrivileges(uid, gid int) error {
	current, _ := syscall.Getgroups()
	if err := syscall.Setgroups(runGroups(gid, current)); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}
