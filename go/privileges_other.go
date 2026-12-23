//go:build !linux

package main

import (
	"errors"
	"runtime"
)

func dropPrivileges(uid, gid int) error {
	return errors.New("switching user is not supported on " + runtime.GOOS)
}
