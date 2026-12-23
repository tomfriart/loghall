package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
)

// Unraid's convention: containers run as nobody:users (99:100), set with
// PUID/PGID.
const (
	defaultPUID = 99
	defaultPGID = 100
)

// runAsUser decides whom to run as. Started as root (the image's default),
// loghall drops to PUID/PGID; PUID=0 keeps root. Started as another user
// (docker --user), there is nothing to change.
func runAsUser(euid int, getenv func(string) string) (uid, gid int, drop bool, err error) {
	if euid != 0 {
		return 0, 0, false, nil
	}
	id := func(name string, def int) (int, error) {
		v := getenv(name)
		if v == "" {
			return def, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("%s=%q: want a numeric id", name, v)
		}
		return n, nil
	}
	if uid, err = id("PUID", defaultPUID); err != nil {
		return 0, 0, false, err
	}
	if gid, err = id("PGID", defaultPGID); err != nil {
		return 0, 0, false, err
	}
	return uid, gid, uid != 0, nil
}

// switchUser gives the data (and backup) folders to the run user and drops
// root. It runs before any file or socket is opened, so a fresh folder that
// Docker created as root just works.
func switchUser(cfg config) error {
	uid, gid, drop, err := runAsUser(os.Geteuid(), os.Getenv)
	if err != nil || !drop {
		return err
	}
	dirs := []string{cfg.DataDir}
	if cfg.BackupDir != "" && !isWithin(cfg.BackupDir, cfg.DataDir) {
		dirs = append(dirs, cfg.BackupDir)
	}
	for _, d := range dirs {
		if err := ownTree(d, uid, gid); err != nil {
			// e.g. NFS with root squash: carry on; opening the files will
			// report the real problem if there is one
			log.Printf("could not give %s to %d:%d: %v", d, uid, gid, err)
		}
	}
	if err := dropPrivileges(uid, gid); err != nil {
		return fmt.Errorf("switch to uid %d gid %d: %w", uid, gid, err)
	}
	log.Printf("running as uid %d, gid %d", uid, gid)
	return nil
}
