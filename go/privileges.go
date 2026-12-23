package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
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

// switchUser gives the data folder (and loghall's own backups) to the run
// user and drops root. It runs before any file or socket is opened, so a
// fresh folder that Docker created as root just works.
func switchUser(cfg config) error {
	uid, gid, drop, err := runAsUser(os.Geteuid(), os.Getenv)
	if err != nil || !drop {
		return err
	}
	// A failure here can be harmless (NFS with root squash): carry on;
	// opening the files will report the real problem if there is one.
	if err := ownTree(cfg.DataDir, uid, gid); err != nil {
		log.Printf("could not give %s to %d:%d: %v", cfg.DataDir, uid, gid, err)
	}
	ownBackups := cfg.BackupDir != "" && !isWithin(cfg.BackupDir, cfg.DataDir)
	if ownBackups {
		if err := ownBackupDir(cfg.BackupDir, uid, gid); err != nil {
			log.Printf("could not give %s to %d:%d: %v", cfg.BackupDir, uid, gid, err)
		}
	}
	if err := dropPrivileges(uid, gid); err != nil {
		if !errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("switch to uid %d gid %d: %w", uid, gid, err)
		}
		// cap_drop: ALL also takes away the right to switch users
		if !canWrite(cfg.DataDir) {
			return fmt.Errorf("the container may not switch to uid %d gid %d (%w) and cannot write to %s. "+
				"With cap_drop: ALL, start it as that user: --user %d:%d (compose: user: \"%d:%d\")",
				uid, gid, err, cfg.DataDir, uid, gid, uid, gid)
		}
		log.Printf("WARNING: the container may not switch to uid %d gid %d (%v): staying root. "+
			"Start it with --user %d:%d instead", uid, gid, err, uid, gid)
		return nil
	}
	log.Printf("running as uid %d, gid %d", uid, gid)
	if ownBackups && !canWrite(cfg.BackupDir) {
		log.Printf("WARNING: uid %d cannot write to the backup folder %s, so backups will fail. "+
			"It holds other files, so its owner was not changed; make it writable for uid %d or use an empty folder",
			uid, cfg.BackupDir, uid)
	}
	return nil
}

// ownBackupDir gives BACKUP_DIR to the run user. The folder can be shared
// with other programs: only loghall's own backups in it change hands, and
// the folder itself only if it holds nothing else.
func ownBackupDir(dir string, uid, gid int) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	shared := false
	for _, de := range des {
		if de.IsDir() && isBackupName(de.Name()) {
			errs = append(errs, ownTree(filepath.Join(dir, de.Name()), uid, gid))
		} else {
			shared = true
		}
	}
	if !shared {
		errs = append(errs, os.Chown(dir, uid, gid))
	}
	return errors.Join(errs...)
}

// runGroups are the groups to run with: gid plus those added to the
// container (docker --group-add), but not root's own group.
func runGroups(gid int, current []int) []int {
	groups := []int{gid}
	for _, g := range current {
		if g != 0 && !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	return groups
}

// canWrite reports whether files can be created in dir.
func canWrite(dir string) bool {
	f, err := os.CreateTemp(dir, ".loghall-*")
	if err != nil {
		return false
	}
	f.Close()
	return os.Remove(f.Name()) == nil
}
