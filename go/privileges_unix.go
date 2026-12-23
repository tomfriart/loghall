//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ownTree creates root if needed and makes every entry under it owned by
// uid:gid, changing only those that differ (symlinks themselves, not their
// targets; only root itself may be a link to the folder).
func ownTree(root string, uid, gid int) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	if target, err := filepath.EvalSymlinks(root); err == nil {
		root = target
	}
	var errs []error
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && int(st.Gid) == gid {
			return nil
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			errs = append(errs, err)
		}
		return nil
	})
	if len(errs) > 3 {
		errs = append(errs[:3], errors.New("…"))
	}
	return errors.Join(errs...)
}
