package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// errBackupBusy is returned when a backup is already running.
var errBackupBusy = errors.New("backup already in progress")

// backup creates a consistent, restorable copy of the data under
// <BackupDir>/<unix-ts>/ (BackupDir defaults to <DataDir>/backups):
//
//  1. quiesceWrites + hardlinked partition snapshots: every row the
//     storage has accepted is in the backup. Intake keeps running; rows
//     arriving meanwhile wait in the ingest queue and land after the
//     snapshot point.
//  2. copy the snapshot trees + a consistent meta.db (bbolt Tx.WriteTo),
//     fsyncing every file
//  3. delete the snapshots, write backup.json LAST (completeness marker),
//     prune old and incomplete backups
//
// Snapshots hardlink immutable part files, so retention deletes racing the
// copy are safe.
func (db *Database) backup() (map[string]interface{}, error) {
	start := time.Now()

	if !db.backupRunning.CompareAndSwap(false, true) {
		return nil, errBackupBusy
	}
	defer db.backupRunning.Store(false)

	// Snapshot creation can panic (Must* helpers); recover so one failed
	// backup can never take the server down, and always clean up snapshots.
	var snapPaths []string
	err := func() (err error) {
		resume, settled := db.quiesceWrites(quiesceTimeout)
		defer resume()
		if !settled {
			log.Printf("backup: storage did not settle within %s; the newest rows may be missing", quiesceTimeout)
		}
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("partition snapshot: %v", r)
			}
		}()
		snapPaths = db.storage.PartitionSnapshotMustCreate("")
		return nil
	}()
	defer func() {
		for _, p := range snapPaths {
			if e := db.storage.PartitionSnapshotDelete(p); e != nil {
				log.Printf("backup: cannot delete snapshot %s: %v", p, e)
			}
		}
	}()
	if err != nil {
		return nil, err
	}

	// materialize: snapshot trees → backup dir (data-dir layout)
	dst := filepath.Join(db.cfg.BackupDir, strconv.FormatInt(time.Now().Unix(), 10))
	if err := os.RemoveAll(dst); err != nil { // same-second rerun
		return nil, err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return nil, err
	}
	var files int
	var bytes int64
	for _, sp := range snapPaths {
		// sp = .../logstorage/partitions/<YYYYMMDD>/snapshots/<name>
		day := filepath.Base(filepath.Dir(filepath.Dir(sp)))
		if len(day) != 8 {
			return nil, fmt.Errorf("unexpected snapshot path %q", sp)
		}
		f, b, err := copyTree(sp, filepath.Join(dst, "logstorage", "partitions", day))
		if err != nil {
			return nil, fmt.Errorf("copy snapshot %s: %w", sp, err)
		}
		files += f
		bytes += b
	}

	// consistent meta.db (settings, rules, views, alerts, overrides)
	mf, err := os.Create(filepath.Join(dst, "meta.db"))
	if err != nil {
		return nil, err
	}
	if err := db.meta.CopyTo(mf); err != nil {
		mf.Close()
		return nil, fmt.Errorf("meta.db snapshot: %w", err)
	}
	if err := syncClose(mf); err != nil {
		return nil, err
	}

	manifest := map[string]interface{}{
		"ok": true, "path": dst, "version": VERSION,
		"created_at":   time.Now().UTC().Format(time.RFC3339),
		"partitions":   len(snapPaths),
		"files":        files,
		"bytes":        bytes,
		"duration_ms":  time.Since(start).Milliseconds(),
		"layout":       "loghall-backup-v1",
		"restored_via": "replace data dir's logstorage/partitions + meta.db",
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	// manifest written last: its presence marks the backup complete
	jf, err := os.Create(filepath.Join(dst, "backup.json"))
	if err != nil {
		return nil, err
	}
	if _, err := jf.Write(mb); err != nil {
		jf.Close()
		return nil, err
	}
	if err := syncClose(jf); err != nil {
		return nil, err
	}
	syncDir(dst)
	syncDir(db.cfg.BackupDir)
	db.pruneBackups(7, dst)
	db.refreshSizes()
	manifest["backup_bytes"] = db.BackupBytes()
	return manifest, nil
}

// isBackupName: backups are named by unix seconds. Only such directories
// are ever pruned, so a shared BACKUP_DIR keeps everything else.
func isBackupName(name string) bool {
	_, err := strconv.ParseUint(name, 10, 64)
	return err == nil
}

// pruneBackups removes incomplete backups (no backup.json: interrupted by a
// crash or a full disk) other than current, then keeps the newest `keep`
// complete ones (names are unix seconds, so name order is age order).
func (db *Database) pruneBackups(keep int, current string) {
	dir := db.cfg.BackupDir
	des, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var complete []string
	for _, de := range des {
		if !de.IsDir() || !isBackupName(de.Name()) {
			continue
		}
		p := filepath.Join(dir, de.Name())
		if p != current {
			if _, err := os.Stat(filepath.Join(p, "backup.json")); err != nil {
				log.Printf("backup: removing incomplete backup %s", p)
				if err := os.RemoveAll(p); err != nil {
					log.Printf("backup prune %s: %v", p, err)
				}
				continue
			}
		}
		complete = append(complete, de.Name())
	}
	sort.Slice(complete, func(i, j int) bool {
		a, _ := strconv.ParseUint(complete[i], 10, 64)
		b, _ := strconv.ParseUint(complete[j], 10, 64)
		return a < b
	})
	for len(complete) > keep {
		if err := os.RemoveAll(filepath.Join(dir, complete[0])); err != nil {
			log.Printf("backup prune %s: %v", complete[0], err)
			break
		}
		complete = complete[1:]
	}
}

// copyTree recursively copies regular files from src to dst (merging into
// dst when it already exists), returning file and byte counts. A missing
// src is not an error: retention may detach a partition between snapshot
// creation and copy — that data is expired anyway.
func copyTree(src, dst string) (int, int64, error) {
	files := 0
	var bytes int64
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		rel, rerr := filepath.Rel(src, path)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		n, err := copyFile(path, target)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		files++
		bytes += n
		return nil
	})
	if err == nil {
		_ = filepath.WalkDir(dst, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				syncDir(path)
			}
			return nil
		})
	}
	return files, bytes, err
}

// copyFile writes src to dst and fsyncs it, preserving the source mode.
func copyFile(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return 0, err
	}
	n, cerr := io.Copy(out, in)
	if cerr != nil {
		out.Close()
		return n, cerr
	}
	if fi, err := in.Stat(); err == nil {
		_ = out.Chmod(fi.Mode().Perm())
	}
	return n, syncClose(out)
}

// syncClose flushes f to disk before closing it.
func syncClose(f *os.File) error {
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// syncDir makes a directory's entries durable (best effort).
func syncDir(path string) {
	if d, err := os.Open(path); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// quiesceTimeout bounds how long a backup holds new rows back. Rows in
// memory reach disk within the storage's 1 s flush interval.
const quiesceTimeout = 5 * time.Second

// quiesceWrites stops new rows from being added to storage and waits until
// every stored row is in an on-disk part, so a snapshot made before resume
// is called holds all of them. A snapshot copies only on-disk parts and
// skips in-memory parts that a background merge is working on, so without
// this a backup could miss rows that were already stored. Messages keep
// queueing meanwhile. settled is false if the wait timed out; resume must
// be called either way.
func (db *Database) quiesceWrites(timeout time.Duration) (resume func(), settled bool) {
	db.writeGate.Lock()
	held := true
	defer func() { // a panic below must not leave the writers blocked
		if held && recover() != nil {
			db.writeGate.Unlock()
			resume, settled = func() {}, false
		}
	}()
	deadline := time.Now().Add(timeout)
	for {
		db.storage.DebugFlush()
		var ss logstorage.StorageStats
		db.storage.UpdateStats(&ss)
		if ss.PendingRows == 0 && ss.InmemoryParts == 0 {
			settled = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	var once sync.Once
	return func() { once.Do(db.writeGate.Unlock) }, settled
}
