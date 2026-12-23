package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// A snapshot only copies on-disk parts and skips in-memory parts that a
// background merge is working on, so a backup taken while rows sit in
// memory and new rows keep arriving could miss them (even all of them).
// Before snapshotting, the backup holds new rows back and waits until every
// stored row is on disk; incoming messages queue meanwhile.
func TestQuiesceWritesFlushesAndHoldsNewRows(t *testing.T) {
	db := testDB(t)
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", fmt.Sprintf("seed %d", i)))
	}
	seedLogs(t, db, lines...) // queryable, but still in memory (1 s flush interval)

	resume, settled := db.quiesceWrites(5 * time.Second)
	resumed := false
	defer func() {
		if !resumed {
			resume()
		}
	}()
	if !settled {
		t.Fatal("storage did not settle within 5s")
	}
	var ss logstorage.StorageStats
	db.storage.UpdateStats(&ss)
	if ss.PendingRows != 0 || ss.InmemoryParts != 0 {
		t.Fatalf("while quiesced: %d pending rows, %d in-memory parts; want all on disk",
			ss.PendingRows, ss.InmemoryParts)
	}

	before := db.countQuery(context.Background(), "*")
	for i := 0; i < 10; i++ {
		db.Ingest([]byte(syslogLine(11, "2026-09-27T11:00:00Z", "live-01", "app", "during")), "udp", "10.0.0.2")
	}
	time.Sleep(300 * time.Millisecond)
	if got := db.countQuery(context.Background(), "*"); got != before {
		t.Fatalf("rows reached storage while quiesced: %d → %d", before, got)
	}

	resume()
	resumed = true
	waitRows(t, db, "*", before+10)
}

// Rows are flushed to disk every few seconds; a backup must not hold new
// messages back that long.
func TestQuiesceDoesNotWaitForTheFlushInterval(t *testing.T) {
	if flushInterval < 5*time.Second {
		t.Fatalf("flush interval is %s; every flush creates and syncs many small files, want at least 5s", flushInterval)
	}
	db := testDB(t)
	seedLogs(t, db, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "just stored"))
	start := time.Now()
	resume, settled := db.quiesceWrites(quiesceTimeout)
	defer resume()
	if d := time.Since(start); !settled || d > flushInterval/2 {
		t.Fatalf("settled=%v after %s, want well below the %s flush interval", settled, d, flushInterval)
	}
	if n := len(db.storage.PartitionSnapshotList()); n != 0 {
		t.Fatalf("%d snapshots left behind", n)
	}
}

func backupDirs(t *testing.T, db *Database) []string {
	t.Helper()
	des, err := os.ReadDir(db.cfg.BackupDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, de := range des {
		out = append(out, de.Name())
	}
	return out
}

// A failed backup left its half-copied folder on the disk; repeated tries
// on a full disk made it fuller each time.
func TestFailedBackupLeavesNothingBehind(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "one"))
	db.meta.Close() // copying meta.db now fails, after the logs were copied
	if _, err := db.backup(); err == nil {
		t.Fatal("backup without meta.db succeeded")
	}
	if left := backupDirs(t, db); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if n := len(db.storage.PartitionSnapshotList()); n != 0 {
		t.Errorf("%d snapshots left behind", n)
	}
}

// Interrupted backups (crash, power loss) are removed when the next one
// starts, not only after it succeeded: it may need their space.
func TestInterruptedBackupsAreRemovedFirst(t *testing.T) {
	db := testDB(t)
	stale := filepath.Join(db.cfg.BackupDir, "1000000000")
	other := filepath.Join(db.cfg.BackupDir, "photos")
	for _, d := range []string{stale, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	db.meta.Close() // this backup fails too
	if _, err := db.backup(); err == nil {
		t.Fatal("backup without meta.db succeeded")
	}
	if left := backupDirs(t, db); len(left) != 1 || left[0] != "photos" {
		t.Fatalf("backup dir holds %v, want only photos", left)
	}
}

func TestBackupIsRefusedWhenItWouldFillTheDisk(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "one"))
	db.backupDiskUsage = func() (int64, int64, error) { return 1 << 40, db.minFreeDisk + 100, nil }
	_, err := db.backup()
	if err == nil || !strings.Contains(err.Error(), "free") {
		t.Fatalf("backup into a nearly full disk: err = %v", err)
	}
	if left := backupDirs(t, db); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// A file that disappears while it is copied means the backup is not whole.
func TestCopyTreeReportsMissingFiles(t *testing.T) {
	if _, _, err := copyTree(nil, filepath.Join(t.TempDir(), "gone"), t.TempDir()); err == nil {
		t.Fatal("copying a missing folder succeeded")
	}
}

// Retention deletes a day together with its snapshot, so it must not run
// between taking the snapshots and copying them.
func TestBackupAndRetentionExcludeEachOther(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "one"))
	db.purgeMu.Lock() // a retention run is busy
	done := make(chan error, 1)
	go func() { _, err := db.backup(); done <- err }()
	select {
	case <-done:
		t.Error("backup ran during a retention run")
	case <-time.After(500 * time.Millisecond):
	}
	db.purgeMu.Unlock()
	if !t.Failed() {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// Stopping the server ends a running backup instead of closing the storage
// under it.
func TestShutdownStopsABackup(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "one"))
	db.stopOnce.Do(func() { close(db.stopCh) })
	if _, err := db.backup(); err == nil {
		t.Fatal("backup went on after the server was told to stop")
	}
	if left := backupDirs(t, db); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// A crash during a backup leaves hidden snapshots that keep deleted logs on
// the disk.
func TestLeftoverSnapshotsAreRemovedAtStart(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDatabase(config{DataDir: dir, RetentionDays: 90}, NewBroadcaster())
	if err != nil {
		t.Fatal(err)
	}
	db.writeBatch(context.Background(), []logEntry{{Host: "h", App: "a", Message: "m"}})
	if n := len(db.storage.PartitionSnapshotMustCreate("")); n == 0 {
		t.Fatal("no snapshot made")
	}
	db.Close()
	db2 := rawDB(t, config{DataDir: dir})
	if left := db2.storage.PartitionSnapshotList(); len(left) != 0 {
		t.Fatalf("snapshots kept after a restart: %v", left)
	}
}

// Folders like "2024" in a shared BACKUP_DIR are not backups and must never
// be cleaned up as such.
func TestNumberedFoldersOfOthersAreKept(t *testing.T) {
	db := testDB(t)
	theirs := filepath.Join(db.cfg.BackupDir, "2024")
	if err := os.MkdirAll(theirs, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := db.backup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(theirs); err != nil {
		t.Fatalf("folder 2024 was removed: %v", err)
	}
}
