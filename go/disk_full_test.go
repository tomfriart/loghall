package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// lowDiskDB is a database whose data volume reports *free bytes left of 1 TB.
func lowDiskDB(t *testing.T, free *atomic.Int64) *Database {
	t.Helper()
	db := rawDB(t, config{})
	db.diskUsage = func() (int64, int64, error) { return 1 << 40, free.Load(), nil }
	return db
}

func ingestN(db *Database, n int) {
	for i := 0; i < n; i++ {
		db.Ingest([]byte(syslogLine(14, "2026-01-01T00:00:00Z", "h", "a", fmt.Sprintf("m%d", i))), "udp", "10.0.0.1")
	}
}

// The storage engine crashes the whole process when the disk is full, so
// nothing may be written below the reserve. Messages wait in the queue and
// are stored once there is room again.
func TestMessagesWaitWhileTheDiskIsNearlyFull(t *testing.T) {
	var free atomic.Int64
	free.Store(1 << 20)
	db := lowDiskDB(t, &free)
	var writes atomic.Int64
	add := db.addRows
	db.addRows = func(lr *logstorage.LogRows) { writes.Add(1); add(lr) }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	db.writerLoop(ctx)

	ingestN(db, 5)
	time.Sleep(400 * time.Millisecond)
	if n := writes.Load(); n != 0 {
		t.Fatalf("%d writes to a nearly full disk, want none", n)
	}
	if n := db.Pending(); n != 5 {
		t.Fatalf("%d messages waiting, want 5", n)
	}
	if h := db.Health(); h.OK || !strings.Contains(h.Problem, "disk") || h.RowsLost != 0 {
		t.Fatalf("health while paused: %+v", h)
	}

	free.Store(1 << 39)
	waitRows(t, db, "*", 5)
	if n := db.rowsLost.Load(); n != 0 {
		t.Fatalf("%d rows lost, want 0", n)
	}
}

// Shutting down while the disk is still full must not hang, and what could
// not be stored is counted as lost.
func TestShutdownWithAFullDiskCountsLostMessages(t *testing.T) {
	var free atomic.Int64
	free.Store(1 << 20)
	db := lowDiskDB(t, &free)
	ctx, cancel := context.WithCancel(context.Background())
	db.writerLoop(ctx)
	ingestN(db, 7)
	time.Sleep(200 * time.Millisecond)
	cancel()
	if !waitTimeout(db.writerWG.Wait, 5*time.Second) {
		t.Fatal("writers did not stop")
	}
	if n := db.rowsLost.Load(); n != 7 {
		t.Fatalf("rows lost = %d, want 7", n)
	}
}

func TestMinFreeDiskIsConfigurable(t *testing.T) {
	t.Setenv("MIN_FREE_DISK", "2GiB")
	if got := loadConfig().MinFreeDisk; got != 2<<30 {
		t.Fatalf("MIN_FREE_DISK=2GiB: got %d", got)
	}
	db := rawDB(t, config{MinFreeDisk: 2 << 30})
	db.diskUsage = func() (int64, int64, error) { return 1 << 36, 1 << 30, nil }
	if h := db.Health(); h.OK {
		t.Fatal("1 GiB free with a 2 GiB reserve reported healthy")
	}
}

// Stored rows stay in memory for up to flushInterval before the storage
// engine writes them out, whether or not they still fit. So they count as
// used space, and a flood must not get far between two checks.
func TestRowsNotYetOnDiskCountAsUsedSpace(t *testing.T) {
	var free atomic.Int64
	free.Store(9 << 20) // 1 MiB above the reserve
	db := rawDB(t, config{MinFreeDisk: 8 << 20})
	db.diskUsage = func() (int64, int64, error) { return 1 << 40, free.Load(), nil }
	if !db.waitForDisk(context.Background()) || db.storePaused.Load() {
		t.Fatal("paused although there is room")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	noise := make([]byte, 6000)
	stored := 0
	for ; stored < 64; stored++ { // 64 batches of 1 MiB that barely compress
		batch := make([]logEntry, 130)
		for i := range batch {
			rand.Read(noise)
			batch[i] = logEntry{Host: "h", App: "a", Severity: 6, Proto: "udp", Message: base64.StdEncoding.EncodeToString(noise)}
		}
		if !db.writeBatch(ctx, batch) {
			break
		}
	}
	if stored > 8 {
		t.Fatalf("%d MiB stored with 9 MiB free and a reserve of 8 MiB", stored)
	}
	// once they are on disk they are part of the used space already
	if !waitTimeout(func() { db.waitForDisk(context.Background()) }, 4*flushInterval) {
		t.Fatal("still paused after the rows were written out")
	}
}
