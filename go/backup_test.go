package main

import (
	"context"
	"fmt"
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
