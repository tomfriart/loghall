package main

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRetentionPlan(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	days := func(d int) float64 { return float64(now.Add(-time.Duration(d) * 24 * time.Hour).Unix()) }
	parts := []string{"20260901", "20261101", "20261108", "20261109", "20261209"}

	t.Run("no overrides: whole days only, no delete tasks", func(t *testing.T) {
		p := planRetention(now, 30, nil, nil, parts)
		if want := []string{"20260901", "20261101", "20261108"}; !reflect.DeepEqual(p.drop, want) {
			t.Fatalf("drop = %v, want %v", p.drop, want)
		}
		if len(p.tasks) != 0 {
			t.Fatalf("tasks = %+v, want none", p.tasks)
		}
	})

	t.Run("shorter host override: one task for that host", func(t *testing.T) {
		p := planRetention(now, 30, []hostRetention{{Host: "noisy", Days: 7}}, nil, parts)
		want := []deleteTier{{name: "host-noisy", cutoff: days(7), filter: `host:="noisy"`}}
		if !reflect.DeepEqual(p.tasks, want) {
			t.Fatalf("tasks = %+v, want %+v", p.tasks, want)
		}
		if len(p.drop) != 3 {
			t.Fatalf("drop = %v", p.drop)
		}
	})

	t.Run("longer host override keeps partitions, default tier becomes a task", func(t *testing.T) {
		p := planRetention(now, 30, []hostRetention{{Host: "keep", Days: 90}},
			[]sevRetention{{Severity: 7, Days: 3}}, parts)
		if p.maxDays != 90 {
			t.Fatalf("maxDays = %d", p.maxDays)
		}
		if want := []string{"20260901"}; !reflect.DeepEqual(p.drop, want) {
			t.Fatalf("drop = %v, want %v", p.drop, want)
		}
		want := []deleteTier{
			{name: "default", cutoff: days(30), filter: `NOT host:="keep" NOT severity:=7`},
			{name: "sev-7", cutoff: days(3), filter: `severity:=7 NOT host:="keep"`},
		}
		if !reflect.DeepEqual(p.tasks, want) {
			t.Fatalf("tasks = %+v\nwant %+v", p.tasks, want)
		}
	})
}

// seedAged writes one row per (host, age) with receive times in the past.
func seedAged(t *testing.T, db *Database, rows map[string][]time.Duration) int64 {
	t.Helper()
	var batch []logEntry
	now := time.Now()
	for host, ages := range rows {
		for _, age := range ages {
			batch = append(batch, logEntry{Host: host, App: "a", Severity: 6, Facility: 1,
				Message: "m", ReceivedAt: float64(now.Add(-age).UnixMicro()) / 1e6})
		}
	}
	if !db.writeBatch(context.Background(), batch) {
		t.Fatal("writeBatch failed")
	}
	waitRows(t, db, "*", int64(len(batch)))
	return int64(len(batch))
}

const day = 24 * time.Hour

func TestRetentionDropsExpiredPartitions(t *testing.T) {
	db := testDB(t)
	seedAged(t, db, map[string][]time.Duration{"a": {40 * day, 40 * day, time.Hour}, "b": {time.Hour}})
	old := time.Now().Add(-40 * day).UTC().Format("20060102")
	if !slices.Contains(db.storage.PartitionList(), old) {
		t.Fatalf("partition %s not created: %v", old, db.storage.PartitionList())
	}
	db.retentionDays.Store(30)
	db.purge()
	waitDeleteTasksIdle(t, db)

	waitCount(t, db, "*", 2)
	if slices.Contains(db.storage.PartitionList(), old) {
		t.Fatalf("expired partition %s still attached", old)
	}
	if _, err := os.Stat(filepath.Join(db.cfg.DataDir, "logstorage", "partitions", old)); !os.IsNotExist(err) {
		t.Fatalf("expired partition %s still on disk: %v", old, err)
	}
}

func TestRetentionLongerOverrideKeepsItsRows(t *testing.T) {
	db := testDB(t)
	seedAged(t, db, map[string][]time.Duration{
		"keep":  {100 * day, 40 * day, time.Hour},
		"other": {100 * day, 40 * day, time.Hour},
	})
	db.retentionDays.Store(30)
	if err := db.meta.HostRetentionSet("keep", 90); err != nil {
		t.Fatal(err)
	}
	db.purge()
	waitDeleteTasksIdle(t, db)
	waitCount(t, db, `host:="keep"`, 2)
	waitCount(t, db, `host:="other"`, 1)
	if old := time.Now().Add(-100 * day).UTC().Format("20060102"); slices.Contains(db.storage.PartitionList(), old) {
		t.Fatalf("partition %s older than every tier still attached", old)
	}
}

// TestRetentionAppliesWhenSettingsChange: lowering retention used to take
// effect only at the next 10-minute purge.
func TestRetentionAppliesWhenSettingsChange(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	seedAged(t, db, map[string][]time.Duration{"a": {40 * day, time.Hour}, "h": {3 * day, time.Hour}})

	post := func(path, body string) {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(body)))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	post("/api/settings", `{"retention_days":30}`)
	waitCount(t, db, `host:="a"`, 1)
	post("/api/retention/hosts", `{"host":"h","days":1}`)
	waitCount(t, db, `host:="h"`, 1)
}

// waitCount waits until filter matches exactly want rows (deletes are
// asynchronous, so counts above want are expected for a while).
func waitCount(t *testing.T, db *Database, filter string, want int64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		n := db.countQuery(context.Background(), filter)
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d rows, want %d", filter, n, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
