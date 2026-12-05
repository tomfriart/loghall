package main

import (
	"context"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// queryLogsUnbounded is the pre-windowing implementation of /api/logs: one
// global `sort by (id) desc limit N`. It is the reference the windowed
// search must reproduce exactly.
func queryLogsUnbounded(t *testing.T, db *Database, p map[string]string, limit int) []logEntry {
	t.Helper()
	qStr := strings.TrimSpace(lqlStar(buildLQL(p)) +
		fmt.Sprintf(" | sort by (id) desc limit %d", limit) + " | fields " + logColumns)
	out := make([]logEntry, 0)
	var mu sync.Mutex
	if err := db.runQuery(context.Background(), qStr, func(blk *logstorage.DataBlock) {
		e := blockEntries(blk)
		mu.Lock()
		out = append(out, e...)
		mu.Unlock()
	}); err != nil {
		t.Fatalf("reference query: %v", err)
	}
	return out
}

// seedWindowRows writes rows spread over the last 60 days: dense in the
// last hour, sparse further back. Rows are written in shuffled order within
// 60 s groups, so id order and _time order disagree by up to a minute
// (inside logsSlackNs), like parallel writers do in production.
func seedWindowRows(t *testing.T, db *Database) int {
	t.Helper()
	now := float64(time.Now().Unix())
	var all []logEntry
	add := func(ts float64, i int) {
		all = append(all, logEntry{
			ReceivedAt: ts,
			Host:       "host" + strconv.Itoa(i%4),
			App:        "app" + strconv.Itoa(i%3),
			Severity:   i % 8,
			Facility:   1,
			Proto:      "udp",
			SrcIP:      "10.0.0.1",
			Message:    fmt.Sprintf("message %d %s", i, map[bool]string{true: "needle", false: "hay"}[i%97 == 0]),
		})
	}
	i := 0
	for s := 0.0; s < 3600; s += 2 { // last hour: 1800 rows
		add(now-s, i)
		i++
	}
	for s := 3600.0; s < 60*86400; s += 1800 { // 60 days, every 30 min
		add(now-s, i)
		i++
	}
	// Group by 60 s bucket, shuffle within each group, write oldest first.
	rng := rand.New(rand.NewSource(1))
	groups := map[int64][]logEntry{}
	var keys []int64
	for _, e := range all {
		k := int64(e.ReceivedAt) / 60
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}
	for a := 0; a < len(keys); a++ { // sort keys ascending
		for b := a + 1; b < len(keys); b++ {
			if keys[b] < keys[a] {
				keys[a], keys[b] = keys[b], keys[a]
			}
		}
	}
	for _, k := range keys {
		g := groups[k]
		rng.Shuffle(len(g), func(x, y int) { g[x], g[y] = g[y], g[x] })
		if !db.writeBatch(context.Background(), g) {
			t.Fatal("writeBatch failed")
		}
	}
	want := int64(len(all))
	deadline := time.Now().Add(20 * time.Second)
	for db.countQuery(context.Background(), "*") < want {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d rows visible", db.countQuery(context.Background(), "*"), want)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return len(all)
}

func ids(es []logEntry) []int64 {
	out := make([]int64, len(es))
	for i, e := range es {
		out[i] = e.ID
	}
	return out
}

func sameIDs(a, b []logEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID {
			return false
		}
	}
	return true
}

func TestQueryLogsMatchesUnbounded(t *testing.T) {
	db := testDB(t)
	seedWindowRows(t, db)
	now := time.Now().Unix()

	cases := []map[string]string{
		{},
		{"host": "host1"},
		{"q": "needle"},
		{"q": "no-such-text"},
		{"severity": "3,4"},
		{"since": strconv.FormatInt(now-7*86400, 10)},
		{"since": strconv.FormatInt(now-40*86400, 10), "until": strconv.FormatInt(now-20*86400, 10)},
		{"until": strconv.FormatInt(now-10*86400, 10)},
		{"host": "host2", "q": "needle"},
	}
	for _, p := range cases {
		for _, limit := range []int{1, 50, 200, 1000} {
			got, err := db.queryLogs(context.Background(), p, limit)
			if err != nil {
				t.Fatalf("%v limit %d: %v", p, limit, err)
			}
			want := queryLogsUnbounded(t, db, p, limit)
			if !sameIDs(got, want) {
				t.Fatalf("%v limit %d: windowed %d rows %v…, reference %d rows %v…",
					p, limit, len(got), head(ids(got)), len(want), head(ids(want)))
			}
		}
	}
}

func head(x []int64) []int64 {
	if len(x) > 5 {
		return x[:5]
	}
	return x
}

// TestQueryLogsPagination walks before_id/before_ts pages and checks that
// every row is returned exactly once, newest first, and that the pages
// equal what the unbounded reference returns for the same cursor.
func TestQueryLogsPagination(t *testing.T) {
	db := testDB(t)
	total := seedWindowRows(t, db)

	for _, filter := range []map[string]string{{}, {"host": "host3"}} {
		seen := map[int64]bool{}
		var lastID int64
		var lastTs float64
		pages := 0
		for {
			p := map[string]string{}
			for k, v := range filter {
				p[k] = v
			}
			if lastID != 0 {
				p["before_id"] = strconv.FormatInt(lastID, 10)
				p["before_ts"] = strconv.FormatFloat(lastTs, 'f', -1, 64)
			}
			got, err := db.queryLogs(context.Background(), p, 200)
			if err != nil {
				t.Fatal(err)
			}
			want := queryLogsUnbounded(t, db, p, 200)
			if !sameIDs(got, want) {
				t.Fatalf("page %d %v: windowed differs from reference", pages, filter)
			}
			if len(got) == 0 {
				break
			}
			for _, e := range got {
				if seen[e.ID] {
					t.Fatalf("id %d returned twice", e.ID)
				}
				if lastID != 0 && e.ID >= lastID {
					t.Fatalf("id %d not below cursor %d", e.ID, lastID)
				}
				seen[e.ID] = true
			}
			lastID, lastTs = got[len(got)-1].ID, got[len(got)-1].ReceivedAt
			pages++
		}
		want := total
		if filter["host"] != "" {
			want = int(db.countQuery(context.Background(), `host:"`+filter["host"]+`"`))
		}
		if len(seen) != want {
			t.Fatalf("%v: paged %d rows, want %d", filter, len(seen), want)
		}
	}
}

func TestDataBytesCached(t *testing.T) {
	db := testDB(t)
	deadline := time.Now().Add(5 * time.Second)
	for db.dataBytes.Load() < 0 {
		if time.Now().After(deadline) {
			t.Fatal("sizeLoop never stored a value")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if db.DataBytes() <= 0 {
		t.Fatalf("DataBytes = %d, want > 0 (meta.db exists)", db.DataBytes())
	}
}
