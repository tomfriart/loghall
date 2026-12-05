package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

func TestScratchFiltersAndStats(t *testing.T) {
	stor := logstorage.MustOpenStorage(t.TempDir(), &logstorage.StorageConfig{
		Retention: 365 * 24 * time.Hour, FlushInterval: time.Second,
	})
	defer stor.MustClose()
	tid, err := logstorage.ParseTenantID("0:0")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	lr := logstorage.GetLogRows([]string{"host", "app"}, nil, nil, nil, "")
	for i := 0; i < 6; i++ {
		fields := []logstorage.Field{
			{Name: "host", Value: fmt.Sprintf("h%d", i%2)},
			{Name: "app", Value: "nginx"},
			{Name: "_msg", Value: fmt.Sprintf("hello world %d", i)},
			{Name: "severity", Value: fmt.Sprintf("%d", i%4)},
			{Name: "id", Value: fmt.Sprintf("%d", 1000+i)},
		}
		lr.MustAdd(tid, now.Add(-time.Duration(i)*time.Hour).UnixNano(), fields, 2)
	}
	stor.MustAddRows(lr)
	logstorage.PutLogRows(lr)
	stor.DebugFlush()

	run := func(qStr string) (cols []string, rows int) {
		t.Helper()
		q, err := logstorage.ParseQuery(qStr)
		if err != nil {
			t.Fatalf("ParseQuery(%q): %v", qStr, err)
		}
		qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
			[]logstorage.TenantID{tid}, q, false, nil)
		var mu = make(chan []string, 16)
		if err := stor.RunQuery(qctx, func(_ uint, blk *logstorage.DataBlock) {
			names := blk.GetColumns(false)
			var strs []string
			for _, c := range names {
				strs = append(strs, c.Name)
			}
			select {
			case mu <- strs:
			default:
			}
		}); err != nil {
			t.Fatalf("RunQuery(%q): %v", qStr, err)
		}
		select {
		case cols = <-mu:
		default:
		}
		return cols, 0
	}
	_ = run

	// ParseFilter variants
	wantErr := map[string]bool{"_time:*": true, "": true}
	for _, f := range []string{"*", "_time:*", "", "host:h0", "NOT host:h0", "severity:0 NOT host:h0"} {
		_, err := logstorage.ParseFilter(f)
		if wantErr[f] {
			if err == nil {
				t.Errorf("ParseFilter(%q): expected error", f)
			} else {
				t.Logf("ParseFilter(%q) rejected (expected): %v", f, err)
			}
		} else if err != nil {
			t.Errorf("ParseFilter(%q) err: %v", f, err)
		} else {
			t.Logf("ParseFilter(%q) ok", f)
		}
	}

	// count() output column
	runCols := func(qStr string) []string {
		q, err := logstorage.ParseQuery(qStr)
		if err != nil {
			t.Fatalf("ParseQuery(%q): %v", qStr, err)
		}
		qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
			[]logstorage.TenantID{tid}, q, false, nil)
		var got [][]logstorage.BlockColumn
		var mu sync.Mutex
		if err := stor.RunQuery(qctx, func(_ uint, blk *logstorage.DataBlock) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, blk.GetColumns(false))
		}); err != nil {
			t.Fatalf("RunQuery(%q): %v", qStr, err)
		}
		if len(got) > 0 {
			var names []string
			for _, c := range got[0] {
				names = append(names, c.Name)
			}
			t.Logf("q=%q blocks=%d cols=%v", qStr, len(got), names)
			return names
		}
		t.Logf("q=%q blocks=0", qStr)
		return nil
	}
	runCols(`* | stats count()`)
	runCols(`* | stats by (severity) count()`)
	runCols(`_time:30d | stats by (_time:1h) count()`)
	runCols(`_time:30d | stats by (_time:1h, severity) count()`)
	runCols(`_time:30d | sort by (id) desc limit 3`)
	// known-invalid forms: sort-by-aggregate-alias and unseparated aggregates
	for _, bad := range []string{
		`_time:30d | stats count() | sort by (count(*)) desc`,
		`_time:30d | stats by (host) count() min(severity) max(_time) | sort by (max(_time)) desc`,
	} {
		if _, err := logstorage.ParseQuery(bad); err == nil {
			t.Errorf("expected ParseQuery error for %q", bad)
		} else {
			t.Logf("ParseQuery(%q) rejected (expected): %v", bad, err)
		}
	}
	// numeric sort values order
	q := `_time:30d | sort by (id) desc limit 6`
	pq, err := logstorage.ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, pq, false, nil)
	var ids []string
	var idsMu sync.Mutex
	_ = stor.RunQuery(qctx, func(_ uint, blk *logstorage.DataBlock) {
		if c := blk.GetColumnByName("id"); c != nil {
			idsMu.Lock()
			defer idsMu.Unlock()
			ids = append(ids, c.Values...)
		}
	})
	t.Logf("id desc order: %v", ids)

	// stats by (_time:1h) _time values
	q2 := `_time:30d | stats by (_time:1h) count()`
	pq2, err := logstorage.ParseQuery(q2)
	if err != nil {
		t.Fatal(err)
	}
	qctx2 := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, pq2, false, nil)
	_ = stor.RunQuery(qctx2, func(_ uint, blk *logstorage.DataBlock) {
		if c := blk.GetColumnByName("_time"); c != nil {
			t.Logf("_time buckets: %v", c.Values)
		}
		if c := blk.GetColumnByName("count(*)"); c != nil {
			t.Logf("counts: %v", c.Values)
		}
	})
}
