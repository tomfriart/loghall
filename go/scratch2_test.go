package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

func scratchStore(t *testing.T) *logstorage.Storage {
	stor := logstorage.MustOpenStorage(t.TempDir(), &logstorage.StorageConfig{
		Retention: 365 * 24 * time.Hour, FlushInterval: time.Second,
	})
	t.Cleanup(func() { stor.MustClose() })
	tid, err := logstorage.ParseTenantID("0:0")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	lr := logstorage.GetLogRows([]string{"host", "app"}, nil, nil, nil, "")
	for i := 0; i < 10; i++ {
		fields := []logstorage.Field{
			{Name: "host", Value: fmt.Sprintf("h%d", i%2)},
			{Name: "app", Value: "nginx"},
			{Name: "_msg", Value: fmt.Sprintf("Hello World Number %d", i)},
			{Name: "severity", Value: fmt.Sprintf("%d", i%4)},
			{Name: "id", Value: fmt.Sprintf("%d", 1000+i)},
		}
		lr.MustAdd(tid, now.Add(-time.Duration(i)*time.Minute).UnixNano(), fields, 2)
	}
	stor.MustAddRows(lr)
	logstorage.PutLogRows(lr)
	stor.DebugFlush()
	return stor
}

func scratchRun(t *testing.T, stor *logstorage.Storage, qStr string, fn func(*logstorage.DataBlock)) {
	t.Helper()
	q, err := logstorage.ParseQuery(qStr)
	if err != nil {
		t.Fatalf("ParseQuery(%q): %v", qStr, err)
	}
	tid, _ := logstorage.ParseTenantID("0:0")
	qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, q, false, nil)
	var mu sync.Mutex
	if err := stor.RunQuery(qctx, func(_ uint, blk *logstorage.DataBlock) {
		mu.Lock()
		defer mu.Unlock()
		fn(blk)
	}); err != nil {
		t.Fatalf("RunQuery(%q): %v", qStr, err)
	}
}

func TestScratchSemantics(t *testing.T) {
	stor := scratchStore(t)

	// 1. query with NO _time filter, pipes only
	n := 0
	scratchRun(t, stor, `* | sort by (id) desc limit 3`, func(blk *logstorage.DataBlock) { n += blk.RowsCount() })
	t.Logf("no-filter pipe-only query rows=%d", n)
	if n == 0 {
		t.Error("pipe-only query returned 0 rows")
	}

	// 1b. fully empty filter is rejected (expected)
	if _, err := logstorage.ParseQuery(""); err == nil {
		t.Error("empty query: expected parse error")
	} else {
		t.Logf("empty query rejected as expected: %v", err)
	}

	// 2. stats count() column name
	scratchRun(t, stor, `* | stats count()`, func(blk *logstorage.DataBlock) {
		for _, c := range blk.GetColumns(false) {
			t.Logf("count() cols: %s=%v", c.Name, c.Values)
		}
	})

	// 3. regex case-insensitive substring via the production builder
	for _, qq := range []string{"Hello World", "llo wor", "NUMBER 3", `with "quotes"`, `back\slash`} {
		qq := qq
		qStr := lqlRegexContains(qq)
		scratchRun(t, stor, qStr, func(blk *logstorage.DataBlock) {
			t.Logf("regex %q → %q rows=%d", qq, qStr, blk.RowsCount())
		})
	}

	// 4. sub-second step + negative offset in by clause
	now := time.Now()
	since := float64(now.Unix()) - 600
	stepNs := int64(37.5 * 1e9)
	q4 := fmt.Sprintf(`_time:>=<S> | stats by (_time:%dns offset %dns, severity) count()`, stepNs, int64(-since*1e9))
	// insert actual since as RFC3339
	sinceStr := time.Unix(0, int64(since*1e9)).UTC().Format(time.RFC3339Nano)
	q4 = `_time:>=` + sinceStr + fmt.Sprintf(` | stats by (_time:%dns offset %dns, severity) count()`, stepNs, int64(-since*1e9))
	scratchRun(t, stor, q4, func(blk *logstorage.DataBlock) {
		tn := blk.GetColumnByName("_time")
		sn := blk.GetColumnByName("severity")
		cn := blk.GetColumnByName("count(*)")
		t.Logf("offset-bucket _time=%v severity=%v count=%v", tn.Values, sn.Values, cn.Values)
	})

	// 5. ParseFilter variants for delete tasks
	wantErr := map[string]bool{"_time:*": true, "": true}
	for _, f := range []string{"*", "_time:*", "", "NOT host:\"h0\"", `host:"h0" NOT severity:1`} {
		_, err := logstorage.ParseFilter(f)
		if wantErr[f] {
			if err == nil {
				t.Errorf("ParseFilter(%q): expected error", f)
			} else {
				t.Logf("ParseFilter(%q) rejected (expected): %v", f, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseFilter(%q): %v", f, err)
		} else {
			t.Logf("ParseFilter(%q) ok", f)
		}
	}
	// 5b. query form `* | stats count()`
	scratchRun(t, stor, `* | stats count()`, func(blk *logstorage.DataBlock) {
		if col := blk.GetColumnByName("count(*)"); col != nil {
			t.Logf("star count=%v", col.Values)
		} else {
			t.Logf("star count columns=%v", blk.GetColumns(false))
		}
	})

	// 7. absolute RFC3339 time filter
	scratchRun(t, stor, `_time:>=`+sinceStr, func(blk *logstorage.DataBlock) {
		t.Logf("abs time filter rows=%d", blk.RowsCount())
	})

	// 8. stats by (host) with max/min
	scratchRun(t, stor, `* | stats by (host) count(), max(_time), min(severity)`, func(blk *logstorage.DataBlock) {
		for _, c := range blk.GetColumns(false) {
			t.Logf("host stats %s=%v", c.Name, c.Values)
		}
	})

	// 9. by (_time:1m) bucket value format
	scratchRun(t, stor, `_time:>=`+sinceStr+` | stats by (_time:60s, severity) count()`, func(blk *logstorage.DataBlock) {
		if tn := blk.GetColumnByName("_time"); tn != nil {
			t.Logf("minute buckets: %v", tn.Values[:min(3, len(tn.Values))])
		}
	})

	// OR + parens + quoted terms
	scratchRun(t, stor, `(severity:0 OR severity:1) host:"h0"`, func(blk *logstorage.DataBlock) {
		t.Logf("or-filter rows=%d", blk.RowsCount())
	})

	// numeric range on id string
	scratchRun(t, stor, `id:<1005 | sort by (id) desc limit 10`, func(blk *logstorage.DataBlock) {
		if c := blk.GetColumnByName("id"); c != nil {
			t.Logf("id:<1005 ids=%v", c.Values)
		}
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
