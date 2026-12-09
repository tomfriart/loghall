package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// runQuery executes a LogsQL query. The storage invokes the callback
// concurrently from multiple readers — fn must synchronize its own state.
func (db *Database) runQuery(ctx context.Context, qStr string, fn func(*logstorage.DataBlock)) error {
	q, err := logstorage.ParseQuery(qStr)
	if err != nil {
		return fmt.Errorf("parse query %q: %w", qStr, err)
	}
	qctx := logstorage.NewQueryContext(ctx, &logstorage.QueryStats{},
		[]logstorage.TenantID{db.tenant}, q, false, nil)
	return db.storage.RunQuery(qctx, func(_ uint, blk *logstorage.DataBlock) {
		fn(blk)
	})
}

// totalTTL bounds how stale the header/dashboard "stored messages" total may
// be. Counting is cheap for logstorage (block headers carry row counts), and
// the cache keeps many open tabs from issuing one count each.
const totalTTL = 5 * time.Second

// TotalLogs returns the number of stored rows, read from storage itself.
// It replaced a hand-maintained counter that drifted from the real row count
// (asynchronous delete tasks, crashes between write and increment). Calls
// are single-flight; on a query error the last good value is returned.
func (db *Database) TotalLogs(ctx context.Context) int64 {
	db.totalMu.Lock()
	defer db.totalMu.Unlock()
	if !db.totalAt.IsZero() && time.Since(db.totalAt) < totalTTL {
		return db.totalVal
	}
	n, err := db.countQueryErr(ctx, "*")
	if err != nil {
		log.Printf("total count: %v", err)
		return db.totalVal
	}
	db.totalVal, db.totalAt = n, time.Now()
	return n
}

// invalidateTotal forces the next TotalLogs call to recount (after deletes).
func (db *Database) invalidateTotal() {
	db.totalMu.Lock()
	db.totalAt = time.Time{}
	db.totalMu.Unlock()
}

// countQuery returns the number of rows matching the filter expression,
// logging (and returning the partial count) on error.
func (db *Database) countQuery(ctx context.Context, filter string) int64 {
	n, err := db.countQueryErr(ctx, filter)
	if err != nil {
		log.Printf("count query: %v", err)
	}
	return n
}

// countQueryErr returns the number of rows matching the filter expression.
func (db *Database) countQueryErr(ctx context.Context, filter string) (int64, error) {
	var n int64
	var mu sync.Mutex
	err := db.runQuery(ctx, filter+" | stats count()", func(blk *logstorage.DataBlock) {
		col := blk.GetColumnByName("count(*)")
		if col == nil {
			col = blk.GetColumnByName("count()")
		}
		if col == nil {
			return
		}
		var c int64
		for _, v := range col.Values {
			x, _ := strconv.ParseInt(v, 10, 64)
			c += x
		}
		mu.Lock()
		n += c
		mu.Unlock()
	})
	return n, err
}

// ── LogsQL building ──

// lqlStr quotes s as a LogsQL string literal. LogsQL unquotes "..." tokens
// with strconv.Unquote, so strconv.Quote is the exact inverse — quotes,
// backslashes and control characters in host/app names are all safe.
func lqlStr(s string) string { return strconv.Quote(s) }

// lqlExact matches field values equal to v. A bare `field:"v"` is a phrase
// filter that also matches "v-01" or "v.lan" (VictoriaLogs splits values
// into words), which made deletes and retention hit lookalike hosts.
func lqlExact(field, v string) string { return field + ":=" + lqlStr(v) }

// lqlRegexContains builds a `_msg:~"..."` clause matching q as a
// case-insensitive literal substring.
func lqlRegexContains(q string) string {
	return "_msg:~" + lqlStr(`(?i)`+regexp.QuoteMeta(q))
}

// lqlTime renders unix seconds as an absolute LogsQL timestamp (UTC).
func lqlTime(ts float64) string {
	return time.Unix(0, int64(ts*1e9)).UTC().Format(time.RFC3339Nano)
}

// lqlSeverities turns "3,4" into (severity:=3 OR severity:=4). Unparsable
// entries are skipped.
func lqlSeverities(csv string) string {
	var or []string
	for _, x := range strings.Split(csv, ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			or = append(or, "severity:="+strconv.Itoa(v))
		}
	}
	if len(or) == 0 {
		return ""
	}
	return "(" + strings.Join(or, " OR ") + ")"
}

// filterLQL builds the content filters shared by every view: text search,
// severity, facility, host and app. Time bounds are added by the callers.
func filterLQL(p map[string]string) string {
	var parts []string
	if q := p["q"]; q != "" {
		parts = append(parts, lqlRegexContains(q))
	}
	if sev := lqlSeverities(p["severity"]); sev != "" {
		parts = append(parts, sev)
	}
	if fac := p["facility"]; fac != "" {
		if v, err := strconv.Atoi(fac); err == nil {
			parts = append(parts, "facility:="+strconv.Itoa(v))
		}
	}
	if h := p["host"]; h != "" {
		parts = append(parts, lqlExact("host", h))
	}
	if a := p["app"]; a != "" {
		parts = append(parts, lqlExact("app", a))
	}
	return strings.Join(parts, " ")
}

// buildLQL is filterLQL plus the since/until/before_id bounds of /api/logs
// and /api/export.
func buildLQL(p map[string]string) string {
	parts := []string{filterLQL(p)}
	if sv := p["since"]; sv != "" {
		if v, err := strconv.ParseFloat(sv, 64); err == nil {
			parts = append(parts, "_time:>="+lqlTime(v))
		}
	}
	if uv := p["until"]; uv != "" {
		if v, err := strconv.ParseFloat(uv, 64); err == nil {
			parts = append(parts, "_time:<="+lqlTime(v))
		}
	}
	if ns, ok := cursorNs(p); ok {
		parts = append(parts, "_time:<"+lqlTimeNs(ns))
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

// lqlStar turns an empty filter into the match-all filter: LogsQL rejects
// queries that consist of pipes only.
func lqlStar(f string) string {
	if strings.TrimSpace(f) == "" {
		return "*"
	}
	return f
}

// logColumns is the explicit `| fields` projection used by row-returning
// queries. It matches exactly what blockEntries reads. It also keeps the
// fields filter from including _stream: VictoriaLogs resolves _stream per
// block via the indexdb, and blocks of streams registered within the last
// few seconds fail that lookup and are silently dropped from the result
// (VictoriaMetrics#6042). Projecting an explicit column list never asks
// for _stream, so freshly ingested rows stay visible.
const logColumns = "id, received_at, ts, host, app, procid, msgid, " +
	"facility, severity, proto, src_ip, _msg, structured"

// blockEntries converts a raw-log query block into logEntry values.
// Empty or missing columns map to zero values, matching the legacy row scan.
func blockEntries(blk *logstorage.DataBlock) []logEntry {
	idC := blk.GetColumnByName("id")
	raC := blk.GetColumnByName("received_at")
	tsC := blk.GetColumnByName("ts")
	hostC := blk.GetColumnByName("host")
	appC := blk.GetColumnByName("app")
	procC := blk.GetColumnByName("procid")
	msgidC := blk.GetColumnByName("msgid")
	facC := blk.GetColumnByName("facility")
	sevC := blk.GetColumnByName("severity")
	protoC := blk.GetColumnByName("proto")
	srcC := blk.GetColumnByName("src_ip")
	msgC := blk.GetColumnByName("_msg")
	sdC := blk.GetColumnByName("structured")
	n := blk.RowsCount()
	out := make([]logEntry, 0, n)
	for i := 0; i < n; i++ {
		var e logEntry
		if idC != nil {
			e.ID, _ = strconv.ParseInt(idC.Values[i], 10, 64)
		}
		if raC != nil {
			e.ReceivedAt, _ = strconv.ParseFloat(raC.Values[i], 64)
		}
		if tsC != nil && tsC.Values[i] != "" {
			v := tsC.Values[i]
			e.Ts = &v
		}
		if hostC != nil {
			e.Host = hostC.Values[i]
		}
		if appC != nil {
			e.App = appC.Values[i]
		}
		if procC != nil {
			e.Procid = procC.Values[i]
		}
		if msgidC != nil {
			e.Msgid = msgidC.Values[i]
		}
		if facC != nil {
			e.Facility, _ = strconv.Atoi(facC.Values[i])
		}
		if sevC != nil {
			e.Severity, _ = strconv.Atoi(sevC.Values[i])
		}
		if protoC != nil {
			e.Proto = protoC.Values[i]
		}
		if srcC != nil {
			e.SrcIP = srcC.Values[i]
		}
		if msgC != nil {
			e.Message = msgC.Values[i]
		}
		if sdC != nil && sdC.Values[i] != "" {
			var sd map[string]interface{}
			if json.Unmarshal([]byte(sdC.Values[i]), &sd) == nil {
				e.Structured = sd
			}
		}
		out = append(out, e)
	}
	return out
}

// sevBand maps a severity to the response bands: err=0-3, warn=4, info=5-7.
func sevBand(sev int) int {
	if sev <= 3 {
		return 0
	}
	if sev == 4 {
		return 1
	}
	return 2
}

// queryTimeout caps interactive UI queries so a runaway scan cannot pile up
// behind a closed browser tab. Exports are exempt (they stream full ranges).
const queryTimeout = 60 * time.Second

// reqCtx returns a context that is cancelled when the client disconnects or
// after queryTimeout, whichever comes first.
func reqCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), queryTimeout)
}

// logsWindowSteps are the successive look-back spans of the windowed search.
// Each step only scans the new slice of time it adds, so the worst case (a
// filter matching fewer than `limit` rows) reads every row once — the same
// as a single unbounded query — while the common case touches minutes.
var logsWindowSteps = []time.Duration{
	15 * time.Minute, 2 * time.Hour, 16 * time.Hour, 128 * time.Hour, 1024 * time.Hour,
}

// lqlTimeNs renders unix nanoseconds as an absolute LogsQL timestamp (UTC).
func lqlTimeNs(ns int64) string {
	return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
}

// cursorNs is the "load older" cursor: rows strictly older than the last
// row shown. The UI sends that row's id and received_at. Rows stamped on
// receipt have id == _time in µs, exact; older rows (id unrelated to time)
// use received_at, which is what their _time was computed from.
func cursorNs(p map[string]string) (int64, bool) {
	id, idErr := strconv.ParseInt(p["before_id"], 10, 64)
	ts, tsErr := strconv.ParseFloat(p["before_ts"], 64)
	switch {
	case idErr == nil && tsErr == nil:
		if d := id - int64(math.Round(ts*1e6)); d >= -1 && d <= 1 {
			return id * 1000, true
		}
		return int64(ts * 1e9), true
	case tsErr == nil:
		return int64(ts * 1e9), true
	case idErr == nil:
		return id * 1000, true
	}
	return 0, false
}

// newestFirst orders rows by receive time, newest first.
func newestFirst(rows []logEntry) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ReceivedAt != rows[j].ReceivedAt {
			return rows[i].ReceivedAt > rows[j].ReceivedAt
		}
		return rows[i].ID > rows[j].ID
	})
}

// queryLogs returns the newest `limit` rows matching p — exactly
// `<filter> | sort by (_time) desc limit N` — but searches back in growing
// time windows and stops at the first window that fills the page, so the
// live view and the first pages touch minutes of data, not all of it.
// Windows are disjoint and newest first, so the first `limit` rows found
// are the answer.
func (db *Database) queryLogs(ctx context.Context, p map[string]string, limit int) ([]logEntry, error) {
	base := buildLQL(p)
	tail := fmt.Sprintf(" | sort by (_time) desc limit %d | fields %s", limit, logColumns)
	run := func(timeFilter string) ([]logEntry, error) {
		qStr := lqlStar(strings.TrimSpace(base+" "+timeFilter)) + tail
		out := make([]logEntry, 0)
		var mu sync.Mutex
		err := db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
			entries := blockEntries(blk)
			mu.Lock()
			out = append(out, entries...)
			mu.Unlock()
		})
		newestFirst(out)
		return out, err
	}
	if limit <= 0 {
		return run("")
	}

	floorNs := int64(math.MinInt64) // `since` lower bound, already in base
	if v, err := strconv.ParseFloat(p["since"], 64); err == nil {
		floorNs = int64(v * 1e9)
	}
	hiNs := time.Now().Add(time.Minute).UnixNano() // allow for clock steps
	if ns, ok := cursorNs(p); ok {
		hiNs = ns // the cursor filter (in base) already bounds the top
	}

	acc := make([]logEntry, 0)
	upper := "" // first window: bounded above by base only
	for _, step := range logsWindowSteps {
		lo := hiNs - int64(step)
		if lo <= floorNs {
			break // the since floor is reached: the final pass covers the rest
		}
		rows, err := run(upper + " _time:>=" + lqlTimeNs(lo))
		if err != nil {
			return nil, err
		}
		acc = append(acc, rows...)
		if len(acc) >= limit {
			return acc[:limit], nil
		}
		upper = "_time:<" + lqlTimeNs(lo)
	}
	rows, err := run(upper)
	if err != nil {
		return nil, err
	}
	acc = append(acc, rows...)
	if len(acc) > limit {
		acc = acc[:limit]
	}
	return acc, nil
}

type countKV struct {
	K string
	V int
}

// topCounts returns the n most frequent non-empty values of field among
// rows matching filter, busiest first (ties by name). The storage sorts and
// limits; the result is sorted again here because it can arrive in several
// blocks.
func (db *Database) topCounts(ctx context.Context, filter, field string, n int) ([]countKV, error) {
	q := fmt.Sprintf("%s %s:* | stats by (%s) count() as c | sort by (c desc) limit %d", filter, field, field, n)
	var mu sync.Mutex
	var out []countKV
	err := db.runQuery(ctx, q, func(blk *logstorage.DataBlock) {
		kC, cC := blk.GetColumnByName(field), blk.GetColumnByName("c")
		if kC == nil || cC == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for i := range kC.Values {
			if kC.Values[i] == "" {
				continue
			}
			v, _ := strconv.Atoi(cC.Values[i])
			out = append(out, countKV{K: kC.Values[i], V: v})
		}
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].V != out[b].V {
			return out[a].V > out[b].V
		}
		return out[a].K < out[b].K
	})
	if len(out) > n {
		out = out[:n]
	}
	return out, nil
}
