package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

var sevNames = [8]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

func sevName(s int) string {
	if s >= 0 && s < 8 {
		return sevNames[s]
	}
	return "unknown"
}

// exportFirstWindow is the first time window an export sorts; the next ones
// grow until they hold exportWindowRows.
const (
	exportFirstWindow = time.Hour
	exportWindowRows  = 50_000
)

// exportRows calls emit (one call at a time) with the rows matching p, oldest
// first, at most limit of them (0 = all). The storage engine sorts in memory
// and refuses results above a fifth of its memory cap, so the time range is
// walked in consecutive windows that are each sorted on their own: the memory
// used does not grow with the size of the export. A window that is still too
// large is split.
func (db *Database) exportRows(ctx context.Context, p map[string]string, limit int, emit func([]logEntry)) error {
	lo, hi, ok := db.storedSpan(p)
	if !ok {
		return nil
	}
	base := buildLQL(p)
	step := int64(exportFirstWindow)
	for left := limit; lo < hi; {
		end := hi
		if step < hi-lo {
			end = lo + step
		}
		sortBy := " | sort by (_time) asc"
		if limit > 0 {
			sortBy += " limit " + strconv.Itoa(left)
		}
		q := strings.TrimSpace(base+" _time:>="+lqlTimeNs(lo)+" _time:<"+lqlTimeNs(end)) +
			sortBy + " | fields " + logColumns
		n := 0
		var mu sync.Mutex
		err := db.runQuery(ctx, q, func(blk *logstorage.DataBlock) {
			entries := blockEntries(blk)
			mu.Lock()
			defer mu.Unlock()
			if len(entries) > 0 {
				n += len(entries)
				emit(entries)
			}
		})
		if err == nil {
			err = ctx.Err() // a cancelled query just ends early
		}
		if err != nil {
			if n == 0 && end-lo > 1000 && strings.Contains(err.Error(), "requires more than") {
				step = (end - lo) / 4 // too large to sort; nothing was sent yet
				continue
			}
			return err
		}
		if limit > 0 {
			if left -= n; left <= 0 {
				return nil
			}
		}
		if lo = end; n < exportWindowRows {
			step *= 2
		}
	}
	return nil
}

// storedSpan is the time range [lo, hi) in ns that holds every stored row
// matching the since/until in p; false if there is none.
func (db *Database) storedSpan(p map[string]string) (lo, hi int64, ok bool) {
	for _, name := range db.storage.PartitionList() {
		day, err := time.Parse("20060102", name)
		if err != nil {
			continue
		}
		from, to := day.UnixNano(), day.AddDate(0, 0, 1).UnixNano()
		if !ok {
			lo, hi, ok = from, to, true
		}
		lo, hi = min(lo, from), max(hi, to)
	}
	// The filter in the query applies the exact bounds; these only spare it
	// the empty windows.
	if v, err := strconv.ParseFloat(p["since"], 64); err == nil {
		lo = max(lo, int64(v*1e9))
	}
	if v, err := strconv.ParseFloat(p["until"], 64); err == nil {
		hi = min(hi, int64(v*1e9)+int64(2*time.Second))
	}
	return lo, hi, ok && lo < hi
}

// handleExport streams matching entries as a file download in the requested
// format (csv|json|txt, default csv), oldest first. Rows are written as they
// arrive, so the full result is never held in this process. Optional `limit`
// caps the row count. Filters are the standard buildLQL params
// (q/severity/facility/host/app/since/until).
//
// If the export breaks off, the connection is aborted: the download fails
// visibly instead of leaving a file that looks complete.
func (s *APIServer) handleExport(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := r.Context() // stop scanning as soon as the client disconnects
	p := s.qs(r)
	format := p["format"]
	if format == "" {
		format = "csv"
	}

	limit := 0
	if lim, err := strconv.Atoi(p["limit"]); err == nil && lim > 0 {
		limit = lim
	}

	var (
		started bool
		buf     *bufio.Writer
		cw      *csv.Writer
		rows    int
	)

	// Headers are deferred until the query proves it can run, so failures
	// before the first row still return a proper 500.
	begin := func() {
		started = true
		w.Header().Set("Content-Disposition",
			`attachment; filename="`+exportFilename(p, format)+`"`)
		buf = bufio.NewWriterSize(w, 64*1024)
		switch format {
		case "csv":
			w.Header().Set("Content-Type", "text/csv")
			cw = csv.NewWriter(buf)
			cw.Write([]string{"id", "received_at", "ts", "host", "app", "procid",
				"facility", "severity", "proto", "src_ip", "message"})
		case "json":
			w.Header().Set("Content-Type", "application/json")
			buf.WriteString("[\n")
		default:
			w.Header().Set("Content-Type", "text/plain")
		}
	}
	finish := func() {
		if format == "csv" {
			cw.Flush()
		} else if format == "json" {
			buf.WriteString("\n]\n")
		}
		buf.Flush()
	}

	err := s.db.exportRows(ctx, p, limit, func(entries []logEntry) {
		if !started {
			begin()
		}
		for i := range entries {
			e := &entries[i]
			rows++
			switch format {
			case "csv":
				tsStr := ""
				if e.Ts != nil {
					tsStr = *e.Ts
				}
				cw.Write([]string{strconv.FormatInt(e.ID, 10),
					strconv.FormatFloat(e.ReceivedAt, 'f', -1, 64), tsStr,
					e.Host, e.App, e.Procid, strconv.Itoa(e.Facility),
					strconv.Itoa(e.Severity), e.Proto, e.SrcIP, e.Message})
			case "json":
				if rows > 1 {
					buf.WriteString(",\n")
				}
				data, _ := json.Marshal(e)
				buf.Write(data)
			default:
				ts := ""
				if e.Ts != nil {
					ts = *e.Ts
				} else {
					ts = time.UnixMicro(int64(e.ReceivedAt * 1e6)).UTC().Format("2006-01-02T15:04:05Z")
				}
				fmt.Fprintf(buf, "%s %s %s %s %s\n", ts, sevName(e.Severity), e.Host, e.App, e.Message)
			}
		}
		buf.Flush() // per block: keep the response memory flat
	})

	if err != nil {
		if !started {
			s.errResp(w, err.Error(), 500)
			return
		}
		log.Printf("export broken off after %d rows: %v", rows, err)
		panic(http.ErrAbortHandler)
	}
	if !started {
		begin() // zero matches: well-formed empty payload
	}
	finish()
}

// exportFilename builds download names like
// "loghall_web01_20260927-1500_20260927-1600.csv" or "loghall_all.csv".
func exportFilename(p map[string]string, format string) string {
	ext := "log"
	switch format {
	case "csv":
		ext = "csv"
	case "json":
		ext = "json"
	}
	parts := []string{"loghall"}
	if h := p["host"]; h != "" {
		parts = append(parts, fileNameSanitize(h))
	}
	sv, errS := strconv.ParseFloat(p["since"], 64)
	uv, errU := strconv.ParseFloat(p["until"], 64)
	if errS == nil && errU == nil && uv >= sv {
		const layout = "20060102-1504"
		parts = append(parts,
			time.Unix(int64(sv), 0).UTC().Format(layout)+"_"+
				time.Unix(int64(uv), 0).UTC().Format(layout))
	} else {
		parts = append(parts, "all")
	}
	return strings.Join(parts, "_") + "." + ext
}

// fileNameSanitize keeps download names filesystem-safe on any OS.
func fileNameSanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		}
		return '-'
	}, s)
}
