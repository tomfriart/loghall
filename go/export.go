package main

import (
	"bufio"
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

// handleExport streams matching entries as a file download in the requested
// format (csv|json|txt, default csv). The query ends with `| sort by (_time) asc`;
// that pipe buffers internally and then emits blocks from a single goroutine in
// global order, so rows are written as they arrive — the full result is never
// held in this process. Optional `limit` caps the row count. Filters are the
// standard buildLQL params (q/severity/facility/host/app/since/until).
func (s *APIServer) handleExport(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := r.Context() // stop scanning as soon as the client disconnects
	p := s.qs(r)
	format := p["format"]
	if format == "" {
		format = "csv"
	}

	sortClause := " | sort by (_time) asc"
	if lim, err := strconv.Atoi(p["limit"]); err == nil && lim > 0 {
		sortClause += " limit " + strconv.Itoa(lim)
	}
	qStr := strings.TrimSpace(lqlStar(buildLQL(p)) + sortClause + " | fields " + logColumns)

	var (
		mu      sync.Mutex
		started bool
		buf     *bufio.Writer
		cw      *csv.Writer
		jsonN   int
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

	qErr := s.db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
		entries := blockEntries(blk)
		if len(entries) == 0 {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !started {
			begin()
		}
		for i := range entries {
			e := &entries[i]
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
				if jsonN > 0 {
					buf.WriteString(",\n")
				}
				data, _ := json.Marshal(e)
				buf.Write(data)
				jsonN++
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

	mu.Lock()
	defer mu.Unlock()
	if qErr == nil || started {
		if !started {
			begin() // zero matches: well-formed empty payload
		}
		finish()
	}
	if qErr != nil {
		if started {
			log.Printf("export: %v", qErr) // headers sent; stream truncated
		} else {
			s.errResp(w, qErr.Error(), 500)
		}
	}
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
