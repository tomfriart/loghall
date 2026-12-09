package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

func (s *APIServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	p := s.qs(r)

	limit := 100
	if v, err := strconv.Atoi(p["limit"]); err == nil && v > 0 {
		limit = min(v, 1000)
	}

	logs, err := s.db.queryLogs(ctx, p, limit)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"logs": logs})
}

func (s *APIServer) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	now := float64(time.Now().Unix())
	minuteNow := math.Floor(now/60) * 60
	var mu sync.Mutex

	total := s.db.TotalLogs(ctx)

	// legacy `bucket > now-86400` on minute buckets ⇔ rows at or after
	// floor(now/60)*60 - 86340; the hour window ⇔ floor(now/60)*60 - 3540.
	since24 := minuteNow - 86340
	sinceHour := minuteNow - 3540

	// 24h severity distribution
	bySev := map[string]int{"0": 0, "1": 0, "2": 0, "3": 0, "4": 0, "5": 0, "6": 0, "7": 0}
	if err := s.db.runQuery(ctx,
		"_time:>="+lqlTime(since24)+" | stats by (severity) count()", func(blk *logstorage.DataBlock) {
			sevC := blk.GetColumnByName("severity")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			if sevC == nil || cntC == nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i := range sevC.Values {
				v, _ := strconv.Atoi(cntC.Values[i])
				k := sevC.Values[i]
				if _, ok := bySev[k]; ok {
					bySev[k] += v
				}
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	lastHour := s.db.countQuery(ctx, "_time:>="+lqlTime(sinceHour))

	// top hosts / apps over 24h (legacy excluded empty app names)
	type hostKv struct {
		K string `json:"host"`
		V int    `json:"c"`
	}
	type appKv struct {
		K string `json:"app"`
		V int    `json:"c"`
	}
	since24f := "_time:>=" + lqlTime(since24)
	hostTop, err := s.db.topCounts(ctx, since24f, "host", 10)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	appTop, err := s.db.topCounts(ctx, since24f, "app", 10)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	topHosts := make([]hostKv, 0, len(hostTop))
	for _, kv := range hostTop {
		topHosts = append(topHosts, hostKv{K: kv.K, V: kv.V})
	}
	topApps := make([]appKv, 0, len(appTop))
	for _, kv := range appTop {
		topApps = append(topApps, appKv{K: kv.K, V: kv.V})
	}

	// timeline: last hour per minute, folded into err/warn/info bands
	type timelineBucket struct {
		T    float64 `json:"t"`
		Err  int     `json:"err"`
		Warn int     `json:"warn"`
		Info int     `json:"info"`
	}
	start := sinceHour
	tlMap := make(map[int64][3]int)
	if err := s.db.runQuery(ctx,
		"_time:>="+lqlTime(start)+" | stats by (_time:60s, severity) count()", func(blk *logstorage.DataBlock) {
			tC := blk.GetColumnByName("_time")
			sevC := blk.GetColumnByName("severity")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			if tC == nil || sevC == nil || cntC == nil {
				return
			}
			for i := range tC.Values {
				ts, err := time.Parse(time.RFC3339Nano, tC.Values[i])
				if err != nil {
					continue
				}
				sev, err := strconv.Atoi(sevC.Values[i])
				if err != nil {
					continue
				}
				v, _ := strconv.Atoi(cntC.Values[i])
				b := ts.Unix()
				mu.Lock()
				cur := tlMap[b]
				cur[sevBand(sev)] += v
				tlMap[b] = cur
				mu.Unlock()
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	var buckets []timelineBucket
	for t := start; t < start+60*60; t += 60 {
		vals := tlMap[int64(t)]
		buckets = append(buckets, timelineBucket{T: float64(t), Err: vals[0], Warn: vals[1], Info: vals[2]})
	}

	unacked := s.db.meta.AlertsUnackedCount()

	s.jsonResp(w, map[string]interface{}{
		"total":          total,
		"last_hour":      lastHour,
		"by_severity":    bySev,
		"top_hosts":      topHosts,
		"top_apps":       topApps,
		"timeline":       buckets,
		"unacked_alerts": unacked,
		"dropped":        s.db.Dropped(),
		"queue_depth":    s.db.QueueLen(),
		"fts":            false,
	})
}

func (s *APIServer) handleHosts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	var mu sync.Mutex

	type hostRow struct {
		Host      string  `json:"host"`
		C         int64   `json:"c"`
		LastSeen  float64 `json:"last_seen"`
		Worst     int     `json:"worst"`
		AvgPerMin int     `json:"avg_per_min"`
	}

	// One pass over all rows: per-host totals, first/last seen and worst
	// severity. avg_per_min spreads a host's rows over the minutes between
	// its first and last row (at least one minute).
	parseT := func(c *logstorage.BlockColumn, i int) float64 {
		if c == nil || i >= len(c.Values) {
			return 0
		}
		ts, err := time.Parse(time.RFC3339Nano, c.Values[i])
		if err != nil {
			return 0
		}
		return float64(ts.UnixNano()) / 1e9
	}
	result := make([]hostRow, 0)
	if err := s.db.runQuery(ctx, `* | stats by (host) count() as c, min(_time) as first, max(_time) as last, min(severity) as worst`,
		func(blk *logstorage.DataBlock) {
			kC, cC := blk.GetColumnByName("host"), blk.GetColumnByName("c")
			firstC, lastC := blk.GetColumnByName("first"), blk.GetColumnByName("last")
			worstC := blk.GetColumnByName("worst")
			if kC == nil || cC == nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i := range kC.Values {
				h := hostRow{Host: kC.Values[i], Worst: 7}
				h.C, _ = strconv.ParseInt(cC.Values[i], 10, 64)
				first := parseT(firstC, i)
				h.LastSeen = parseT(lastC, i)
				if worstC != nil && i < len(worstC.Values) {
					if v, err := strconv.Atoi(worstC.Values[i]); err == nil {
						h.Worst = v
					}
				}
				h.AvgPerMin = int(math.Round(float64(h.C) / max(1, (h.LastSeen-first)/60)))
				result = append(result, h)
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	sort.Slice(result, func(a, b int) bool { return result[a].LastSeen > result[b].LastSeen })
	if len(result) > 200 {
		result = result[:200]
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleApps(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	var mu sync.Mutex
	type appCount struct {
		app string
		c   int
	}
	var list []appCount
	if err := s.db.runQuery(ctx, `* | stats by (app) count()`, func(blk *logstorage.DataBlock) {
		kC := blk.GetColumnByName("app")
		cntC := blk.GetColumnByName("count(*)")
		if cntC == nil {
			cntC = blk.GetColumnByName("count()")
		}
		if kC == nil || cntC == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for i := range kC.Values {
			if kC.Values[i] == "" {
				continue
			}
			v, _ := strconv.Atoi(cntC.Values[i])
			list = append(list, appCount{app: kC.Values[i], c: v})
		}
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	sort.Slice(list, func(a, b int) bool { return list[a].c > list[b].c })
	if len(list) > 200 {
		list = list[:200]
	}
	apps := make([]string, 0, len(list))
	for _, a := range list {
		apps = append(apps, a.app)
	}
	s.jsonResp(w, apps)
}

// histogramBucket is shared across all histogram handlers.
type histogramBucket struct {
	T    float64 `json:"t"`
	Err  int     `json:"err"`
	Warn int     `json:"warn"`
	Info int     `json:"info"`
}

// histogramResult converts a bucket map into the final JSON response format.
func histogramResult(tlMap map[int][3]int, since, until, width float64, bucketsN int) ([]histogramBucket, int) {
	out := make([]histogramBucket, bucketsN)
	var total int
	for n := 0; n < bucketsN; n++ {
		vals := tlMap[n]
		out[n] = histogramBucket{T: since + float64(n)*width, Err: vals[0], Warn: vals[1], Info: vals[2]}
		total += vals[0] + vals[1] + vals[2]
	}
	return out, total
}

func (s *APIServer) handleHistogram(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	p := s.qs(r)
	now := float64(time.Now().Unix())
	since, _ := strconv.ParseFloat(p["since"], 64)
	if since == 0 {
		since = now - 3600
	}
	until, _ := strconv.ParseFloat(p["until"], 64)
	if until == 0 {
		until = now
	}
	bucketsN, _ := strconv.Atoi(p["buckets"])
	if bucketsN < 10 {
		bucketsN = 10
	}
	if bucketsN > 240 {
		bucketsN = 240
	}
	if until <= since {
		until = since + 1
	}
	width := (until - since) / float64(bucketsN)

	// same content filters as /api/logs
	filters := []string{filterLQL(p)}

	// Bucket on the legacy grid: b = floor((received_at - since) / width).
	// `offset = -since` anchors the _time buckets to `since` exactly.
	stepNs := int64(width * 1e9)
	if stepNs < 1 {
		stepNs = 1
	}
	offNs := -int64(since * 1e9)
	qStr := strings.TrimSpace(lqlStar(strings.Join(filters, " ")) +
		" _time:>=" + lqlTime(since) + " _time:<=" + lqlTime(until) +
		fmt.Sprintf(" | stats by (_time:%dns offset %dns, severity) count()", stepNs, offNs))

	tlMap := make(map[int][3]int)
	var mu sync.Mutex
	if err := s.db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
		tC := blk.GetColumnByName("_time")
		sevC := blk.GetColumnByName("severity")
		cntC := blk.GetColumnByName("count(*)")
		if cntC == nil {
			cntC = blk.GetColumnByName("count()")
		}
		if tC == nil || sevC == nil || cntC == nil {
			return
		}
		for i := range tC.Values {
			ts, err := time.Parse(time.RFC3339Nano, tC.Values[i])
			if err != nil {
				continue
			}
			sev, err := strconv.Atoi(sevC.Values[i])
			if err != nil {
				continue
			}
			v, _ := strconv.Atoi(cntC.Values[i])
			tsSec := float64(ts.UnixNano()) / 1e9
			b := int(math.Round((tsSec - since) / width))
			if b < 0 || b >= bucketsN {
				continue
			}
			mu.Lock()
			cur := tlMap[b]
			cur[sevBand(sev)] += v
			tlMap[b] = cur
			mu.Unlock()
		}
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	out, total := histogramResult(tlMap, since, until, width, bucketsN)
	s.jsonResp(w, map[string]interface{}{
		"since": since, "until": until, "width": width, "buckets": out, "total": total,
	})
}

func (s *APIServer) handlePulse(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	now := time.Now().Unix()

	qStr := "_time:>=" + lqlTime(float64(now-59)) + " | stats by (_time:1s, severity) count()"
	tMap := make(map[int64][3]int)
	var mu sync.Mutex
	if err := s.db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
		tC := blk.GetColumnByName("_time")
		sevC := blk.GetColumnByName("severity")
		cntC := blk.GetColumnByName("count(*)")
		if cntC == nil {
			cntC = blk.GetColumnByName("count()")
		}
		if tC == nil || sevC == nil || cntC == nil {
			return
		}
		for i := range tC.Values {
			ts, err := time.Parse(time.RFC3339Nano, tC.Values[i])
			if err != nil {
				continue
			}
			sev, err := strconv.Atoi(sevC.Values[i])
			if err != nil {
				continue
			}
			v, _ := strconv.Atoi(cntC.Values[i])
			mu.Lock()
			cur := tMap[ts.Unix()]
			cur[sevBand(sev)] += v
			tMap[ts.Unix()] = cur
			mu.Unlock()
		}
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	var result [][3]int
	for t := now - 59; t <= now; t++ {
		if v, ok := tMap[t]; ok {
			result = append(result, v)
		} else {
			result = append(result, [3]int{0, 0, 0})
		}
	}
	s.jsonResp(w, result)
}

// noWriteTimeout exempts a long-lived response (SSE session, streaming
// export download, slow maintenance job) from the server-wide WriteTimeout.
// net/http sets that deadline once when the request starts, so any handler
// running longer than WriteTimeout would be severed mid-stream even while
// actively writing (SSE pings every 15s do not refresh it).
func noWriteTimeout(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

func (s *APIServer) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", 500)
		return
	}
	noWriteTimeout(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(200)

	// log rows: filtered and coalesced by the hub (see broadcast.go);
	// other events (alerts): as published
	sc := s.broadcaster.addClient(parseStreamFilter(r.URL.Query()))
	defer s.broadcaster.removeClient(sc)
	ch := s.broadcaster.Subscribe()
	defer s.broadcaster.Unsubscribe(ch)

	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case evs := <-sc.ch:
			if n := sc.missed.Swap(0); n > 0 {
				fmt.Fprintf(w, "event: skip\ndata: %d\n\n", n)
			}
			for _, ev := range evs {
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.name, ev.data)
			}
			flusher.Flush()
		case msg := <-ch:
			data, _ := json.Marshal(msg.Data)
			eventType := "logs"
			if msg.Kind == "alert" {
				eventType = "alerts"
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, data)
			flusher.Flush()
		case <-ping.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		case <-s.closing:
			// server shutting down: end the stream so http.Server.Shutdown
			// does not wait out its timeout (browsers reconnect on their own)
			return
		}
	}
}

// dirSize sums the sizes of all files below path (data dir usage).
func dirSize(path string) int64 {
	var n int64
	_ = filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			n += info.Size()
		}
		return nil
	})
	return n
}
