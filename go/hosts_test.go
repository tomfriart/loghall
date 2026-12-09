package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

// TestHostsAvgPerMinOverActiveSpan: avg_per_min is the host's rows divided
// by the minutes between its first and last row (at least one).
func TestHostsAvgPerMinOverActiveSpan(t *testing.T) {
	db := testDB(t)
	start := time.Now().Add(-2 * time.Hour)
	at := func(min int, sec int) float64 {
		return float64(start.Add(time.Duration(min)*time.Minute+time.Duration(sec)*time.Second).UnixMicro()) / 1e6
	}
	var batch []logEntry
	for i := 0; i < 60; i++ { // 60 rows at minute 0 and 60 at minute 59
		batch = append(batch, logEntry{Host: "bursty", Severity: 6, ReceivedAt: at(0, i%60)})
		batch = append(batch, logEntry{Host: "bursty", Severity: 3, ReceivedAt: at(59, i%60) + 0.5})
	}
	for i := 0; i < 5; i++ { // 5 rows within one minute
		batch = append(batch, logEntry{Host: "brief", Severity: 6, ReceivedAt: at(10, i)})
	}
	if !db.writeBatch(context.Background(), batch) {
		t.Fatal("writeBatch")
	}
	waitRows(t, db, "*", int64(len(batch)))

	api := &APIServer{db: db, broadcaster: db.broadcaster}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/hosts", nil))
	var rows []struct {
		Host      string  `json:"host"`
		C         int64   `json:"c"`
		LastSeen  float64 `json:"last_seen"`
		Worst     int     `json:"worst"`
		AvgPerMin int     `json:"avg_per_min"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	got := map[string]int{}
	for _, r := range rows {
		got[r.Host] = r.AvgPerMin
		if r.Host == "bursty" && (r.C != 120 || r.Worst != 3) {
			t.Fatalf("bursty: %+v", r)
		}
	}
	// bursty: 120 rows over ~60 minutes → 2/min (not 60 per active minute)
	if got["bursty"] != 2 || got["brief"] != 5 {
		t.Fatalf("avg_per_min = %v, want bursty 2, brief 5", got)
	}
}
