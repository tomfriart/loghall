package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type sseEvent struct {
	name string
	data string
}

// openStream connects to /api/stream?query and returns its events.
func openStream(t *testing.T, db *Database, query string) <-chan sseEvent {
	t.Helper()
	api := &APIServer{db: db, broadcaster: db.broadcaster, closing: make(chan struct{})}
	srv := httptest.NewServer(api)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); srv.Close() })
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/stream?"+query, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan struct{})
	out := make(chan sseEvent, 1000)
	go func() {
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		var ev sseEvent
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case line == ": connected":
				close(connected)
			case strings.HasPrefix(line, "event: "):
				ev.name = line[7:]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[6:]
			case line == "" && ev.name != "":
				out <- ev
				ev = sseEvent{}
			}
		}
	}()
	select {
	case <-connected:
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not connect")
	}
	return out
}

// collect gathers events for d.
func collect(ch <-chan sseEvent, d time.Duration) []sseEvent {
	var out []sseEvent
	deadline := time.After(d)
	for {
		select {
		case ev := <-ch:
			out = append(out, ev)
		case <-deadline:
			return out
		}
	}
}

func TestStreamFiltersServerSide(t *testing.T) {
	db := testDB(t)
	ch := openStream(t, db, "host=web&severity=3,4&q=DISK")
	db.broadcaster.PublishBatch("log", []logEntry{
		{ID: 1, Host: "web", Severity: 3, Message: "disk full", Raw: "<11>raw line"},
		{ID: 2, Host: "web", Severity: 6, Message: "disk ok"},   // severity filtered
		{ID: 3, Host: "db", Severity: 3, Message: "disk full"},  // host filtered
		{ID: 4, Host: "web", Severity: 4, Message: "cpu high"},  // q filtered
		{ID: 5, Host: "web", Severity: 4, Message: "Disk slow"}, // q is case-insensitive
	})
	var ids []int64
	for _, ev := range collect(ch, 600*time.Millisecond) {
		if ev.name != "logs" {
			continue
		}
		if strings.Contains(ev.data, `"raw"`) {
			t.Fatalf("live rows carry the raw line: %s", ev.data)
		}
		var rows []logEntry
		if err := json.Unmarshal([]byte(ev.data), &rows); err != nil {
			t.Fatalf("%v: %s", err, ev.data)
		}
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) != 2 || ids[0] != 1 || ids[1] != 5 {
		t.Fatalf("got rows %v, want [1 5]", ids)
	}
}

// TestStreamCoalescesFloods: a flood used to reach every browser as one
// event per writer batch with every row; the page could not keep up.
func TestStreamCoalescesFloods(t *testing.T) {
	db := testDB(t)
	ch := openStream(t, db, "")
	sent := 0
	var wantCounts [3]int
	for b := 0; b < 50; b++ {
		batch := make([]logEntry, 200)
		for i := range batch {
			sev := (b + i) % 8
			batch[i] = logEntry{ID: int64(sent + 1), Host: "h", Severity: sev, Message: "m"}
			wantCounts[sevBand(sev)]++
			sent++
		}
		db.broadcaster.PublishBatch("log", batch)
	}
	var rows, skipped, logEvents int
	var counts [3]int
	for _, ev := range collect(ch, time.Second) {
		switch ev.name {
		case "logs":
			var r []logEntry
			json.Unmarshal([]byte(ev.data), &r)
			if len(r) > streamMaxRows {
				t.Fatalf("one event carries %d rows (max %d)", len(r), streamMaxRows)
			}
			rows += len(r)
			logEvents++
		case "skip":
			var n int
			json.Unmarshal([]byte(ev.data), &n)
			skipped += n
		case "counts":
			var c [3]int
			json.Unmarshal([]byte(ev.data), &c)
			for i := range c {
				counts[i] += c[i]
			}
		}
	}
	if logEvents > 5 {
		t.Fatalf("%d rows arrived as %d events; want them coalesced", sent, logEvents)
	}
	if rows+skipped != sent {
		t.Fatalf("rows %d + skipped %d != sent %d", rows, skipped, sent)
	}
	if counts != wantCounts {
		t.Fatalf("counts %v, want %v", counts, wantCounts)
	}
}
