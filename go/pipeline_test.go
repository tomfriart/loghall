package main

// Regression tests for the ingest/write pipeline, backups, health and
// device time handling.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// rawDB opens a Database without starting writers: accepted messages stay
// in the ingest queue until the test starts them.
func rawDB(t *testing.T, cfg config) *Database {
	t.Helper()
	if cfg.DataDir == "" {
		cfg.DataDir = t.TempDir()
	}
	if cfg.RetentionDays == 0 {
		cfg.RetentionDays = 90
	}
	db, err := NewDatabase(cfg, NewBroadcaster())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

func TestQueueIsBoundedByBytes(t *testing.T) {
	db := rawDB(t, config{MaxQueueBytes: 64 << 10}) // 64 KiB
	msg := []byte("<14>1 2026-01-01T00:00:00Z h app - - - " + strings.Repeat("x", 4000))
	for i := 0; i < 100; i++ {
		db.Ingest(msg, "tcp", "10.0.0.1")
	}
	if q := db.QueueLen(); q == 0 || q > 16 {
		t.Fatalf("queue holds %d 4 KiB messages with a 64 KiB budget", q)
	}
	if got := int(db.Dropped()) + db.QueueLen(); got != 100 {
		t.Fatalf("dropped %d + queued %d != 100", db.Dropped(), db.QueueLen())
	}
}

func TestReceiveTimesAreUniqueAndIDsFollowThem(t *testing.T) {
	db := testDB(t)
	var lines []string
	for i := 0; i < 2000; i++ {
		lines = append(lines, syslogLine(14, "2026-01-01T00:00:00Z", "burst", "app", "m"))
	}
	seedLogs(t, db, lines...)
	rows, err := db.queryLogs(context.Background(), map[string]string{"host": "burst"}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1000 {
		t.Fatalf("got %d rows", len(rows))
	}
	for i, r := range rows {
		if want := int64(math.Round(r.ReceivedAt * 1e6)); r.ID != want {
			t.Fatalf("row %d: id %d is not its receive time in µs (%d)", i, r.ID, want)
		}
		if i > 0 && r.ID >= rows[i-1].ID {
			t.Fatalf("row %d: id %d not strictly below previous %d", i, r.ID, rows[i-1].ID)
		}
	}
}

func TestStorageFailureSurfacesInHealthWithoutDuplicates(t *testing.T) {
	db := rawDB(t, config{})
	// The storage accepts the rows, then panics (e.g. a later step fails).
	// The batch must not be written a second time by a retry. The hook is
	// installed before the writers start, so swapping it is race-free.
	var failing atomic.Bool
	failing.Store(true)
	real := db.addRows
	db.addRows = func(lr *logstorage.LogRows) {
		real(lr)
		if failing.Load() {
			panic("disk on fire")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	db.writerLoop(ctx)
	t.Cleanup(cancel)

	api := &APIServer{db: db, broadcaster: db.broadcaster}
	health := func() (int, map[string]interface{}) {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("GET", "/api/health", nil))
		var m map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m
	}
	if code, m := health(); code != 200 || m["ok"] != true {
		t.Fatalf("fresh server unhealthy: %d %v", code, m)
	}

	seedOne := func(host string) {
		db.Ingest([]byte(syslogLine(14, "2026-01-01T00:00:00Z", host, "app", "m")), "udp", "10.0.0.1")
	}
	seedOne("dup")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if code, m := health(); code == 503 && m["ok"] == false && num(m["write_errors"]) >= 1 {
			break
		}
		if time.Now().After(deadline) {
			_, m := health()
			t.Fatalf("health did not report the failed write: %v", m)
		}
		time.Sleep(20 * time.Millisecond)
	}
	failing.Store(false)
	time.Sleep(1500 * time.Millisecond) // let any retry happen
	if n := db.countQuery(context.Background(), `host:="dup"`); n != 1 {
		t.Fatalf("row stored %d times, want exactly once", n)
	}

	// the next good write clears the failure
	seedOne("ok")
	waitRows(t, db, `host:="ok"`, 1)
	if code, m := health(); code != 200 || m["ok"] != true {
		t.Fatalf("health after recovery: %d %v", code, m)
	}
}

func TestHealthReportsLowDisk(t *testing.T) {
	db := testDB(t)
	db.diskUsage = func() (int64, int64, error) { return 100 << 30, 10 << 20, nil } // 10 MiB free
	h := db.Health()
	if h.OK || !strings.Contains(h.Problem, "disk") {
		t.Fatalf("low disk not reported: %+v", h)
	}
}

func TestBackupDoesNotWaitForTheIngestQueue(t *testing.T) {
	db := rawDB(t, config{}) // no writers: the queue never drains
	db.Ingest([]byte(syslogLine(14, "2026-01-01T00:00:00Z", "h", "a", "queued")), "udp", "10.0.0.1")
	done := make(chan error, 1)
	go func() { _, err := db.backup(); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("backup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backup blocked on the ingest queue")
	}
}

func TestBackupDirIsConfigurableAndSizedSeparately(t *testing.T) {
	bdir := filepath.Join(t.TempDir(), "elsewhere")
	db := rawDB(t, config{BackupDir: bdir})
	m, err := db.backup()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m["path"].(string), bdir) {
		t.Fatalf("backup written to %v, want under %s", m["path"], bdir)
	}
	if _, err := os.Stat(filepath.Join(m["path"].(string), "backup.json")); err != nil {
		t.Fatal(err)
	}

	// backups inside the data dir (the default) are not counted as database
	db2 := rawDB(t, config{})
	before := db2.DataBytes()
	if _, err := db2.backup(); err != nil {
		t.Fatal(err)
	}
	if db2.BackupBytes() <= 0 {
		t.Fatalf("backup size not reported: %d", db2.BackupBytes())
	}
	if after := db2.DataBytes(); after > before+db2.BackupBytes()/2 {
		t.Fatalf("database size grew from %d to %d after a %d-byte backup", before, after, db2.BackupBytes())
	}
}

func TestIncompleteBackupsArePruned(t *testing.T) {
	db := rawDB(t, config{})
	stale := filepath.Join(db.cfg.BackupDir, "1000000000")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := db.backup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("incomplete backup dir (no backup.json) kept: %v", err)
	}
}

func withDeviceTZ(t *testing.T, name string) {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	setDeviceLocation(loc)
	t.Cleanup(func() { setDeviceLocation(time.Local) })
}

func TestBSDTimestampsUseTheDeviceTimeZone(t *testing.T) {
	withDeviceTZ(t, "Europe/Brussels")
	year := time.Now().Year()
	for _, raw := range []string{
		"<14>Jul 31 10:00:00 host app: strict parser",
		"Jul 31 10:00:00 host app: fallback parser",
	} {
		e := parseSyslog(raw, "10.0.0.1")
		if e.Ts == nil || !strings.HasSuffix(*e.Ts, "T10:00:00+02:00") {
			t.Fatalf("%q: ts = %v, want ...T10:00:00+02:00", raw, deref(e.Ts))
		}
		if !strings.HasPrefix(*e.Ts, time.Date(year, 7, 31, 0, 0, 0, 0, time.UTC).Format("2006")) &&
			!strings.HasPrefix(*e.Ts, time.Date(year-1, 7, 31, 0, 0, 0, 0, time.UTC).Format("2006")) {
			t.Fatalf("%q: unexpected year in %s", raw, *e.Ts)
		}
	}
}

func TestDeviceTimeZoneFollowsSettings(t *testing.T) {
	t.Cleanup(func() { setDeviceLocation(time.Local) })
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/settings", strings.NewReader(`{"tz":"America/New_York"}`)))
	if w.Code != 200 {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	e := parseSyslog("<14>Jan 15 10:00:00 host app: x", "10.0.0.1")
	if e.Ts == nil || !strings.HasSuffix(*e.Ts, "T10:00:00-05:00") {
		t.Fatalf("ts = %v, want New York offset", deref(e.Ts))
	}
}

func TestBSDYearRollover(t *testing.T) {
	loc := time.UTC
	now := time.Date(2027, 1, 1, 0, 0, 30, 0, loc)
	// "Dec 31 23:59:50" parsed with the current year lands in the future
	got := fixBSDYear(time.Date(2027, 12, 31, 23, 59, 50, 0, loc), now)
	if got.Year() != 2026 {
		t.Fatalf("Dec 31 received on Jan 1 got year %d, want 2026", got.Year())
	}
	same := time.Date(2027, 1, 1, 0, 0, 10, 0, loc)
	if fixBSDYear(same, now) != same {
		t.Fatal("a normal timestamp was changed")
	}
}

func num(v interface{}) float64 { f, _ := v.(float64); return f }

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

// TestAlertEventsAreBatchedArrays: the UI reads alert events as an array
// (badge += data.length). One event per alert sent objects, so the badge
// never counted and a burst triggered one /api/alerts fetch per alert.
// The array holds newly opened alerts; repeats only raise their count.
func TestAlertEventsAreBatchedArrays(t *testing.T) {
	db := testDB(t)
	if _, err := db.meta.RulesAdd(rule{Name: "boom", Enabled: 1, Pattern: "boom", MaxSeverity: 7}); err != nil {
		t.Fatal(err)
	}
	db.reloadRules(context.Background())
	ch := db.broadcaster.Subscribe()
	defer db.broadcaster.Unsubscribe(ch)

	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, syslogLine(11, "2026-01-01T00:00:00Z", "h", "a", "boom"))
	}
	seedLogs(t, db, lines...)

	events, alerts := 0, 0
	deadline := time.After(3 * time.Second)
	for alerts < 1 {
		select {
		case m := <-ch:
			if m.Kind != "alert" {
				continue
			}
			events++
			b, _ := json.Marshal(m.Data)
			var arr []map[string]interface{}
			if err := json.Unmarshal(b, &arr); err != nil {
				t.Fatalf("alert event is not an array: %s", b)
			}
			alerts += len(arr)
		case <-deadline:
			t.Fatalf("got %d new alerts in %d events, want 1", alerts, events)
		}
	}
	for end := time.After(alertCoalesce * 3); ; {
		select {
		case m := <-ch:
			if m.Kind == "alert" {
				events++
				b, _ := json.Marshal(m.Data)
				var arr []map[string]interface{}
				json.Unmarshal(b, &arr)
				alerts += len(arr)
			}
			continue
		case <-end:
		}
		break
	}
	if alerts != 1 {
		t.Fatalf("50 repeats announced %d new alerts, want 1", alerts)
	}
	if events > 10 {
		t.Fatalf("50 alerts sent as %d events; want them batched", events)
	}
}

// TestStatsTopHostsAreGlobal: stats results arrive in several blocks once
// they exceed 64 KB; each block used to be cut to its own top 10 and the
// blocks concatenated, so the busiest hosts could be missing or unsorted.
func TestStatsTopHostsAreGlobal(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster}
	now := time.Now().UTC().Format(time.RFC3339)
	pad := strings.Repeat("x", 60)
	var lines []string
	for i := 0; i < 3000; i++ {
		lines = append(lines, syslogLine(14, now, fmt.Sprintf("quiet-%s-%04d", pad, i), "a", "m"))
	}
	for i, n := range []int{9, 8, 7, 6} {
		for j := 0; j < n; j++ {
			lines = append(lines, syslogLine(14, now, fmt.Sprintf("busy-%d", i), "a", "m"))
		}
	}
	seedLogs(t, db, lines...)

	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/stats", nil))
	var st struct {
		TopHosts []struct {
			Host string `json:"host"`
			C    int    `json:"c"`
		} `json:"top_hosts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	if len(st.TopHosts) != 10 {
		t.Fatalf("top_hosts has %d entries", len(st.TopHosts))
	}
	for i, want := range []string{"busy-0", "busy-1", "busy-2", "busy-3"} {
		if st.TopHosts[i].Host != want {
			t.Fatalf("top_hosts[%d] = %+v, want %s first (full: %+v)", i, st.TopHosts[i], want, st.TopHosts[:5])
		}
	}
	for i := 1; i < len(st.TopHosts); i++ {
		if st.TopHosts[i].C > st.TopHosts[i-1].C {
			t.Fatalf("top_hosts not sorted at %d: %+v", i, st.TopHosts)
		}
	}
}
