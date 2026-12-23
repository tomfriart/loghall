package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// storeRowsOver writes n rows spread evenly over the given time span up to now.
func storeRowsOver(t *testing.T, db *Database, n int, span time.Duration, msg string) (first time.Time) {
	t.Helper()
	first = time.Now().Add(-span)
	step := span / time.Duration(n)
	batch := make([]logEntry, 0, 2000)
	for i := 0; i < n; i++ {
		at := first.Add(time.Duration(i) * step)
		batch = append(batch, logEntry{ID: at.UnixMicro(), Host: "h", App: "a", Severity: 6,
			Message: fmt.Sprintf("%06d %s", i, msg)})
		if len(batch) == cap(batch) || i == n-1 {
			if !db.writeBatch(context.Background(), batch) {
				t.Fatal("seed write failed")
			}
			batch = batch[:0]
		}
	}
	waitRows(t, db, "*", int64(n))
	return first
}

// The storage engine sorts in memory and refuses results above a fifth of
// its memory cap. "Export everything" must work for any amount of logs. Runs
// in a child process, because the cap can only be set once per process.
func TestExportLargerThanTheSortMemory(t *testing.T) {
	if os.Getenv("LOGHALL_EXPORT_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestExportLargerThanTheSortMemory$", "-test.v",
			"-memory.allowedBytes=16MiB")
		// few workers: each may take one block before the cap applies
		cmd.Env = append(os.Environ(), "LOGHALL_EXPORT_CHILD=1", "GOMAXPROCS=4")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, tailOf(string(out), 3000))
		}
		return
	}
	db := testDB(t)
	const n = 40_000
	pad := strings.Repeat("payload ", 60)
	first := storeRowsOver(t, db, n, 72*time.Hour, pad)
	if err := db.runQuery(context.Background(), "* | sort by (_time) asc | fields "+logColumns, func(*logstorage.DataBlock) {}); err == nil {
		t.Fatal("the test data fits the sort memory; it proves nothing")
	}
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}

	rows := func(path string) []string {
		t.Helper()
		w := exportReq(api, path)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, tailOf(w.Body.String(), 300))
		}
		recs, err := csv.NewReader(w.Body).ReadAll()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var nums []string
		for _, r := range recs[1:] {
			nums = append(nums, r[10][:6])
		}
		return nums
	}
	expect := func(what string, got []string, from, to int) {
		t.Helper()
		if len(got) != to-from {
			t.Fatalf("%s: %d rows, want %d", what, len(got), to-from)
		}
		for i, g := range got {
			if g != fmt.Sprintf("%06d", from+i) {
				t.Fatalf("%s: row %d is %s, want %06d (missing, repeated or out of order)", what, i, g, from+i)
			}
		}
	}
	expect("everything", rows("/api/export?format=csv"), 0, n)
	expect("limit", rows("/api/export?format=csv&limit=30000"), 0, 30_000)

	// a window whose bounds fall exactly on rows includes both
	step := 72 * time.Hour / n
	at := func(i int) string {
		return strconv.FormatFloat(float64(first.Add(time.Duration(i)*step).UnixMicro())/1e6, 'f', 6, 64)
	}
	got := rows("/api/export?format=csv&since=" + at(5000) + "&until=" + at(35000))
	if len(got) < 29_999 || len(got) > 30_001 {
		t.Fatalf("window: %d rows, want about 30001", len(got))
	}
}

func tailOf(s string, n int) string { return s[max(0, len(s)-n):] }

// cancelAfter cancels a request once enough of the answer was written.
type cancelAfter struct {
	*httptest.ResponseRecorder
	left   int
	cancel func()
}

func (c *cancelAfter) Write(p []byte) (int, error) {
	if c.left -= len(p); c.left <= 0 {
		c.cancel()
	}
	return c.ResponseRecorder.Write(p)
}

// An export that breaks off must not look like a complete file: the
// connection is aborted, so the browser reports a failed download.
func TestBrokenOffExportIsNotAValidFile(t *testing.T) {
	db := testDB(t)
	storeRowsOver(t, db, 60_000, 24*time.Hour, strings.Repeat("payload ", 20))
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &cancelAfter{httptest.NewRecorder(), 200_000, cancel}
	var aborted any
	func() {
		defer func() { aborted = recover() }()
		api.ServeHTTP(w, httptest.NewRequest("GET", "/api/export?format=json", nil).WithContext(ctx))
	}()
	if aborted != http.ErrAbortHandler {
		t.Errorf("connection not aborted (recovered %v)", aborted)
	}
	if json.Valid(w.Body.Bytes()) {
		t.Errorf("%d bytes of a broken-off export form a valid JSON file", w.Body.Len())
	}
}
