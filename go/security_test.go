package main

// Regression tests for the security and data-loss findings of the code
// review: static-file path traversal, state changes over GET / cross-site
// requests, phrase-vs-exact host matching, allowlist truncation and
// settings validation.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// rawRequest sends path verbatim (no client-side dot-segment cleaning).
func rawRequest(t *testing.T, addr, method, path string, hdr map[string]string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, path, addr)
	for k, v := range hdr {
		fmt.Fprintf(c, "%s: %s\r\n", k, v)
	}
	fmt.Fprint(c, "Content-Length: 0\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestStaticRejectsPathTraversal(t *testing.T) {
	dir := t.TempDir()
	static := filepath.Join(dir, "static")
	if err := os.MkdirAll(static, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(static, "index.html"), []byte("<html>ui</html>"), 0o644)
	os.WriteFile(filepath.Join(static, "app.js"), []byte("js"), 0o644)
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("TOP-SECRET"), 0o644)

	srv := httptest.NewServer(&APIServer{staticDir: static})
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	for _, p := range []string{
		"/static/../secret.txt",
		"/static/%2e%2e/secret.txt",
		"/static/..%2fsecret.txt",
		"/static/%2e%2e%2fsecret.txt",
		"/static/../../../../etc/hostname",
	} {
		if code, body := rawRequest(t, addr, "GET", p, nil); code == 200 || strings.Contains(body, "TOP-SECRET") {
			t.Fatalf("GET %s served a file outside the static dir: %d %q", p, code, body)
		}
	}
	// legitimate files still work
	if code, body := rawRequest(t, addr, "GET", "/static/app.js", nil); code != 200 || body != "js" {
		t.Fatalf("/static/app.js: %d %q", code, body)
	}
	if code, body := rawRequest(t, addr, "GET", "/", nil); code != 200 || !strings.Contains(body, "ui") {
		t.Fatalf("/: %d %q", code, body)
	}
}

func TestStateChangingEndpointsRejectGET(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(14, "2026-01-01T00:00:00Z", "a", "x", "keep me"))
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	for _, p := range []string{
		"/api/logs/clear", "/api/logs/delete", "/api/alerts/ack", "/api/alerts/ack/1",
		"/api/maintenance/rebuild-stats", "/api/maintenance/backup",
	} {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: status %d, want 405", p, w.Code)
		}
	}
	if n := db.countQuery(context.Background(), "*"); n != 1 {
		t.Fatalf("a GET request deleted data: %d rows left, want 1", n)
	}
}

func TestCrossSiteWritesRejected(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(14, "2026-01-01T00:00:00Z", "a", "x", "keep me"))
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}

	for _, hdr := range []map[string]string{
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Site": "same-site"}, // another app on the same NAS
		{"Origin": "http://evil.example"},
	} {
		r := httptest.NewRequest("POST", "http://nas:8081/api/logs/clear", nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("POST /api/logs/clear with %v: status %d, want 403", hdr, w.Code)
		}
	}
	if n := db.countQuery(context.Background(), "*"); n != 1 {
		t.Fatalf("cross-site request deleted data: %d rows left", n)
	}

	// the UI itself (same origin) and non-browser clients (curl) still work
	for _, hdr := range []map[string]string{{"Sec-Fetch-Site": "same-origin"}, {}} {
		r := httptest.NewRequest("POST", "http://nas:8081/api/alerts/ack", nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Errorf("POST /api/alerts/ack with %v: status %d, want 200", hdr, w.Code)
		}
	}
}

func TestDefaultUIPasswordIsChangeMe(t *testing.T) {
	t.Setenv("UI_PASSWORD", "")
	if got := loadConfig().UIPassword; got != "ChangeMe" {
		t.Fatalf("default UI password = %q, want ChangeMe", got)
	}
	t.Setenv("UI_PASSWORD", "s3cret")
	if got := loadConfig().UIPassword; got != "s3cret" {
		t.Fatalf("UI_PASSWORD not honoured: %q", got)
	}
}

func TestAuthRequiredByDefault(t *testing.T) {
	t.Setenv("UI_PASSWORD", "")
	cfg := loadConfig()
	api := &APIServer{uiUser: cfg.UIUser, uiPass: cfg.UIPassword, staticDir: t.TempDir()}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/settings", nil))
	if w.Code != 401 {
		t.Fatalf("unauthenticated request: %d, want 401", w.Code)
	}
	r := httptest.NewRequest("GET", "/api/settings", nil)
	r.SetBasicAuth("admin", "wrong")
	w = httptest.NewRecorder()
	api.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("wrong password: %d, want 401", w.Code)
	}
}

// seedHosts ingests one row per host and returns when all are queryable.
func seedHosts(t *testing.T, db *Database, hosts ...string) {
	t.Helper()
	var lines []string
	for _, h := range hosts {
		lines = append(lines, syslogLine(14, "2026-01-01T00:00:00Z", h, "app", "msg from "+h))
	}
	seedLogs(t, db, lines...)
}

var lookalikeHosts = []string{"web", "web-01", "web.lan", "webserver"}

func TestHostFilterIsExactInLogsHistogramAndExport(t *testing.T) {
	db := testDB(t)
	seedHosts(t, db, lookalikeHosts...)
	api := &APIServer{db: db, broadcaster: db.broadcaster}

	rows, err := db.queryLogs(context.Background(), map[string]string{"host": "web"}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Host != "web" {
		t.Fatalf("?host=web returned %d rows: %v", len(rows), hostsOf(rows))
	}

	now := time.Now().Unix()
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET",
		fmt.Sprintf("/api/histogram?host=web&since=%d&until=%d", now-3600, now+60), nil))
	var h struct{ Total int }
	json.Unmarshal(w.Body.Bytes(), &h)
	if h.Total != 1 {
		t.Fatalf("histogram host=web total = %d, want 1 (%s)", h.Total, w.Body.String())
	}

	w = exportReq(api, "/api/export?format=json&host=web")
	var ex []logEntry
	if err := json.Unmarshal(w.Body.Bytes(), &ex); err != nil {
		t.Fatalf("export json: %v %s", err, w.Body.String())
	}
	if len(ex) != 1 || ex[0].Host != "web" {
		t.Fatalf("export host=web: %v", hostsOf(ex))
	}
}

func TestDeleteHostOnlyDeletesThatHost(t *testing.T) {
	db := testDB(t)
	seedHosts(t, db, lookalikeHosts...)
	api := &APIServer{db: db, broadcaster: db.broadcaster}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/logs/delete", strings.NewReader(`{"host":"web"}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"deleted":1`) {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	got := hostCounts(db)
	if got["web"] != 0 || got["web-01"] != 1 || got["web.lan"] != 1 || got["webserver"] != 1 {
		t.Fatalf("rows per host after deleting web: %v", got)
	}
}

// waitDeleteTasksIdle waits until storage has no pending delete tasks.
func waitDeleteTasksIdle(t *testing.T, db *Database) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		tasks, err := db.storage.DeleteActiveTasks(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(tasks) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d delete tasks still pending", len(tasks))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestHostRetentionOverrideIsExact(t *testing.T) {
	db := testDB(t)
	old := float64(time.Now().Add(-48 * time.Hour).Unix())
	var batch []logEntry
	for _, h := range lookalikeHosts {
		batch = append(batch, logEntry{ReceivedAt: old, Host: h, App: "app", Severity: 6, Facility: 1, Message: "old " + h})
	}
	if !db.writeBatch(context.Background(), batch) {
		t.Fatal("writeBatch failed")
	}
	waitRows(t, db, "*", int64(len(batch)))

	// keep "web" for 1 day; every other host follows the 30-day global value
	if err := db.meta.HostRetentionSet("web", 1); err != nil {
		t.Fatal(err)
	}
	db.purge()
	waitDeleteTasksIdle(t, db)
	got := hostCounts(db)
	if got["web"] != 0 || got["web-01"] != 1 || got["web.lan"] != 1 || got["webserver"] != 1 {
		t.Fatalf("rows per host after 1-day override on web: %v", got)
	}
}

func TestAllowlistSavedInFull(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	list := "10.0.0.0/8, 172.16.0.0/12, 192.168.1.0/24, 192.168.10.0/24, 192.168.100.0/24, 203.0.113.7"
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/settings", strings.NewReader(`{"allow_cidrs":"`+list+`"}`)))
	if w.Code != 200 {
		t.Fatalf("save allowlist: %d %s", w.Code, w.Body.String())
	}
	for _, ip := range []string{"192.168.100.7", "203.0.113.7", "10.1.2.3"} {
		if !db.ipAllowed(ip) {
			t.Errorf("%s should be allowed by %q", ip, list)
		}
	}
	for _, ip := range []string{"200.1.2.3", "203.0.113.8"} {
		if db.ipAllowed(ip) {
			t.Errorf("%s should be rejected by %q", ip, list)
		}
	}
}

func TestAllowlistInvalidEntryRejected(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	api.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/settings",
		strings.NewReader(`{"allow_cidrs":"10.0.0.0/8"}`)))
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/settings",
		strings.NewReader(`{"allow_cidrs":"10.0.0.0/8, 192.168.1.0/33, nonsense"}`)))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "192.168.1.0/33") {
		t.Fatalf("invalid allowlist: %d %s, want 400 naming the bad entry", w.Code, w.Body.String())
	}
	if got := db.meta.GetSetting("allow_cidrs", ""); got != "10.0.0.0/8" {
		t.Fatalf("invalid allowlist overwrote the saved one: %q", got)
	}
}

func TestSettingsRejectsWrongTypes(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	for _, body := range []string{
		`{"retention_days":"abc"}`,
		`{"forward_proto":"carrier-pigeon"}`,
		`{"theme":"neon"}`,
	} {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("POST", "/api/settings", strings.NewReader(body)))
		if w.Code != 400 {
			t.Errorf("POST %s: status %d, want 400", body, w.Code)
		}
	}
	// a numeric string is fine
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/settings", strings.NewReader(`{"retention_days":"45"}`)))
	if w.Code != 200 || db.meta.GetSetting("retention_days", "") != "45" {
		t.Fatalf(`retention_days "45": %d %s`, w.Code, w.Body.String())
	}
}

func TestRejectedCountsEveryPacket(t *testing.T) {
	db := testDB(t)
	db.meta.SetSettings(map[string]string{"allow_cidrs": "10.0.0.0/8"})
	db.loadAllowCIDRs()
	for i := 0; i < 1000; i++ {
		db.ipAllowed("203.0.113.9")
	}
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/settings", nil))
	var s struct{ Rejected int64 }
	json.Unmarshal(w.Body.Bytes(), &s)
	if s.Rejected != 1000 {
		t.Fatalf("rejected = %d after 1000 rejected packets", s.Rejected)
	}
}

func TestHistoryReturnsStructuredData(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db,
		`<14>1 2026-01-01T00:00:00Z h app 1 - [meta k="v"] hello`,
		`<14>1 2026-01-01T00:00:00Z h app 1 - - {"user":"bob","n":3}`)
	rows, err := db.queryLogs(context.Background(), map[string]string{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	var sd, js bool
	for _, r := range rows {
		if m, ok := r.Structured["meta"].(map[string]interface{}); ok && m["k"] == "v" {
			sd = true
		}
		if m, ok := r.Structured["json"].(map[string]interface{}); ok && m["user"] == "bob" {
			js = true
		}
	}
	if !sd || !js {
		t.Fatalf("structured data missing from history rows (sd=%v json=%v): %+v", sd, js, rows)
	}
}

func TestLogsLimitClamped(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(14, "2026-01-01T00:00:00Z", "h", "a", "x"))
	api := &APIServer{db: db, broadcaster: db.broadcaster}
	for _, l := range []string{"-1", "0", "abc", "5000"} {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("GET", "/api/logs?limit="+l, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"host":"h"`) {
			t.Errorf("limit=%s: %d %s", l, w.Code, w.Body.String())
		}
	}
}

func hostsOf(es []logEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Host)
	}
	return out
}

func hostCounts(db *Database) map[string]int64 {
	out := map[string]int64{}
	for _, h := range lookalikeHosts {
		out[h] = db.countQuery(context.Background(), "host:="+strconv.Quote(h))
	}
	return out
}

// Log text is untrusted. Should a page ever fail to escape it, the browser
// must still refuse to run it.
func TestWebUIForbidsInlineScripts(t *testing.T) {
	api := &APIServer{staticDir: filepath.Join("..", "static")}
	for _, p := range []string{"/", "/index.html", "/static/app.js"} {
		csp := apiCall(t, api, "GET", p, "").Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "default-src 'self'") ||
			strings.Contains(strings.SplitN(csp, "style-src", 2)[0], "unsafe") {
			t.Errorf("%s: Content-Security-Policy = %q", p, csp)
		}
	}
}

// UI_LOGIN=off opens the UI without a password, also when UI_PASSWORD is
// set. Anything that is not clearly "off" keeps the login.
func TestLoginSwitch(t *testing.T) {
	for _, c := range []struct {
		login, password string
		open            bool
	}{
		{"", "", false}, {"", "s3cret", false},
		{"on", "", false}, {"true", "s3cret", false}, {"offf", "s3cret", false},
		{"off", "", true}, {"off", "s3cret", true}, {" OFF ", "s3cret", true},
		{"false", "s3cret", true}, {"no", "s3cret", true}, {"0", "s3cret", true},
	} {
		t.Setenv("UI_LOGIN", c.login)
		t.Setenv("UI_PASSWORD", c.password)
		cfg := loadConfig()
		api := &APIServer{uiUser: cfg.UIUser, uiPass: cfg.UIPassword, staticDir: t.TempDir()}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("GET", "/no-such-page", nil))
		if open := w.Code != 401; open != c.open {
			t.Errorf("UI_LOGIN=%q UI_PASSWORD=%q: open without login = %v, want %v", c.login, c.password, open, c.open)
		}
	}
}
