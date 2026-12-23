package main

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

type alertJSON struct {
	ID       int64   `json:"id"`
	Host     string  `json:"host"`
	App      string  `json:"app"`
	Count    int     `json:"count"`
	Acked    int     `json:"acked"`
	LastAt   float64 `json:"last_at"`
	Severity int     `json:"severity"`
}

func apiCall(t *testing.T, api *APIServer, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func listAlerts(t *testing.T, api *APIServer) []alertJSON {
	t.Helper()
	var out []alertJSON
	if err := json.Unmarshal(apiCall(t, api, "GET", "/api/alerts", "").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func unacked(t *testing.T, api *APIServer) int {
	t.Helper()
	var st struct {
		Unacked int `json:"unacked_alerts"`
	}
	json.Unmarshal(apiCall(t, api, "GET", "/api/stats", "").Body.Bytes(), &st)
	return st.Unacked
}

// waitAlerts waits until the alert list has n entries.
func waitAlerts(t *testing.T, api *APIServer, n int) []alertJSON {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		a := listAlerts(t, api)
		if len(a) == n {
			time.Sleep(alertCoalesce * 2) // let a trailing group update land
			return listAlerts(t, api)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d alerts, want %d: %+v", len(a), n, a)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func alertSetup(t *testing.T, rule string) (*Database, *APIServer) {
	t.Helper()
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster}
	if w := apiCall(t, api, "POST", "/api/rules", rule); w.Code != 200 {
		t.Fatalf("rule: %d %s", w.Code, w.Body.String())
	}
	return db, api
}

func boom(n int, host string) []string {
	var lines []string
	for i := 0; i < n; i++ {
		lines = append(lines, syslogLine(11, "2026-01-01T00:00:00Z", host, "nginx", "boom"))
	}
	return lines
}

// TestAlertsGroupRepeats: one noisy log line used to create one alert per
// occurrence; repeats of a rule on a host now raise the open alert's count.
func TestAlertsGroupRepeats(t *testing.T) {
	db, api := alertSetup(t, `{"name":"boom","pattern":"boom"}`)
	seedLogs(t, db, append(boom(50, "h1"), boom(3, "h2")...)...)
	got := map[string]alertJSON{}
	for _, a := range waitAlerts(t, api, 2) {
		got[a.Host] = a
	}
	if got["h1"].Count != 50 || got["h2"].Count != 3 {
		t.Fatalf("counts: %+v", got)
	}
	if got["h1"].App != "nginx" {
		t.Fatalf("alert app = %q", got["h1"].App)
	}
	if n := unacked(t, api); n != 2 {
		t.Fatalf("unacked_alerts = %d, want 2", n)
	}
}

func TestAlertsCooldownZeroDoesNotGroup(t *testing.T) {
	db, api := alertSetup(t, `{"name":"boom","pattern":"boom","cooldown_s":0}`)
	seedLogs(t, db, boom(5, "h1")...)
	waitAlerts(t, api, 5)
}

func TestAlertsAckStartsNewGroup(t *testing.T) {
	db, api := alertSetup(t, `{"name":"boom","pattern":"boom"}`)
	seedLogs(t, db, boom(3, "h1")...)
	waitAlerts(t, api, 1)
	if w := apiCall(t, api, "POST", "/api/alerts/ack", ""); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if n := unacked(t, api); n != 0 {
		t.Fatalf("unacked after ack all = %d", n)
	}
	for _, l := range boom(2, "h1") {
		db.Ingest([]byte(l), "udp", "10.0.0.1")
	}
	a := waitAlerts(t, api, 2) // newest first
	if a[0].Acked != 0 || a[0].Count != 2 || a[1].Acked != 1 || a[1].Count != 3 {
		t.Fatalf("after ack: %+v", a)
	}
	if n := unacked(t, api); n != 1 {
		t.Fatalf("unacked = %d, want 1", n)
	}
	apiCall(t, api, "POST", "/api/alerts/ack/"+strconv.FormatInt(a[0].ID, 10), "")
	if n := unacked(t, api); n != 0 {
		t.Fatalf("unacked after ack one = %d", n)
	}
}

func TestAlertsAreCapped(t *testing.T) {
	db := testDB(t)
	batch := make([]alertRow2, alertsCap+50)
	now := float64(time.Now().Unix())
	for i := range batch {
		batch[i] = alertRow2{RuleID: 1, RuleName: "r", Host: "h", CreatedAt: now} // cooldown 0: no grouping
	}
	if _, err := db.meta.AlertsAdd(batch); err != nil {
		t.Fatal(err)
	}
	list, _ := db.meta.AlertsList(2 * alertsCap)
	if len(list) != alertsCap || list[0].ID != int64(alertsCap+50) {
		t.Fatalf("kept %d alerts (newest id %d), want %d ending at %d", len(list), list[0].ID, alertsCap, alertsCap+50)
	}
	if n := db.meta.AlertsUnackedCount(); n != alertsCap {
		t.Fatalf("unacked = %d, want %d", n, alertsCap)
	}
	if err := db.meta.AlertsPrune(now + 1); err != nil {
		t.Fatal(err)
	}
	if n := db.meta.AlertsUnackedCount(); n != 0 {
		t.Fatalf("unacked after prune = %d", n)
	}
}

func TestRuleValidation(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster}
	if w := apiCall(t, api, "POST", "/api/rules", `{"name":"bad","pattern":"(","is_regex":true}`); w.Code != 400 {
		t.Fatalf("invalid regex accepted: %d %s", w.Code, w.Body.String())
	}
	if w := apiCall(t, api, "POST", "/api/rules", `{"name":"any","pattern":"x"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var rules []struct {
		MaxSeverity int `json:"max_severity"`
		CooldownS   int `json:"cooldown_s"`
	}
	json.Unmarshal(apiCall(t, api, "GET", "/api/rules", "").Body.Bytes(), &rules)
	if len(rules) != 1 || rules[0].MaxSeverity != 7 || rules[0].CooldownS != 60 {
		t.Fatalf("rule defaults: %+v (want max_severity 7, cooldown_s 60)", rules)
	}
}

// The "open alert" index gets one entry per rule and host; entries whose
// alert is gone were never removed.
func TestOpenAlertIndexIsPruned(t *testing.T) {
	db := rawDB(t, config{})
	m := db.meta
	add := func(host string, at float64) {
		t.Helper()
		if _, err := m.AlertsAdd([]alertRow2{{RuleID: 1, Host: host, CreatedAt: at, cooldown: 60}}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		add("old-"+strconv.Itoa(i), 1000)
	}
	add("recent", 9000)
	if err := m.AlertsPrune(5000); err != nil {
		t.Fatal(err)
	}
	n := 0
	m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktAlertOpen).ForEach(func(k, v []byte) error { n++; return nil })
	})
	if n != 1 {
		t.Fatalf("%d index entries after pruning, want 1", n)
	}
	// the recent alert still groups its repeats
	add("recent", 9030)
	if l, _ := m.AlertsList(10); len(l) != 1 || l[0].Count != 2 {
		t.Fatalf("alerts after a repeat: %+v", l)
	}
}
