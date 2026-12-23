package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type capturedReq struct {
	header http.Header
	body   string
}

// receiver is a notification endpoint that records what it is sent.
func receiver(t *testing.T, status int) (*httptest.Server, func() []capturedReq) {
	t.Helper()
	var mu sync.Mutex
	var got []capturedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, capturedReq{r.Header.Clone(), string(b)})
		mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []capturedReq {
		mu.Lock()
		defer mu.Unlock()
		return append([]capturedReq(nil), got...)
	}
}

func waitReqs(t *testing.T, get func() []capturedReq, n int) []capturedReq {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(get()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d notifications, want %d", len(get()), n)
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(3 * alertCoalesce) // nothing more should follow
	return get()
}

func notifySetup(t *testing.T, format string, status int) (*Database, *APIServer, func() []capturedReq) {
	t.Helper()
	srv, get := receiver(t, status)
	db, api := alertSetup(t, `{"name":"disk","pattern":"disk"}`)
	api.forwarder = NewForwarder(nil)
	body := `{"notify_url":"` + srv.URL + `/topic?token=abc","notify_format":"` + format + `"}`
	if w := apiCall(t, api, "POST", "/api/settings", body); w.Code != 200 {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	return db, api, get
}

func diskLines(n int) []string {
	var l []string
	for i := 0; i < n; i++ {
		l = append(l, syslogLine(10, "2026-01-01T00:00:00Z", "nas", "smartd", "disk sda failing"))
	}
	return l
}

func TestNotifyJSON(t *testing.T) {
	db, _, get := notifySetup(t, "json", 200)
	seedLogs(t, db, diskLines(5)...) // grouped: one new alert, one notification
	reqs := waitReqs(t, get, 1)
	if len(reqs) != 1 {
		t.Fatalf("%d notifications for one grouped alert", len(reqs))
	}
	if ct := reqs[0].header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	var p struct {
		Source string `json:"source"`
		Alerts []struct {
			Rule     string `json:"rule"`
			Host     string `json:"host"`
			App      string `json:"app"`
			Severity int    `json:"severity"`
			Message  string `json:"message"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal([]byte(reqs[0].body), &p); err != nil {
		t.Fatalf("%v: %s", err, reqs[0].body)
	}
	if len(p.Alerts) != 1 || p.Alerts[0].Rule != "disk" || p.Alerts[0].Host != "nas" ||
		p.Alerts[0].App != "smartd" || p.Alerts[0].Severity != 2 || p.Alerts[0].Message != "disk sda failing" {
		t.Fatalf("payload: %s", reqs[0].body)
	}
}

func TestNotifyNtfy(t *testing.T) {
	db, _, get := notifySetup(t, "ntfy", 200)
	seedLogs(t, db, diskLines(1)...)
	r := waitReqs(t, get, 1)[0]
	if !strings.Contains(r.header.Get("Title"), "disk") || !strings.Contains(r.header.Get("Title"), "nas") {
		t.Fatalf("title %q", r.header.Get("Title"))
	}
	if r.header.Get("Priority") != "5" { // critical
		t.Fatalf("priority %q", r.header.Get("Priority"))
	}
	if !strings.Contains(r.body, "disk sda failing") {
		t.Fatalf("body %q", r.body)
	}
}

func TestNotifyGotify(t *testing.T) {
	db, _, get := notifySetup(t, "gotify", 200)
	seedLogs(t, db, diskLines(1)...)
	r := waitReqs(t, get, 1)[0]
	var m struct {
		Title    string `json:"title"`
		Message  string `json:"message"`
		Priority int    `json:"priority"`
	}
	if err := json.Unmarshal([]byte(r.body), &m); err != nil {
		t.Fatalf("%v: %s", err, r.body)
	}
	if !strings.Contains(m.Title, "nas") || !strings.Contains(m.Message, "disk sda failing") || m.Priority < 8 {
		t.Fatalf("gotify payload: %+v", m)
	}
}

func TestNotifyTestEndpoint(t *testing.T) {
	_, api, get := notifySetup(t, "ntfy", 200)
	if w := apiCall(t, api, "POST", "/api/notify/test", ""); w.Code != 200 {
		t.Fatalf("test notification: %d %s", w.Code, w.Body.String())
	}
	if len(get()) != 1 {
		t.Fatalf("%d test notifications sent", len(get()))
	}

	_, api, _ = notifySetup(t, "json", 500)
	w := apiCall(t, api, "POST", "/api/notify/test", "")
	if w.Code != 502 || !strings.Contains(w.Body.String(), "500") {
		t.Fatalf("failing endpoint: %d %s", w.Code, w.Body.String())
	}
	var st struct {
		Notify struct {
			LastError string `json:"last_error"`
		} `json:"notify"`
	}
	json.Unmarshal(apiCall(t, api, "GET", "/api/settings", "").Body.Bytes(), &st)
	if st.Notify.LastError == "" {
		t.Fatal("settings do not report the notification error")
	}
}

func TestNotifySettingsValidated(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	for _, body := range []string{
		`{"notify_url":"ftp://example.com/x"}`,
		`{"notify_url":"not a url"}`,
		`{"notify_format":"carrier-pigeon"}`,
	} {
		if w := apiCall(t, api, "POST", "/api/settings", body); w.Code != 400 {
			t.Fatalf("%s accepted: %d", body, w.Code)
		}
	}
	if w := apiCall(t, api, "POST", "/api/settings", `{"notify_url":""}`); w.Code != 200 {
		t.Fatalf("clearing notify_url: %d %s", w.Code, w.Body.String())
	}
}

// Web hook addresses carry secrets (?token=…, or in the path for Discord
// and Slack); errors reach the log and the Settings page.
func TestNotifyErrorsDoNotRevealTheAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	refused := httptest.NewServer(nil)
	refused.Close()
	defer srv.Close()
	for _, base := range []string{srv.URL, refused.URL} {
		n := NewNotifier(func() (string, string) {
			return strings.Replace(base, "http://", "http://me:PASSWORD@", 1) + "/hooks/PATHSECRET?token=TOKENSECRET", "gotify"
		})
		err := n.Send(t.Context(), []alertRow2{{RuleName: "r", Host: "h"}})
		if err == nil {
			t.Fatal("send succeeded")
		}
		last, _ := n.Stats()["last_error"].(string)
		for _, secret := range []string{"PASSWORD", "PATHSECRET", "TOKENSECRET"} {
			if strings.Contains(err.Error(), secret) || strings.Contains(last, secret) {
				t.Errorf("error reveals %s: %v", secret, err)
			}
		}
		if host := strings.TrimPrefix(base, "http://"); !strings.Contains(err.Error(), host) {
			t.Errorf("error does not name the server %s: %v", host, err)
		}
	}
}
