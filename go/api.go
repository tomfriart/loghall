package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ── HTTP API ──

type APIServer struct {
	db          *Database
	broadcaster *Broadcaster
	forwarder   *Forwarder
	version     string
	uiUser      string
	uiPass      string
	staticDir   string

	// closing is closed when HTTP shutdown begins; long-lived SSE streams
	// watch it, since Shutdown does not cancel in-flight request contexts.
	// nil (tests) never fires.
	closing chan struct{}

	once    sync.Once
	handler http.Handler
}

// ServeHTTP builds the router on first use, so tests can construct an
// APIServer literal and call it directly.
func (s *APIServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.once.Do(func() { s.handler = s.routes() })
	s.handler.ServeHTTP(w, r)
}

// routes registers every endpoint with its HTTP method. Requests with the
// wrong method get 405, so nothing that changes state can be triggered by a
// GET (an <img> tag, a link preview, a prefetcher). Cross-site browser
// requests that change state are refused by CrossOriginProtection, and every
// route except /api/health requires basic auth when a password is set.
func (s *APIServer) routes() http.Handler {
	mux := http.NewServeMux()

	// web UI
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /index.html", s.handleIndex)
	mux.HandleFunc("GET /static/{path...}", s.handleStatic)

	// read-only API
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/logs", s.handleLogs)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/hosts", s.handleHosts)
	mux.HandleFunc("GET /api/apps", s.handleApps)
	mux.HandleFunc("GET /api/histogram", s.handleHistogram)
	mux.HandleFunc("GET /api/pulse", s.handlePulse)
	mux.HandleFunc("GET /api/stream", s.handleStream)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.HandleFunc("GET /api/export", s.handleExport)

	// configuration
	mux.HandleFunc("GET /api/settings", s.handleSettingsGet)
	mux.HandleFunc("POST /api/settings", s.handleSettingsPost)
	mux.HandleFunc("GET /api/retention/hosts", s.handleHostRetention)
	mux.HandleFunc("POST /api/retention/hosts", s.handleHostRetentionSet)
	mux.HandleFunc("DELETE /api/retention/hosts", s.handleHostRetentionDelete)
	mux.HandleFunc("GET /api/retention/severities", s.handleSevRetention)
	mux.HandleFunc("POST /api/retention/severities", s.handleSevRetentionSet)
	mux.HandleFunc("DELETE /api/retention/severities", s.handleSevRetentionDelete)
	mux.HandleFunc("GET /api/filters/hosts", s.handleSevFilterGet)
	mux.HandleFunc("POST /api/filters/hosts", s.handleSevFilterSet)
	mux.HandleFunc("DELETE /api/filters/hosts", s.handleSevFilterDelete)
	mux.HandleFunc("GET /api/rules", s.handleRulesGet)
	mux.HandleFunc("POST /api/rules", s.handleRuleCreate)
	mux.HandleFunc("DELETE /api/rules/{id}", s.handleRuleDelete)
	mux.HandleFunc("GET /api/views", s.handleViewsGet)
	mux.HandleFunc("POST /api/views", s.handleViewCreate)
	mux.HandleFunc("DELETE /api/views/{id}", s.handleViewDelete)

	// alerts
	mux.HandleFunc("GET /api/alerts", s.handleAlertsGet)
	mux.HandleFunc("POST /api/alerts/ack", s.handleAlertsAck)
	mux.HandleFunc("POST /api/alerts/ack/{id}", s.handleAlertAckOne)
	mux.HandleFunc("POST /api/notify/test", s.handleNotifyTest)

	// destructive / maintenance
	mux.HandleFunc("POST /api/logs/clear", s.handleClearLogs)
	mux.HandleFunc("POST /api/logs/delete", s.handleDeleteHostLogs)
	mux.HandleFunc("POST /api/maintenance/rebuild-stats", s.handleRebuildStats)
	mux.HandleFunc("POST /api/maintenance/backup", s.handleBackup)

	csrf := http.NewCrossOriginProtection()
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.errResp(w, "cross-origin request refused", http.StatusForbidden)
	}))
	return s.withAuth(csrf.Handler(mux))
}

// withAuth enforces basic auth on everything except /api/health, which
// stays open so container healthchecks work; it exposes only version and
// runtime stats.
func (s *APIServer) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.uiPass != "" && r.URL.Path != "/api/health" && !s.credentialsOK(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="loghall", charset="UTF-8"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// credentialsOK compares in constant time. Hashing first gives both sides
// the same length, so the comparison leaks neither content nor length.
func (s *APIServer) credentialsOK(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	gu, wu := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(s.uiUser))
	gp, wp := sha256.Sum256([]byte(pass)), sha256.Sum256([]byte(s.uiPass))
	return subtle.ConstantTimeCompare(gu[:], wu[:])&subtle.ConstantTimeCompare(gp[:], wp[:]) == 1
}

// handleHealth is the container health check (no login): 200 while logs
// can be stored, 503 with a "problem" when storage writes fail or the
// disk is almost full.
func (s *APIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	h := s.db.Health()
	out := map[string]interface{}{"version": s.version,
		"build": BUILD_NUM, "build_date": BUILD_DATE, "time": time.Now().Unix(),
		"uptime_s": int(time.Since(processStart).Seconds()),
		"heap_mb":  ms.HeapAlloc >> 20, "goroutines": runtime.NumGoroutine()}
	hb, _ := json.Marshal(h)
	_ = json.Unmarshal(hb, &out)
	if !h.OK {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(out)
		return
	}
	s.jsonResp(w, out)
}

func (s *APIServer) jsonResp(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func (s *APIServer) errResp(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// maxBodyBytes bounds every JSON request body.
const maxBodyBytes = 1 << 20

// decodeBody decodes a JSON request body into v. An empty body leaves v
// untouched (several POST endpoints take no body).
func decodeBody(r *http.Request, v interface{}) error {
	err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(v)
	if err == nil || errors.Is(err, io.EOF) {
		return nil
	}
	return fmt.Errorf("invalid request body: %v", err)
}

// flexInt accepts a JSON number or a numeric string ("30").
type flexInt struct{ V int }

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if v, err := strconv.Atoi(s); err == nil {
		f.V = v
		return nil
	}
	if x, err := strconv.ParseFloat(s, 64); err == nil && x == float64(int(x)) {
		f.V = int(x)
		return nil
	}
	return fmt.Errorf("%s is not an integer", b)
}

// flexFloat accepts a JSON number or a numeric string.
type flexFloat struct{ V float64 }

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseFloat(strings.Trim(string(b), `"`), 64)
	if err != nil {
		return fmt.Errorf("%s is not a number", b)
	}
	f.V = v
	return nil
}

// flexBool accepts true/false, "1"/"0" and "true"/"false".
type flexBool struct{ V bool }

func (f *flexBool) UnmarshalJSON(b []byte) error {
	switch strings.Trim(string(b), `"`) {
	case "true", "1":
		f.V = true
	case "false", "0", "":
		f.V = false
	default:
		return fmt.Errorf("%s is not a boolean", b)
	}
	return nil
}

func (s *APIServer) qs(r *http.Request) map[string]string {
	q := r.URL.Query()
	m := make(map[string]string)
	for k := range q {
		m[k] = q.Get(k)
	}
	return m
}

func (s *APIServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	s.serveStatic(w, "index.html")
}

func (s *APIServer) handleStatic(w http.ResponseWriter, r *http.Request) {
	s.serveStatic(w, r.PathValue("path"))
}

// contentSecurityPolicy lets the UI run only its own script file. Log text
// comes from the network: should the page ever fail to escape it, the browser
// still refuses to run it. Inline styles are used throughout the UI.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"object-src 'none'; base-uri 'none'; form-action 'self'"

// serveStatic serves name from the static directory. fs.ValidPath rejects
// "..", absolute paths and empty elements, and os.DirFS never leaves its
// root, so no request can read a file outside the static directory.
func (s *APIServer) serveStatic(w http.ResponseWriter, name string) {
	if !fs.ValidPath(name) || strings.Contains(name, `\`) {
		http.NotFound(w, nil)
		return
	}
	data, err := fs.ReadFile(os.DirFS(s.staticDir), name)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	ct := mime.TypeByExtension(path.Ext(name))
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	w.Write(data)
}
