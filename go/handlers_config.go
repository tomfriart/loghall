package main

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func (s *APIServer) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	get := s.db.meta.GetSetting
	fwdStats := s.forwarder.Stats()

	// disk usage of the volume holding the data directory
	disk := map[string]int64{"total": 0, "free": 0, "used": 0}
	if total, free, err := getDiskUsage(s.db.cfg.DataDir); err == nil {
		disk["total"], disk["free"], disk["used"] = total, free, total-free
	}

	fwd := s.db.forwardSettings()
	s.jsonResp(w, map[string]interface{}{
		"retention_days": s.db.RetentionDays(),
		"db_bytes":       s.db.DataBytes(),
		"backup_bytes":   s.db.BackupBytes(),
		"disk":           disk,
		"allow_cidrs":    get("allow_cidrs", ""),
		"rejected":       s.db.Rejected(),
		"theme":          get("theme", "dark"),
		"forward": map[string]interface{}{
			"enabled":      fwd.enabled,
			"host":         fwd.host,
			"port":         fwd.port,
			"proto":        fwd.proto,
			"min_severity": fwd.minSev,
			"sent":         fwdStats["sent"],
			"dropped":      fwdStats["dropped"],
			"queue":        fwdStats["queue"],
			"last_error":   fwdStats["last_error"],
		},
		"notify":      s.db.notifier.Stats(),
		"tz":          get("tz", ""),
		"time_format": get("time_format", "24"),
		"date_format": get("date_format", "ymd"),
	})
}

// settingsUpdate is the POST /api/settings body. Every field is optional;
// only the fields present are validated and saved. Unknown fields (e.g. the
// retired compress_after_days) are ignored.
type settingsUpdate struct {
	RetentionDays      *flexInt  `json:"retention_days"`
	ForwardEnabled     *flexBool `json:"forward_enabled"`
	ForwardHost        *string   `json:"forward_host"`
	ForwardPort        *flexInt  `json:"forward_port"`
	ForwardProto       *string   `json:"forward_proto"`
	ForwardMinSeverity *flexInt  `json:"forward_min_severity"`
	AllowCIDRs         *string   `json:"allow_cidrs"`
	TZ                 *string   `json:"tz"`
	TimeFormat         *string   `json:"time_format"`
	DateFormat         *string   `json:"date_format"`
	Theme              *string   `json:"theme"`
	NotifyURL          *string   `json:"notify_url"`
	NotifyFormat       *string   `json:"notify_format"`
}

// validate checks every present field and returns the settings to store.
// Nothing is saved unless the whole update is valid.
func (u *settingsUpdate) validate() (map[string]string, error) {
	out := map[string]string{}
	intIn := func(key string, v *flexInt, lo, hi int) error {
		if v == nil {
			return nil
		}
		if v.V < lo || v.V > hi {
			return fmt.Errorf("%s must be between %d and %d", key, lo, hi)
		}
		out[key] = strconv.Itoa(v.V)
		return nil
	}
	oneOf := func(key string, v *string, allowed ...string) error {
		if v == nil {
			return nil
		}
		for _, a := range allowed {
			if *v == a {
				out[key] = *v
				return nil
			}
		}
		return fmt.Errorf("%s must be one of %s", key, strings.Join(allowed, ", "))
	}
	for _, err := range []error{
		intIn("retention_days", u.RetentionDays, 1, 3650),
		intIn("forward_port", u.ForwardPort, 1, 65535),
		intIn("forward_min_severity", u.ForwardMinSeverity, 0, 7),
		oneOf("forward_proto", u.ForwardProto, "udp", "tcp"),
		oneOf("time_format", u.TimeFormat, "24", "12"),
		oneOf("date_format", u.DateFormat, "ymd", "dmy", "mdy"),
		oneOf("theme", u.Theme, "dark", "light"),
		oneOf("notify_format", u.NotifyFormat, notifyFormats...),
	} {
		if err != nil {
			return nil, err
		}
	}
	if u.ForwardEnabled != nil {
		out["forward_enabled"] = map[bool]string{true: "1", false: "0"}[u.ForwardEnabled.V]
	}
	if u.ForwardHost != nil {
		h := strings.TrimSpace(*u.ForwardHost)
		if len(h) > 253 || strings.IndexFunc(h, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return nil, fmt.Errorf("forward_host is not a valid host name or address")
		}
		out["forward_host"] = h
	}
	if u.AllowCIDRs != nil {
		v := strings.TrimSpace(*u.AllowCIDRs)
		if len(v) > 8192 {
			return nil, fmt.Errorf("allow_cidrs is too long")
		}
		if _, err := parseAllowList(v); err != nil {
			return nil, err
		}
		out["allow_cidrs"] = v
	}
	if u.NotifyURL != nil {
		v := strings.TrimSpace(*u.NotifyURL)
		if err := validNotifyURL(v); err != nil {
			return nil, err
		}
		out["notify_url"] = v
	}
	if u.TZ != nil {
		if *u.TZ != "" {
			if _, err := time.LoadLocation(*u.TZ); err != nil || len(*u.TZ) > 64 {
				return nil, fmt.Errorf("tz %q is not a known time zone", *u.TZ)
			}
		}
		out["tz"] = *u.TZ
	}
	return out, nil
}

func (s *APIServer) handleSettingsPost(w http.ResponseWriter, r *http.Request) {
	var u settingsUpdate
	if err := decodeBody(r, &u); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	kv, err := u.validate()
	if err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if err := s.db.meta.SetSettings(kv); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.applySettings()
	s.applyForwarder()
	if _, ok := kv["retention_days"]; ok {
		s.db.requestPurge()
	}
	s.handleSettingsGet(w, r)
}

// applyForwarder pushes the stored forwarding settings to the forwarder.
func (s *APIServer) applyForwarder() {
	f := s.db.forwardSettings()
	s.forwarder.Configure(f.enabled, f.host, f.port, f.proto, f.minSev)
}

func (s *APIServer) handleHostRetention(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.meta.HostRetentionList()
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleHostRetentionSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string  `json:"host"`
		Days flexInt `json:"days"`
	}
	if err := decodeBody(r, &body); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if body.Host == "" || body.Days.V < 1 || body.Days.V > 3650 {
		s.errResp(w, "host and days (1-3650) are required", 400)
		return
	}
	if err := s.db.meta.HostRetentionSet(body.Host, body.Days.V); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.requestPurge()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleHostRetentionDelete(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if err := s.db.meta.HostRetentionDelete(host); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.requestPurge()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevRetention(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.meta.SevRetentionList()
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleSevRetentionSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Severity flexInt `json:"severity"`
		Days     flexInt `json:"days"`
	}
	if err := decodeBody(r, &body); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if body.Severity.V < 0 || body.Severity.V > 7 || body.Days.V < 1 || body.Days.V > 3650 {
		s.errResp(w, "severity (0-7) and days (1-3650) are required", 400)
		return
	}
	if err := s.db.meta.SevRetentionSet(body.Severity.V, body.Days.V); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.requestPurge()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevRetentionDelete(w http.ResponseWriter, r *http.Request) {
	sevInt, err := strconv.Atoi(r.URL.Query().Get("severity"))
	if err != nil {
		s.errResp(w, "invalid severity", 400)
		return
	}
	if err := s.db.meta.SevRetentionDelete(sevInt); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.requestPurge()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevFilterGet(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.meta.SevFilterList()
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	for i := range result {
		if result[i].Severities == nil {
			result[i].Severities = []int{}
		}
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleSevFilterSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host       string `json:"host"`
		Severities []int  `json:"severities"`
	}
	if err := decodeBody(r, &body); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if body.Host == "" {
		s.errResp(w, "host is required", 400)
		return
	}
	sevs := []int{}
	for _, v := range body.Severities {
		if v < 0 || v > 7 {
			s.errResp(w, "severities must be 0-7", 400)
			return
		}
		sevs = append(sevs, v)
	}
	if err := s.db.meta.SevFilterSet(body.Host, sevs); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.loadSevFilters()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevFilterDelete(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if err := s.db.meta.SevFilterDelete(host); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.loadSevFilters()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleRulesGet(w http.ResponseWriter, r *http.Request) {
	rules, err := s.db.meta.RulesList()
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	type ruleJSON struct {
		ID          int     `json:"id"`
		Name        string  `json:"name"`
		Enabled     int     `json:"enabled"`
		Pattern     string  `json:"pattern"`
		IsRegex     int     `json:"is_regex"`
		MaxSeverity int     `json:"max_severity"`
		Host        string  `json:"host"`
		App         string  `json:"app"`
		CooldownS   int     `json:"cooldown_s"`
		CreatedAt   float64 `json:"created_at"`
	}
	result := make([]ruleJSON, 0, len(rules))
	for _, rr := range rules {
		result = append(result, ruleJSON{
			ID: rr.ID, Name: rr.Name, Enabled: rr.Enabled, Pattern: rr.Pattern,
			IsRegex: rr.IsRegex, MaxSeverity: rr.MaxSeverity, Host: rr.Host,
			App: rr.App, CooldownS: rr.cooldown(), CreatedAt: rr.CreatedAt,
		})
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string    `json:"name"`
		Enabled     *flexBool `json:"enabled"`
		Pattern     string    `json:"pattern"`
		IsRegex     flexBool  `json:"is_regex"`
		MaxSeverity *flexInt  `json:"max_severity"`
		Host        string    `json:"host"`
		App         string    `json:"app"`
		CooldownS   *flexInt  `json:"cooldown_s"`
	}
	if err := decodeBody(r, &body); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		s.errResp(w, "name is required", 400)
		return
	}
	maxSev := 7
	if body.MaxSeverity != nil {
		maxSev = body.MaxSeverity.V
	}
	if maxSev < 0 || maxSev > 7 {
		s.errResp(w, "max_severity must be 0-7", 400)
		return
	}
	if body.IsRegex.V {
		if _, err := regexp.Compile(`(?i)` + body.Pattern); err != nil {
			s.errResp(w, "invalid regex: "+err.Error(), 400)
			return
		}
	}
	var cooldown *int
	if body.CooldownS != nil {
		if body.CooldownS.V < 0 || body.CooldownS.V > 86400 {
			s.errResp(w, "cooldown_s must be 0-86400", 400)
			return
		}
		cooldown = &body.CooldownS.V
	}
	enabled := 1
	if body.Enabled != nil && !body.Enabled.V {
		enabled = 0
	}
	isRegex := 0
	if body.IsRegex.V {
		isRegex = 1
	}
	if _, err := s.db.meta.RulesAdd(rule{
		Name: strings.TrimSpace(body.Name), Enabled: enabled, Pattern: body.Pattern, IsRegex: isRegex,
		MaxSeverity: maxSev, Host: body.Host, App: body.App, CooldownS: cooldown,
		CreatedAt: float64(time.Now().Unix()),
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.reloadRules(context.Background())
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.db.meta.RulesDelete(r.PathValue("id")); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.reloadRules(context.Background())
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleAlertsGet(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.meta.AlertsList(200)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleAlertsAck(w http.ResponseWriter, r *http.Request) {
	if err := s.db.meta.AlertsAckAll(); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleAlertAckOne(w http.ResponseWriter, r *http.Request) {
	if err := s.db.meta.AlertsAck(r.PathValue("id")); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleViewsGet(w http.ResponseWriter, r *http.Request) {
	views, err := s.db.meta.ViewsList()
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	type view struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
		Hash string `json:"hash"`
	}
	result := make([]view, 0, len(views))
	for _, v := range views {
		result = append(result, view{ID: int(v.ID), Name: v.Name, Hash: v.Hash})
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleViewCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		Hash string `json:"hash"`
	}
	if err := decodeBody(r, &body); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if body.Name == "" || body.Hash == "" {
		s.errResp(w, "name and hash are required", 400)
		return
	}
	if len(body.Name) > 80 || len(body.Hash) > 2000 {
		s.errResp(w, "name (max 80) or hash (max 2000) too long", 400)
		return
	}
	if err := s.db.meta.ViewsAdd(body.Name, body.Hash); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.handleViewsGet(w, r)
}

func (s *APIServer) handleViewDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.db.meta.ViewsDelete(r.PathValue("id")); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.meta.EventsList(100)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, result)
}

// handleNotifyTest sends a sample notification with the saved settings and
// reports the result (502 with the endpoint's error when it fails).
func (s *APIServer) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	sample := []alertRow2{{RuleName: "test", Host: "loghall", App: "loghall", Severity: 5,
		Message: "Test notification from loghall", CreatedAt: float64(time.Now().Unix()), Count: 1}}
	if err := s.db.notifier.Send(ctx, sample); err != nil {
		s.errResp(w, err.Error(), http.StatusBadGateway)
		return
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}
