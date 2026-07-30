package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const VERSION = "3.0.0"

// ── config ──

type config struct {
	Bind          string
	UDPPort       int
	TCPPort       int
	HTTPPort      int
	DBHost        string
	DBPort        int
	DBName        string
	DBUser        string
	DBPassword    string
	RetentionDays int
	UIUser        string
	UIPassword    string
}

func envStr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return d
}

func loadConfig() config {
	return config{
		Bind:          envStr("BIND_ADDRESS", "0.0.0.0"),
		UDPPort:       envInt("SYSLOG_UDP_PORT", 5514),
		TCPPort:       envInt("SYSLOG_TCP_PORT", 5514),
		HTTPPort:      envInt("HTTP_PORT", 8080),
		DBHost:        envStr("DB_HOST", "localhost"),
		DBPort:        envInt("DB_PORT", 5432),
		DBName:        envStr("DB_NAME", "loghall"),
		DBUser:        envStr("DB_USER", "loghall"),
		DBPassword:    envStr("DB_PASSWORD", "loghall"),
		RetentionDays: envInt("RETENTION_DAYS", 30),
		UIUser:        envStr("UI_USER", "admin"),
		UIPassword:    envStr("UI_PASSWORD", ""),
	}
}

// ── schema ──

const SCHEMA = `
CREATE TABLE IF NOT EXISTS logs (
  id BIGSERIAL PRIMARY KEY,
  received_at DOUBLE PRECISION NOT NULL,
  ts TEXT,
  host TEXT, app TEXT, procid TEXT, msgid TEXT,
  facility SMALLINT, severity SMALLINT,
  proto TEXT, src_ip TEXT,
  message TEXT, raw TEXT,
  structured JSONB
);
CREATE INDEX IF NOT EXISTS idx_logs_received ON logs(received_at);
CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(host);
CREATE INDEX IF NOT EXISTS idx_logs_sev ON logs(severity);
CREATE INDEX IF NOT EXISTS idx_logs_app ON logs(app);

CREATE TABLE IF NOT EXISTS rules (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER DEFAULT 1,
  pattern TEXT DEFAULT '',
  is_regex INTEGER DEFAULT 0,
  max_severity INTEGER DEFAULT 7,
  host TEXT DEFAULT '',
  app TEXT DEFAULT '',
  created_at DOUBLE PRECISION
);

CREATE TABLE IF NOT EXISTS alerts (
  id BIGSERIAL PRIMARY KEY,
  rule_id INTEGER,
  rule_name TEXT,
  log_id BIGINT,
  host TEXT, severity SMALLINT, message TEXT,
  created_at DOUBLE PRECISION,
  acked INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS host_retention (
  host TEXT PRIMARY KEY,
  days INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agg_minute (
  bucket DOUBLE PRECISION NOT NULL,
  host TEXT NOT NULL,
  app TEXT NOT NULL,
  c0 INTEGER DEFAULT 0, c1 INTEGER DEFAULT 0, c2 INTEGER DEFAULT 0, c3 INTEGER DEFAULT 0,
  c4 INTEGER DEFAULT 0, c5 INTEGER DEFAULT 0, c6 INTEGER DEFAULT 0, c7 INTEGER DEFAULT 0,
  n INTEGER DEFAULT 0,
  PRIMARY KEY (bucket, host, app)
);
CREATE INDEX IF NOT EXISTS idx_agg_bucket ON agg_minute(bucket);

CREATE TABLE IF NOT EXISTS agg_host (
  host TEXT PRIMARY KEY,
  n BIGINT DEFAULT 0,
  last_seen DOUBLE PRECISION,
  worst INTEGER DEFAULT 7
);

CREATE TABLE IF NOT EXISTS counters (
  key TEXT PRIMARY KEY,
  value BIGINT
);

CREATE TABLE IF NOT EXISTS severity_retention (
  severity SMALLINT PRIMARY KEY,
  days INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS service_events (
  id SERIAL PRIMARY KEY,
  created_at DOUBLE PRECISION,
  source TEXT,
  level TEXT,
  message TEXT
);

CREATE TABLE IF NOT EXISTS saved_views (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  hash TEXT NOT NULL,
  created_at DOUBLE PRECISION
);
`

// ── parser ──

var (
	rfc5424Re = regexp.MustCompile(`^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s?(.*)$`)
	rfc3164Re = regexp.MustCompile(`^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s?(.*)$`)
	tagRe     = regexp.MustCompile(`^([\w\.\-/]+)(?:\[(\d+)\])?:\s?(.*)$`)
	priRe     = regexp.MustCompile(`^<(\d{1,3})>`)

	months = map[string]int{
		"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
		"Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
	}
)

type logEntry struct {
	ID         int64                  `json:"id,omitempty"`
	ReceivedAt float64                `json:"received_at"`
	Ts         *string                `json:"ts"`
	Host       string                 `json:"host"`
	App        string                 `json:"app"`
	Procid     string                 `json:"procid"`
	Msgid      string                 `json:"msgid"`
	Facility   int                    `json:"facility"`
	Severity   int                    `json:"severity"`
	Proto      string                 `json:"proto"`
	SrcIP      string                 `json:"src_ip"`
	Message    string                 `json:"message"`
	Raw        string                 `json:"raw"`
	Structured map[string]interface{} `json:"structured"`
}

func parseSyslog(raw string, srcIP string) logEntry {
	e := logEntry{
		ReceivedAt: float64(time.Now().UnixNano()) / 1e9,
		Host:       srcIP,
		App:        "",
		Procid:     "",
		Msgid:      "",
		Facility:   1,
		Severity:   6,
		Message:    raw,
		Raw:        raw,
	}

	if m := rfc5424Re.FindStringSubmatch(raw); m != nil && m[2] == "1" {
		pri, _ := strconv.Atoi(m[1])
		if pri <= 191 {
			e.Facility, e.Severity = pri/8, pri%8
		}
		ts := m[3]
		if ts != "-" {
			e.Ts = &ts
		}
		for i, f := range []string{"host", "app", "procid", "msgid"} {
			v := m[4+i]
			if v == "-" {
				v = ""
			}
			switch f {
			case "host":
				e.Host = v
			case "app":
				e.App = v
			case "procid":
				e.Procid = v
			case "msgid":
				e.Msgid = v
			}
		}
		if e.Host == "" {
			e.Host = srcIP
		}
		rest := strings.TrimSpace(m[8])
		sd, msg := parseSD(rest)
		if sd != nil {
			e.Structured = sd
		}
		e.Message = msg
		return e
	}

	if m := rfc3164Re.FindStringSubmatch(raw); m != nil {
		pri, _ := strconv.Atoi(m[1])
		if pri <= 191 {
			e.Facility, e.Severity = pri/8, pri%8
		}
		ts := parse3164Ts(m[2])
		e.Ts = &ts
		e.Host = m[3]
		rest := strings.TrimSpace(m[4])
		if tm := tagRe.FindStringSubmatch(rest); tm != nil {
			e.App = tm[1]
			e.Procid = tm[2]
			e.Message = tm[3]
		} else {
			e.Message = rest
		}
		return e
	}

	if m := priRe.FindStringSubmatch(raw); m != nil {
		pri, _ := strconv.Atoi(m[1])
		if pri <= 191 {
			e.Facility, e.Severity = pri/8, pri%8
		}
		e.Message = raw[len(m[0]):]
	}

	return e
}

func parseSD(rest string) (map[string]interface{}, string) {
	rest = strings.TrimSpace(rest)
	if rest == "-" || rest == "" {
		return nil, rest
	}
	if !strings.HasPrefix(rest, "[") {
		return nil, rest
	}

	sd := make(map[string]interface{})
	i, n := 0, len(rest)
	for i < n && rest[i] == '[' {
		j := i + 1
		for j < n && rest[j] != ' ' && rest[j] != ']' {
			j++
		}
		sdID := rest[i+1 : j]
		params := make(map[string]string)
		for j < n && rest[j] != ']' {
			for j < n && rest[j] == ' ' {
				j++
			}
			if j < n && rest[j] == ']' {
				break
			}
			k := j
			for j < n && rest[j] != '=' {
				j++
			}
			key := rest[k:j]
			j++
			if j < n && rest[j] == '"' {
				j++
				var val strings.Builder
				for j < n && rest[j] != '"' {
					if rest[j] == '\\' && j+1 < n {
						j++
					}
					val.WriteByte(rest[j])
					j++
				}
				j++
				params[key] = val.String()
			} else {
				k = j
				for j < n && rest[j] != ' ' && rest[j] != ']' {
					j++
				}
				params[key] = rest[k:j]
			}
		}
		sd[sdID] = params
		j++
		i = j
	}
	msg := strings.TrimSpace(rest[i:])
	return sd, msg
}

func parse3164Ts(ts string) string {
	if len(ts) < 15 {
		return ts
	}
	monStr := ts[0:3]
	mon, ok := months[monStr]
	if !ok {
		return ts
	}
	rest := strings.TrimSpace(ts[3:])
	parts := strings.SplitN(rest, " ", 2)
	dayStr := parts[0]
	timeStr := "00:00:00"
	if len(parts) > 1 {
		timeStr = parts[1]
	}
	day, _ := strconv.Atoi(dayStr)
	year := time.Now().UTC().Year()
	return fmt.Sprintf("%04d-%02d-%02dT%s+00:00", year, mon, day, timeStr)
}

func detectJSON(e *logEntry) {
	msg := strings.TrimSpace(e.Message)
	if len(msg) > 2 && msg[0] == '{' && msg[len(msg)-1] == '}' && e.Structured == nil {
		var obj map[string]interface{}
		if json.Unmarshal([]byte(msg), &obj) == nil {
			e.Structured = map[string]interface{}{"json": obj}
		}
	}
}

// ── broadcaster ──

type Broadcaster struct {
	mu   sync.RWMutex
	subs map[chan bcastMsg]struct{}
}

func NewBroadcaster() *Broadcaster {
	return &Broadcaster{subs: make(map[chan bcastMsg]struct{})}
}

type bcastMsg struct {
	Kind string      `json:"kind"`
	Data interface{} `json:"data"`
}

func (b *Broadcaster) Subscribe() chan bcastMsg {
	ch := make(chan bcastMsg, 2000)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *Broadcaster) Unsubscribe(ch chan bcastMsg) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
	close(ch)
}

func (b *Broadcaster) Publish(kind string, data interface{}) {
	b.mu.RLock()
	for ch := range b.subs {
		select {
		case ch <- bcastMsg{Kind: kind, Data: data}:
		default:
		}
	}
	b.mu.RUnlock()
}

// ── database ──

type Database struct {
	pool    *pgxpool.Pool
	cfg     config
	dropped int64
	queue   chan interface{}

	broadcast func(string, interface{})

	rulesMu    sync.RWMutex
	rulesCache []rule

	forwarder *Forwarder

	allowNetworks []net.IPNet
	allowCache    sync.Map
	rejected      int64
}

type rule struct {
	ID           int
	Name         string
	Enabled      bool
	Pattern      string
	IsRegex      bool
	MaxSeverity  int
	Host         string
	App          string
	CreatedAt    float64
	compiledRe   *regexp.Regexp
}

func NewDatabase(cfg config, broadcast func(string, interface{})) (*Database, error) {
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable",
		cfg.DBUser, cfg.DBPassword, cfg.DBHost, cfg.DBPort, cfg.DBName)

	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse dsn: %w", err)
	}
	poolCfg.MinConns = 2
	poolCfg.MaxConns = 20

	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping: %w", err)
	}

	if _, err := pool.Exec(ctx, SCHEMA); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}

	db := &Database{
		pool:      pool,
		cfg:       cfg,
		queue:     make(chan interface{}, 200_000),
		broadcast: broadcast,
	}

	// load settings
	var retStr string
	pool.QueryRow(ctx, "SELECT value FROM settings WHERE key='retention_days'").Scan(&retStr)
	if retStr != "" {
		if v, err := strconv.Atoi(retStr); err == nil {
			cfg.RetentionDays = v
		}
	}
	db.cfg = cfg

	go db.writerLoop()
	go db.retentionLoop()

	return db, nil
}

func (db *Database) Close() {
	db.pool.Close()
}

func (db *Database) Ingest(raw []byte, proto, srcIP string) {
	entry := parseSyslog(string(raw), srcIP)
	entry.Proto = proto
	entry.SrcIP = srcIP
	select {
	case db.queue <- entry:
	default:
		atomic.AddInt64(&db.dropped, 1)
	}
}

func (db *Database) Dropped() int64 { return atomic.LoadInt64(&db.dropped) }
func (db *Database) QueueLen() int  { return len(db.queue) }

// ── writer ──

func (db *Database) writerLoop() {
	ctx := context.Background()
	for {
		batch := make([]interface{}, 0, 20000)
		// block until at least one entry
		select {
		case e := <-db.queue:
			batch = append(batch, e)
		case <-time.After(200 * time.Millisecond):
			continue
		}
		// drain more
		for len(batch) < 20000 {
			select {
			case e := <-db.queue:
				batch = append(batch, e)
			default:
				goto done
			}
		}
	done:
		entries := make([]logEntry, 0, len(batch))
		for _, item := range batch {
			switch v := item.(type) {
			case logEntry:
				detectJSON(&v)
				entries = append(entries, v)
			}
		}
		if len(entries) == 0 {
			continue
		}
		for attempt := 0; attempt < 5; attempt++ {
			if db.writeBatch(ctx, entries) {
				break
			}
			time.Sleep(time.Duration(100*(attempt+1)) * time.Millisecond)
		}
	}
}

func (db *Database) writeBatch(ctx context.Context, entries []logEntry) bool {
	conn, err := db.pool.Acquire(ctx)
	if err != nil {
		log.Printf("acquire: %v", err)
		return false
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		log.Printf("begin: %v", err)
		return false
	}
	defer tx.Rollback(ctx)

	// COPY into logs
	rows := make([][]interface{}, 0, len(entries))
	for _, e := range entries {
		fields := []interface{}{
			e.ReceivedAt,
			strPtrVal(e.Ts),
			e.Host,
			e.App,
			e.Procid,
			e.Msgid,
			int16(e.Facility),
			int16(e.Severity),
			e.Proto,
			e.SrcIP,
			sanitizeTabNewline(e.Message),
			sanitizeTabNewline(e.Raw),
			nil,
		}
		if e.Structured != nil {
			if b, err := json.Marshal(e.Structured); err == nil {
				fields[12] = string(b)
			}
		}
		rows = append(rows, fields)
	}

	_, err = tx.Conn().CopyFrom(ctx,
		pgx.Identifier{"logs"},
		[]string{"received_at", "ts", "host", "app", "procid", "msgid",
			"facility", "severity", "proto", "src_ip", "message", "raw", "structured"},
		pgx.CopyFromRows(rows),
	)
	if err != nil {
		log.Printf("copy: %v", err)
		return false
	}

	// get first id
	var lastID int64
	err = tx.QueryRow(ctx, "SELECT currval(pg_get_serial_sequence('logs','id'))").Scan(&lastID)
	if err != nil {
		log.Printf("currval: %v", err)
		return false
	}
	firstID := lastID - int64(len(entries)) + 1
	for i := range entries {
		entries[i].ID = firstID + int64(i)
	}

	// aggregates
	agg := make(map[[3]interface{}]*[9]int)
	hosts := make(map[string]*[3]interface{})

	db.rulesMu.RLock()
	rules := db.rulesCache
	db.rulesMu.RUnlock()

	var alertRows [][]interface{}

	for i := range entries {
		e := &entries[i]
		bucket := math.Floor(e.ReceivedAt/60) * 60
		key := [3]interface{}{bucket, e.Host, e.App}
		if a, ok := agg[key]; ok {
			sev := e.Severity
			if sev < 0 {
				sev = 0
			} else if sev > 7 {
				sev = 7
			}
			a[sev]++
			a[8]++
		} else {
			a := &[9]int{}
			sev := e.Severity
			if sev < 0 {
				sev = 0
			} else if sev > 7 {
				sev = 7
			}
			a[sev] = 1
			a[8] = 1
			agg[key] = a
		}

		h, ok := hosts[e.Host]
		if !ok {
			h = &[3]interface{}{0, 0.0, 7}
			hosts[e.Host] = h
		}
		h[0] = h[0].(int) + 1
		ts := e.ReceivedAt
		if ts > h[1].(float64) {
			h[1] = ts
		}
		if e.Severity < h[2].(int) {
			h[2] = e.Severity
		}

		for _, r := range rules {
			if ruleMatches(r, e) {
				alertRows = append(alertRows, []interface{}{
					r.ID, r.Name, e.ID, e.Host, e.Severity,
					truncate(e.Message, 500), e.ReceivedAt,
				})
			}
		}
	}

	// insert aggregates
	for key, c := range agg {
		bucket := key[0].(float64)
		host := key[1].(string)
		app := key[2].(string)
		_, err = tx.Exec(ctx,
			`INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			 ON CONFLICT (bucket,host,app) DO UPDATE SET
			 c0=agg_minute.c0+excluded.c0, c1=agg_minute.c1+excluded.c1,
			 c2=agg_minute.c2+excluded.c2, c3=agg_minute.c3+excluded.c3,
			 c4=agg_minute.c4+excluded.c4, c5=agg_minute.c5+excluded.c5,
			 c6=agg_minute.c6+excluded.c6, c7=agg_minute.c7+excluded.c7,
			 n=agg_minute.n+excluded.n`,
			bucket, host, app, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8])
		if err != nil {
			log.Printf("agg_minute: %v", err)
			return false
		}
	}

	for host, vals := range hosts {
		_, err = tx.Exec(ctx,
			`INSERT INTO agg_host (host,n,last_seen,worst) VALUES ($1,$2,$3,$4)
			 ON CONFLICT (host) DO UPDATE SET
			 n=agg_host.n+excluded.n,
			 last_seen=GREATEST(agg_host.last_seen,excluded.last_seen),
			 worst=LEAST(agg_host.worst,excluded.worst)`,
			host, vals[0], vals[1], vals[2])
		if err != nil {
			log.Printf("agg_host: %v", err)
			return false
		}
	}

	// counters
	_, err = tx.Exec(ctx,
		`INSERT INTO counters (key,value) VALUES ('total_logs',$1)
		 ON CONFLICT (key) DO UPDATE SET value=counters.value+excluded.value`,
		len(entries))
	if err != nil {
		log.Printf("counter: %v", err)
		return false
	}

	// alerts
	if len(alertRows) > 0 {
		for _, row := range alertRows {
			_, err = tx.Exec(ctx,
				`INSERT INTO alerts (rule_id,rule_name,log_id,host,severity,message,created_at)
				 VALUES ($1,$2,$3,$4,$5,$6,$7)`, row...)
			if err != nil {
				log.Printf("alert insert: %v", err)
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		log.Printf("commit: %v", err)
		return false
	}

	// broadcast
	if db.broadcast != nil {
		db.broadcast("log", entries)
	}

	// alerts broadcast
	if len(alertRows) > 0 && db.broadcast != nil {
		for _, row := range alertRows {
			db.broadcast("alert", map[string]interface{}{
				"rule": row[1], "log_id": row[2], "host": row[3],
				"severity": row[4], "message": row[5], "created_at": row[6],
			})
		}
	}

	return true
}

func ruleMatches(r rule, e *logEntry) bool {
	if e.Severity > r.MaxSeverity {
		return false
	}
	if r.Host != "" && !strings.EqualFold(r.Host, e.Host) {
		return false
	}
	if r.App != "" && !strings.EqualFold(r.App, e.App) {
		return false
	}
	if r.Pattern != "" {
		if r.compiledRe != nil {
			return r.compiledRe.MatchString(e.Message)
		}
		return strings.Contains(strings.ToLower(e.Message), strings.ToLower(r.Pattern))
	}
	return true
}

func strPtrVal(s *string) interface{} {
	if s == nil {
		return nil
	}
	v := strings.ReplaceAll(*s, "\t", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	if v == "" {
		return nil
	}
	return v
}

func sanitizeTabNewline(s string) string {
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ── retention ──

func (db *Database) retentionLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		db.purge()
	}
}

func (db *Database) purge() {
	ctx := context.Background()
	now := time.Now().Unix()
	cutoff := float64(now - int64(db.cfg.RetentionDays)*86400)
	_, err := db.pool.Exec(ctx, "DELETE FROM logs WHERE received_at < $1", cutoff)
	if err != nil {
		log.Printf("purge logs: %v", err)
	}
	_, _ = db.pool.Exec(ctx, "DELETE FROM agg_minute WHERE bucket < $1", cutoff)
	_, _ = db.pool.Exec(ctx, "DELETE FROM alerts WHERE created_at < $1", cutoff)
}

// ── rules ──

func (db *Database) reloadRules(ctx context.Context) error {
	rows, err := db.pool.Query(ctx, "SELECT * FROM rules WHERE enabled=1")
	if err != nil {
		return err
	}
	defer rows.Close()

	var rules []rule
	for rows.Next() {
		var r rule
		err := rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Pattern, &r.IsRegex,
			&r.MaxSeverity, &r.Host, &r.App, &r.CreatedAt)
		if err != nil {
			continue
		}
		r.Enabled = true
		if r.IsRegex && r.Pattern != "" {
			rx, err := regexp.Compile(`(?i)` + r.Pattern)
			if err == nil {
				r.compiledRe = rx
			}
		}
		rules = append(rules, r)
	}

	db.rulesMu.Lock()
	db.rulesCache = rules
	db.rulesMu.Unlock()
	return nil
}

// ── UDP listener ──

func runUDP(ctx context.Context, addr string, db *Database) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		log.Fatalf("resolve udp: %v", err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()
	log.Printf("UDP listening on %s", addr)

	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("udp read: %v", err)
				continue
			}
		}
		srcIP := ""
		if raddr != nil {
			srcIP = raddr.IP.String()
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		db.Ingest(raw, "udp", srcIP)
	}
}

// ── TCP listener ──

func runTCP(ctx context.Context, addr string, db *Database) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	log.Printf("TCP listening on %s", addr)

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("tcp accept: %v", err)
				continue
			}
		}
		go handleTCP(conn, db)
	}
}

func handleTCP(conn net.Conn, db *Database) {
	defer conn.Close()
	srcIP := ""
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcIP = addr.IP.String()
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 65535), 65535)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		db.Ingest(cp, "tcp", srcIP)
	}
}

// ── forwarder ──

type Forwarder struct {
	enabled      bool
	host         string
	port         int
	proto        string
	minSeverity  int
	queue        chan []byte
	dropped      int64
	sent         int64
	lastError    string
	mu           sync.RWMutex
	onEvent      func(string, string)
}

func NewForwarder(onEvent func(string, string)) *Forwarder {
	f := &Forwarder{
		queue:       make(chan []byte, 10000),
		minSeverity: 7,
		onEvent:     onEvent,
	}
	go f.run()
	return f
}

func (f *Forwarder) Configure(enabled bool, host string, port int, proto string, minSev int) {
	f.mu.Lock()
	f.enabled = enabled && host != ""
	f.host = host
	f.port = port
	if proto == "udp" || proto == "tcp" {
		f.proto = proto
	}
	f.minSeverity = minSev
	f.mu.Unlock()
}

func (f *Forwarder) Stats() map[string]interface{} {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return map[string]interface{}{
		"enabled": f.enabled, "sent": f.sent, "dropped": f.dropped,
		"queue": len(f.queue), "last_error": f.lastError,
	}
}

func (f *Forwarder) Feed(e *logEntry) {
	f.mu.RLock()
	enabled := f.enabled
	minSev := f.minSeverity
	f.mu.RUnlock()
	if !enabled || e.Severity > minSev {
		return
	}
	raw := []byte(e.Raw)
	select {
	case f.queue <- raw:
	default:
		atomic.AddInt64(&f.dropped, 1)
	}
}

func (f *Forwarder) run() {
	for {
		raw, ok := <-f.queue
		if !ok {
			return
		}
		f.mu.RLock()
		enabled, host, port, proto := f.enabled, f.host, f.port, f.proto
		f.mu.RUnlock()
		if !enabled {
			continue
		}
		addr := fmt.Sprintf("%s:%d", host, port)
		var err error
		if proto == "tcp" {
			err = f.sendTCP(addr, raw)
		} else {
			err = f.sendUDP(addr, raw)
		}
		if err != nil {
			f.mu.Lock()
			f.lastError = err.Error()
			f.mu.Unlock()
			atomic.AddInt64(&f.dropped, 1)
			if f.onEvent != nil {
				f.onEvent("forwarder", fmt.Sprintf("send to %s failed: %v", addr, err))
			}
		} else {
			atomic.AddInt64(&f.sent, 1)
			f.mu.Lock()
			f.lastError = ""
			f.mu.Unlock()
		}
	}
}

func (f *Forwarder) sendUDP(addr string, raw []byte) error {
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(raw)
	return err
}

func (f *Forwarder) sendTCP(addr string, raw []byte) error {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(append(raw, '\n'))
	return err
}

// ── HTTP API ──

type APIServer struct {
	db          *Database
	broadcaster *Broadcaster
	forwarder   *Forwarder
	version     string
	uiUser      string
	uiPass      string
	staticDir   string
}

func (s *APIServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.uiPass != "" {
		user, pass, ok := r.BasicAuth()
		if !ok || user != s.uiUser || pass != s.uiPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="syslog"`)
			http.Error(w, "Unauthorized", 401)
			return
		}
	}

	path := r.URL.Path

	// static files
	if path == "/" || path == "/index.html" {
		s.serveStatic(w, "index.html")
		return
	}
	if strings.HasPrefix(path, "/static/") {
		s.serveStatic(w, path[8:])
		return
	}

	switch path {
	case "/api/health":
		s.jsonResp(w, map[string]interface{}{"ok": true, "version": s.version, "time": time.Now().Unix()})
	case "/api/logs":
		s.handleLogs(w, r)
	case "/api/stats":
		s.handleStats(w, r)
	case "/api/hosts":
		s.handleHosts(w, r)
	case "/api/apps":
		s.handleApps(w, r)
	case "/api/histogram":
		s.handleHistogram(w, r)
	case "/api/pulse":
		s.handlePulse(w, r)
	case "/api/stream":
		s.handleStream(w, r)
	case "/api/settings":
		if r.Method == "GET" {
			s.handleSettingsGet(w, r)
		} else if r.Method == "POST" {
			s.handleSettingsPost(w, r)
		}
	case "/api/retention/hosts":
		if r.Method == "GET" {
			s.handleHostRetention(w, r)
		} else if r.Method == "POST" {
			s.handleHostRetentionSet(w, r)
		} else if r.Method == "DELETE" {
			s.handleHostRetentionDelete(w, r)
		}
	case "/api/retention/severities":
		if r.Method == "GET" {
			s.handleSevRetention(w, r)
		} else if r.Method == "POST" {
			s.handleSevRetentionSet(w, r)
		} else if r.Method == "DELETE" {
			s.handleSevRetentionDelete(w, r)
		}
	case "/api/rules":
		if r.Method == "GET" {
			s.handleRulesGet(w, r)
		} else if r.Method == "POST" {
			s.handleRuleCreate(w, r)
		}
	case "/api/alerts":
		s.handleAlertsGet(w, r)
	case "/api/alerts/ack":
		s.handleAlertsAck(w, r)
	case "/api/views":
		if r.Method == "GET" {
			s.handleViewsGet(w, r)
		} else if r.Method == "POST" {
			s.handleViewCreate(w, r)
		}
	case "/api/events":
		s.handleEvents(w, r)
	case "/api/logs/clear":
		s.handleClearLogs(w, r)
	case "/api/logs/delete":
		s.handleDeleteHostLogs(w, r)
	case "/api/export":
		s.handleExport(w, r)
	case "/api/maintenance/rebuild-stats":
		s.handleRebuildStats(w, r)
	default:
		// check DELETE /api/rules/{id}, DELETE /api/views/{id}
		if r.Method == "DELETE" {
			if strings.HasPrefix(path, "/api/rules/") {
				s.handleRuleDelete(w, r, path)
				return
			}
			if strings.HasPrefix(path, "/api/views/") {
				s.handleViewDelete(w, r, path)
				return
			}
		}
		http.Error(w, `{"error":"not found"}`, 404)
	}
}

func (s *APIServer) jsonResp(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func (s *APIServer) errResp(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *APIServer) readBody(r *http.Request) map[string]interface{} {
	var body map[string]interface{}
	json.NewDecoder(io.LimitReader(r.Body, 1_000_000)).Decode(&body)
	if body == nil {
		body = make(map[string]interface{})
	}
	return body
}

func (s *APIServer) qs(r *http.Request) map[string]string {
	q := r.URL.Query()
	m := make(map[string]string)
	for k := range q {
		m[k] = q.Get(k)
	}
	return m
}

func (s *APIServer) serveStatic(w http.ResponseWriter, name string) {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")
	full := s.staticDir + "/" + name
	data, err := os.ReadFile(full)
	if err != nil {
		s.errResp(w, "not found", 404)
		return
	}
	ct := "application/octet-stream"
	if strings.HasSuffix(name, ".html") {
		ct = "text/html"
	} else if strings.HasSuffix(name, ".js") {
		ct = "application/javascript"
	} else if strings.HasSuffix(name, ".css") {
		ct = "text/css"
	}
	w.Header().Set("Content-Type", ct)
	w.Write(data)
}

// ── individual handlers ──

func (s *APIServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	p := s.qs(r)
	where, params := s.buildWhere(p)

	limit := 100
	if v, err := strconv.Atoi(p["limit"]); err == nil {
		limit = v
	}
	if limit > 1000 {
		limit = 1000
	}

	sql := "SELECT id,received_at,ts,host,app,procid,msgid,facility,severity,proto,src_ip,message,raw FROM logs"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += " ORDER BY id DESC LIMIT " + strconv.Itoa(limit)

	rows, err := s.db.pool.Query(ctx, sql, params...)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	logs := make([]logEntry, 0)
	for rows.Next() {
		var e logEntry
		var raw *string
		err := rows.Scan(&e.ID, &e.ReceivedAt, &e.Ts, &e.Host, &e.App, &e.Procid,
			&e.Msgid, &e.Facility, &e.Severity, &e.Proto, &e.SrcIP, &e.Message, &raw)
		if err != nil {
			continue
		}
		if raw != nil {
			e.Raw = *raw
		}
		logs = append(logs, e)
	}
	s.jsonResp(w, map[string]interface{}{"logs": logs})
}

func (s *APIServer) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	now := float64(time.Now().Unix())

	var total int64
	s.db.pool.QueryRow(ctx, "SELECT COALESCE(value,0) FROM counters WHERE key='total_logs'").Scan(&total)

	// 24h stats
	type dayStats struct {
		N  int
		C0 int
		C1 int
		C2 int
		C3 int
		C4 int
		C5 int
		C6 int
		C7 int
	}
	var ds dayStats
	s.db.pool.QueryRow(ctx,
		`SELECT COALESCE(SUM(n),0),COALESCE(SUM(c0),0),COALESCE(SUM(c1),0),COALESCE(SUM(c2),0),
		 COALESCE(SUM(c3),0),COALESCE(SUM(c4),0),COALESCE(SUM(c5),0),COALESCE(SUM(c6),0),COALESCE(SUM(c7),0)
		 FROM agg_minute WHERE bucket > $1`, now-86400).Scan(
		&ds.N, &ds.C0, &ds.C1, &ds.C2, &ds.C3, &ds.C4, &ds.C5, &ds.C6, &ds.C7)

	bySev := map[string]int{
		"0": ds.C0, "1": ds.C1, "2": ds.C2, "3": ds.C3,
		"4": ds.C4, "5": ds.C5, "6": ds.C6, "7": ds.C7,
	}

	var lastHour int64
	s.db.pool.QueryRow(ctx, "SELECT COALESCE(SUM(n),0) FROM agg_minute WHERE bucket > $1", now-3600).Scan(&lastHour)

	// top hosts
	rows, _ := s.db.pool.Query(ctx,
		"SELECT host, SUM(n)::int c FROM agg_minute WHERE bucket > $1 GROUP BY host ORDER BY c DESC LIMIT 10", now-86400)
	type kv struct {
		K string `json:"host"`
		V int    `json:"c"`
	}
	var topHosts []kv
	for rows.Next() {
		var k kv
		rows.Scan(&k.K, &k.V)
		topHosts = append(topHosts, k)
	}
	rows.Close()

	// top apps
	rows, _ = s.db.pool.Query(ctx,
		"SELECT app, SUM(n)::int c FROM agg_minute WHERE bucket > $1 AND app != '' GROUP BY app ORDER BY c DESC LIMIT 10", now-86400)
	var topApps []kv
	for rows.Next() {
		var k kv
		rows.Scan(&k.K, &k.V)
		topApps = append(topApps, k)
	}
	rows.Close()

	// timeline (last hour, per minute)
	start := int64(now/60)*60 - 59*60
	rows, _ = s.db.pool.Query(ctx,
		"SELECT bucket b, SUM(c0+c1+c2+c3) e, SUM(c4) w, SUM(c5+c6+c7) i FROM agg_minute WHERE bucket > $1 GROUP BY b ORDER BY b", now-3600)
	type timelineBucket struct {
		T    float64 `json:"t"`
		Err  int     `json:"err"`
		Warn int     `json:"warn"`
		Info int     `json:"info"`
	}
	tlMap := make(map[int64][3]int64)
	for rows.Next() {
		var b float64
		var e, wi, inf int64
		rows.Scan(&b, &e, &wi, &inf)
		tlMap[int64(b)] = [3]int64{e, wi, inf}
	}
	rows.Close()

	var buckets []timelineBucket
	for t := start; t < start+60*60; t += 60 {
		vals := tlMap[t]
		buckets = append(buckets, timelineBucket{T: float64(t), Err: int(vals[0]), Warn: int(vals[1]), Info: int(vals[2])})
	}

	var unacked int64
	s.db.pool.QueryRow(ctx, "SELECT COUNT(*) FROM alerts WHERE acked=0").Scan(&unacked)

	s.jsonResp(w, map[string]interface{}{
		"total":         total,
		"last_hour":     lastHour,
		"by_severity":   bySev,
		"top_hosts":     topHosts,
		"top_apps":      topApps,
		"timeline":      buckets,
		"unacked_alerts": unacked,
		"dropped":       s.db.Dropped(),
		"queue_depth":   s.db.QueueLen(),
		"fts":           false,
	})
}

func (s *APIServer) handleHosts(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, err := s.db.pool.Query(ctx,
		`SELECT h.host, h.n c, h.last_seen, h.worst,
		 COALESCE(SUM(a.n) / NULLIF(COUNT(DISTINCT a.bucket),0),0)::int avg_per_min
		 FROM agg_host h LEFT JOIN agg_minute a ON a.host = h.host
		 GROUP BY h.host, h.n, h.last_seen, h.worst
		 ORDER BY h.last_seen DESC LIMIT 200`)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	type hostRow struct {
		Host      string  `json:"host"`
		C         int64   `json:"c"`
		LastSeen  float64 `json:"last_seen"`
		Worst     int     `json:"worst"`
		AvgPerMin int     `json:"avg_per_min"`
	}
	var result []hostRow
	for rows.Next() {
		var h hostRow
		rows.Scan(&h.Host, &h.C, &h.LastSeen, &h.Worst, &h.AvgPerMin)
		result = append(result, h)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleApps(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, err := s.db.pool.Query(ctx,
		"SELECT DISTINCT app FROM logs WHERE app != '' ORDER BY app LIMIT 200")
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	var apps []string
	for rows.Next() {
		var a string
		rows.Scan(&a)
		apps = append(apps, a)
	}
	s.jsonResp(w, apps)
}

func (s *APIServer) handleHistogram(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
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

	where, _ := s.buildWhere(p)
	// Remove non-log filters from where
	_ = where

	sql := fmt.Sprintf(
		"SELECT FLOOR((logs.received_at - $1) / $2)::int AS b, "+
			"SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) e, "+
			"SUM(CASE WHEN severity=4 THEN 1 ELSE 0 END) w, "+
			"SUM(CASE WHEN severity>=5 THEN 1 ELSE 0 END) i "+
			"FROM logs WHERE received_at >= $3 AND received_at <= $4")
	params2 := []interface{}{since, width, since, until}

	// add filters
	wIdx := 5
	if p["host"] != "" {
		sql += fmt.Sprintf(" AND host=$%d", wIdx)
		params2 = append(params2, p["host"])
		wIdx++
	}
	if p["app"] != "" {
		sql += fmt.Sprintf(" AND app=$%d", wIdx)
		params2 = append(params2, p["app"])
		wIdx++
	}
	if p["severity"] != "" {
		sevs := strings.Split(p["severity"], ",")
		ph := make([]string, 0, len(sevs))
		for _, s := range sevs {
			s = strings.TrimSpace(s)
			if s != "" {
				ph = append(ph, fmt.Sprintf("$%d", wIdx))
				v, _ := strconv.Atoi(s)
				params2 = append(params2, v)
				wIdx++
			}
		}
		if len(ph) > 0 {
			sql += " AND severity IN (" + strings.Join(ph, ",") + ")"
		}
	}
	if p["facility"] != "" {
		sql += fmt.Sprintf(" AND facility=$%d", wIdx)
		v, _ := strconv.Atoi(p["facility"])
		params2 = append(params2, v)
		wIdx++
	}
	sql += " GROUP BY b"

	rows, err := s.db.pool.Query(ctx, sql, params2...)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	type hBucket struct {
		T    float64 `json:"t"`
		Err  int     `json:"err"`
		Warn int     `json:"warn"`
		Info int     `json:"info"`
	}
	tlMap := make(map[int][3]int)
	for rows.Next() {
		var b int
		var e, wi, inf int
		rows.Scan(&b, &e, &wi, &inf)
		tlMap[b] = [3]int{e, wi, inf}
	}

	var out []hBucket
	var total int
	for n := 0; n < bucketsN; n++ {
		vals := tlMap[n]
		out = append(out, hBucket{T: since + float64(n)*width, Err: vals[0], Warn: vals[1], Info: vals[2]})
		total += vals[0] + vals[1] + vals[2]
	}
	s.jsonResp(w, map[string]interface{}{
		"since": since, "until": until, "width": width, "buckets": out, "total": total,
	})
}

func (s *APIServer) handlePulse(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	now := time.Now().Unix()

	rows, err := s.db.pool.Query(ctx,
		`SELECT FLOOR(received_at)::int s,
		 SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) e,
		 SUM(CASE WHEN severity=4 THEN 1 ELSE 0 END) w,
		 SUM(CASE WHEN severity>=5 THEN 1 ELSE 0 END) i
		 FROM logs WHERE received_at >= $1 GROUP BY s`, now-59)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	type pulseSec struct {
		Values [3]int `json:"values"`
	}
	tMap := make(map[int][3]int)
	for rows.Next() {
		var s int
		var e, w, i int
		rows.Scan(&s, &e, &w, &i)
		tMap[s] = [3]int{e, w, i}
	}

	var result [][3]int
	for t := now - 59; t <= now; t++ {
		if v, ok := tMap[int(t)]; ok {
			result = append(result, v)
		} else {
			result = append(result, [3]int{0, 0, 0})
		}
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", 500)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(200)

	ch := make(chan bcastMsg, 2000)
	s.broadcaster.mu.Lock()
	s.broadcaster.subs[ch] = struct{}{}
	s.broadcaster.mu.Unlock()
	defer func() {
		s.broadcaster.mu.Lock()
		delete(s.broadcaster.subs, ch)
		s.broadcaster.mu.Unlock()
	}()

	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	for {
		select {
		case msg := <-ch:
			data, _ := json.Marshal(msg.Data)
			eventType := "logs"
			if msg.Kind == "alert" {
				eventType = "alerts"
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, data)
			flusher.Flush()
		case <-time.After(15 * time.Second):
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (s *APIServer) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	getSetting := func(key, def string) string {
		var v string
		err := s.db.pool.QueryRow(ctx, "SELECT value FROM settings WHERE key=$1", key).Scan(&v)
		if err != nil {
			return def
		}
		return v
	}
	fwdStats := s.forwarder.Stats()
	s.jsonResp(w, map[string]interface{}{
		"retention_days":       s.db.cfg.RetentionDays,
		"compress_after_days":  0,
		"db_bytes":             0,
		"disk":                 map[string]int{"total": 0, "free": 0, "used": 0},
		"fts":                  false,
		"allow_cidrs":          getSetting("allow_cidrs", ""),
		"rejected":             s.db.rejected,
		"theme":                getSetting("theme", "dark"),
		"forward": map[string]interface{}{
			"enabled":        getSetting("forward_enabled", "0") == "1",
			"host":           getSetting("forward_host", ""),
			"port":           514,
			"proto":          getSetting("forward_proto", "udp"),
			"min_severity":   7,
			"sent":           fwdStats["sent"],
			"dropped":        fwdStats["dropped"],
			"queue":          fwdStats["queue"],
			"last_error":     fwdStats["last_error"],
		},
		"tz":          getSetting("tz", ""),
		"time_format": getSetting("time_format", "24"),
		"date_format": getSetting("date_format", "ymd"),
	})
}

func (s *APIServer) handleSettingsPost(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	body := s.readBody(r)

	setSetting := func(key, val string) {
		s.db.pool.Exec(ctx,
			`INSERT INTO settings (key,value) VALUES ($1,$2)
			 ON CONFLICT (key) DO UPDATE SET value=excluded.value`, key, val)
	}

	for _, key := range []string{"retention_days", "compress_after_days", "forward_port", "forward_min_severity"} {
		if v, ok := body[key]; ok {
			setSetting(key, fmt.Sprintf("%v", v))
		}
	}
	for _, key := range []string{"tz", "time_format", "date_format", "theme", "allow_cidrs",
		"forward_host", "forward_proto", "forward_enabled"} {
		if v, ok := body[key]; ok {
			s := fmt.Sprintf("%v", v)
			if len(s) > 64 {
				s = s[:64]
			}
			setSetting(key, s)
		}
	}

	// apply forwarder config
	fwdHost := getSettingFromDB(ctx, s.db.pool, "forward_host", "")
	fwdPort := 514
	if v := getSettingFromDB(ctx, s.db.pool, "forward_port", "514"); v != "" {
		fwdPort, _ = strconv.Atoi(v)
	}
	s.forwarder.Configure(
		getSettingFromDB(ctx, s.db.pool, "forward_enabled", "0") == "1",
		fwdHost, fwdPort,
		getSettingFromDB(ctx, s.db.pool, "forward_proto", "udp"),
		7,
	)

	s.handleSettingsGet(w, r)
}

func (s *APIServer) handleHostRetention(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, _ := s.db.pool.Query(ctx, "SELECT host, days FROM host_retention ORDER BY host")
	defer rows.Close()
	type hr struct {
		Host string `json:"host"`
		Days int    `json:"days"`
	}
	var result []hr
	for rows.Next() {
		var h hr
		rows.Scan(&h.Host, &h.Days)
		result = append(result, h)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleHostRetentionSet(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	body := s.readBody(r)
	host, _ := body["host"].(string)
	days, _ := body["days"].(float64)
	if host == "" || days == 0 {
		s.errResp(w, "host and days are required", 400)
		return
	}
	s.db.pool.Exec(ctx,
		`INSERT INTO host_retention (host,days) VALUES ($1,$2)
		 ON CONFLICT (host) DO UPDATE SET days=excluded.days`, host, int(days))
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleHostRetentionDelete(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	host := r.URL.Query().Get("host")
	s.db.pool.Exec(ctx, "DELETE FROM host_retention WHERE host=$1", host)
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevRetention(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, _ := s.db.pool.Query(ctx, "SELECT severity, days FROM severity_retention ORDER BY severity")
	defer rows.Close()
	type sr struct {
		Severity int `json:"severity"`
		Days     int `json:"days"`
	}
	var result []sr
	for rows.Next() {
		var s sr
		rows.Scan(&s.Severity, &s.Days)
		result = append(result, s)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleSevRetentionSet(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	body := s.readBody(r)
	sev, _ := body["severity"].(float64)
	days, _ := body["days"].(float64)
	if days == 0 {
		s.errResp(w, "severity and days are required", 400)
		return
	}
	s.db.pool.Exec(ctx,
		`INSERT INTO severity_retention (severity,days) VALUES ($1,$2)
		 ON CONFLICT (severity) DO UPDATE SET days=excluded.days`, int(sev), int(days))
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevRetentionDelete(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	sev := r.URL.Query().Get("severity")
	s.db.pool.Exec(ctx, "DELETE FROM severity_retention WHERE severity=$1", sev)
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleRulesGet(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, _ := s.db.pool.Query(ctx, "SELECT * FROM rules ORDER BY id DESC")
	defer rows.Close()
	type ruleJSON struct {
		ID           int     `json:"id"`
		Name         string  `json:"name"`
		Enabled      int     `json:"enabled"`
		Pattern      string  `json:"pattern"`
		IsRegex      int     `json:"is_regex"`
		MaxSeverity  int     `json:"max_severity"`
		Host         string  `json:"host"`
		App          string  `json:"app"`
		CreatedAt    float64 `json:"created_at"`
	}
	var result []ruleJSON
	for rows.Next() {
		var r ruleJSON
		rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Pattern, &r.IsRegex, &r.MaxSeverity, &r.Host, &r.App, &r.CreatedAt)
		result = append(result, r)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	body := s.readBody(r)
	name, _ := body["name"].(string)
	if name == "" {
		s.errResp(w, "name is required", 400)
		return
	}
	enabled := 1
	if v, ok := body["enabled"].(bool); ok && !v {
		enabled = 0
	}
	isRegex := 0
	if v, ok := body["is_regex"].(bool); ok && v {
		isRegex = 1
	}
	maxSev, _ := body["max_severity"].(float64)
	pattern, _ := body["pattern"].(string)
	host, _ := body["host"].(string)
	app, _ := body["app"].(string)

	s.db.pool.Exec(ctx,
		`INSERT INTO rules (name,enabled,pattern,is_regex,max_severity,host,app,created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		name, enabled, pattern, isRegex, int(maxSev), host, app, float64(time.Now().Unix()))
	s.db.reloadRules(ctx)
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleRuleDelete(w http.ResponseWriter, r *http.Request, path string) {
	rid := strings.TrimPrefix(path, "/api/rules/")
	ctx := context.Background()
	s.db.pool.Exec(ctx, "DELETE FROM rules WHERE id=$1", rid)
	s.db.reloadRules(ctx)
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleAlertsGet(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, _ := s.db.pool.Query(ctx, "SELECT * FROM alerts ORDER BY id DESC LIMIT 200")
	defer rows.Close()
	type alertJSON struct {
		ID        int64   `json:"id"`
		RuleID    int     `json:"rule_id"`
		RuleName  string  `json:"rule_name"`
		LogID     int64   `json:"log_id"`
		Host      string  `json:"host"`
		Severity  int     `json:"severity"`
		Message   string  `json:"message"`
		CreatedAt float64 `json:"created_at"`
		Acked     int     `json:"acked"`
	}
	var result []alertJSON
	for rows.Next() {
		var a alertJSON
		rows.Scan(&a.ID, &a.RuleID, &a.RuleName, &a.LogID, &a.Host, &a.Severity, &a.Message, &a.CreatedAt, &a.Acked)
		result = append(result, a)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleAlertsAck(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	s.db.pool.Exec(ctx, "UPDATE alerts SET acked=1 WHERE acked=0")
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleViewsGet(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, _ := s.db.pool.Query(ctx, "SELECT id, name, hash FROM saved_views ORDER BY name")
	defer rows.Close()
	type view struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
		Hash string `json:"hash"`
	}
	var result []view
	for rows.Next() {
		var v view
		rows.Scan(&v.ID, &v.Name, &v.Hash)
		result = append(result, v)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleViewCreate(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	body := s.readBody(r)
	name, _ := body["name"].(string)
	hash, _ := body["hash"].(string)
	if name == "" || hash == "" {
		s.errResp(w, "name and hash are required", 400)
		return
	}
	if len(name) > 80 {
		name = name[:80]
	}
	if len(hash) > 500 {
		hash = hash[:500]
	}
	s.db.pool.Exec(ctx,
		`INSERT INTO saved_views (name,hash,created_at) VALUES ($1,$2,$3)`,
		name, hash, float64(time.Now().Unix()))
	s.handleViewsGet(w, r)
}

func (s *APIServer) handleViewDelete(w http.ResponseWriter, r *http.Request, path string) {
	vid := strings.TrimPrefix(path, "/api/views/")
	ctx := context.Background()
	s.db.pool.Exec(ctx, "DELETE FROM saved_views WHERE id=$1", vid)
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	rows, _ := s.db.pool.Query(ctx,
		"SELECT created_at, source, level, message FROM service_events ORDER BY id DESC LIMIT 100")
	defer rows.Close()
	type evt struct {
		CreatedAt float64 `json:"created_at"`
		Source    string  `json:"source"`
		Level     string  `json:"level"`
		Message   string  `json:"message"`
	}
	var result []evt
	for rows.Next() {
		var e evt
		rows.Scan(&e.CreatedAt, &e.Source, &e.Level, &e.Message)
		result = append(result, e)
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	s.db.pool.Exec(ctx, "DELETE FROM logs")
	s.db.pool.Exec(ctx, "DELETE FROM alerts")
	s.db.pool.Exec(ctx, "DELETE FROM agg_minute")
	s.db.pool.Exec(ctx, "DELETE FROM agg_host")
	s.db.pool.Exec(ctx, "UPDATE counters SET value=0 WHERE key='total_logs'")
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleDeleteHostLogs(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	body := s.readBody(r)
	host, _ := body["host"].(string)
	if host == "" {
		s.errResp(w, "host is required", 400)
		return
	}
	var since, until interface{}
	if v, ok := body["since"]; ok {
		since = v
	}
	if v, ok := body["until"]; ok {
		until = v
	}

	if since == nil && until == nil {
		s.db.pool.Exec(ctx, "DELETE FROM logs WHERE host=$1", host)
		s.db.pool.Exec(ctx, "DELETE FROM agg_minute WHERE host=$1", host)
		s.db.pool.Exec(ctx, "DELETE FROM agg_host WHERE host=$1", host)
	} else {
		if since != nil {
			s.db.pool.Exec(ctx, "DELETE FROM logs WHERE host=$1 AND received_at>=$2", host, since)
		}
		if until != nil {
			s.db.pool.Exec(ctx, "DELETE FROM logs WHERE host=$1 AND received_at<=$2", host, until)
		}
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleRebuildStats(w http.ResponseWriter, r *http.Request) {
	go func() {
		ctx := context.Background()
		s.db.pool.Exec(ctx, "DELETE FROM agg_minute")
		s.db.pool.Exec(ctx, "DELETE FROM agg_host")
		s.db.pool.Exec(ctx, "UPDATE counters SET value=0 WHERE key='total_logs'")
	}()
	s.jsonResp(w, map[string]interface{}{"ok": true, "note": "rebuild running in background"})
}

func (s *APIServer) handleExport(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	p := s.qs(r)
	format := p["format"]
	if format == "" {
		format = "csv"
	}

	where, params := s.buildWhere(p)
	sql := "SELECT id,received_at,ts,host,app,procid,facility,severity,proto,src_ip,message FROM logs"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += " ORDER BY id ASC"

	rows, err := s.db.pool.Query(ctx, sql, params...)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="syslog-export.csv"`)
		cw := csv.NewWriter(w)
		cw.Write([]string{"id", "received_at", "ts", "host", "app", "procid", "facility", "severity", "proto", "src_ip", "message"})
		for rows.Next() {
			var id int64
			var receivedAt float64
			var ts *string
			var host, app, procid, proto, srcIP, message string
			var facility, severity int
			rows.Scan(&id, &receivedAt, &ts, &host, &app, &procid, &facility, &severity, &proto, &srcIP, &message)
			tsStr := ""
			if ts != nil {
				tsStr = *ts
			}
			cw.Write([]string{strconv.FormatInt(id, 10), fmt.Sprintf("%f", receivedAt), tsStr,
				host, app, procid, strconv.Itoa(facility), strconv.Itoa(severity), proto, srcIP, message})
		}
		cw.Flush()
	} else if format == "json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="syslog-export.json"`)
		w.Write([]byte("[\n"))
		first := true
		for rows.Next() {
			var e logEntry
			rows.Scan(&e.ID, &e.ReceivedAt, &e.Ts, &e.Host, &e.App, &e.Procid,
				&e.Facility, &e.Severity, &e.Proto, &e.SrcIP, &e.Message)
			if !first {
				w.Write([]byte(",\n"))
			}
			first = false
			data, _ := json.Marshal(e)
			w.Write(data)
		}
		w.Write([]byte("\n]\n"))
	} else {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Disposition", `attachment; filename="syslog-export.log"`)
		for rows.Next() {
			var e logEntry
			rows.Scan(&e.ID, &e.ReceivedAt, &e.Ts, &e.Host, &e.App, &e.Procid,
				&e.Facility, &e.Severity, &e.Proto, &e.SrcIP, &e.Message)
			fmt.Fprintf(w, "%s %s %s: %s\n", e.Host, e.App, e.Message)
		}
	}
}

func (s *APIServer) buildWhere(p map[string]string) ([]string, []interface{}) {
	var where []string
	var params []interface{}
	idx := 1

	if q := p["q"]; q != "" {
		where = append(where, fmt.Sprintf("message ILIKE $%d", idx))
		params = append(params, "%"+q+"%")
		idx++
	}
	if sev := p["severity"]; sev != "" {
		parts := strings.Split(sev, ",")
		ph := make([]string, 0, len(parts))
		for _, s := range parts {
			s = strings.TrimSpace(s)
			if s != "" {
				ph = append(ph, fmt.Sprintf("$%d", idx))
				v, _ := strconv.Atoi(s)
				params = append(params, v)
				idx++
			}
		}
		if len(ph) > 0 {
			where = append(where, "severity IN ("+strings.Join(ph, ",")+")")
		}
	}
	if fac := p["facility"]; fac != "" {
		where = append(where, fmt.Sprintf("facility=$%d", idx))
		v, _ := strconv.Atoi(fac)
		params = append(params, v)
		idx++
	}
	if h := p["host"]; h != "" {
		where = append(where, fmt.Sprintf("host=$%d", idx))
		params = append(params, h)
		idx++
	}
	if a := p["app"]; a != "" {
		where = append(where, fmt.Sprintf("app=$%d", idx))
		params = append(params, a)
		idx++
	}
	if s := p["since"]; s != "" {
		where = append(where, fmt.Sprintf("received_at>=$%d", idx))
		v, _ := strconv.ParseFloat(s, 64)
		params = append(params, v)
		idx++
	}
	if u := p["until"]; u != "" {
		where = append(where, fmt.Sprintf("received_at<=$%d", idx))
		v, _ := strconv.ParseFloat(u, 64)
		params = append(params, v)
		idx++
	}
	if bid := p["before_id"]; bid != "" {
		where = append(where, fmt.Sprintf("id<$%d", idx))
		v, _ := strconv.ParseInt(bid, 10, 64)
		params = append(params, v)
		idx++
	}
	return where, params
}

func getSettingFromDB(ctx context.Context, pool *pgxpool.Pool, key, def string) string {
	var v string
	err := pool.QueryRow(ctx, "SELECT value FROM settings WHERE key=$1", key).Scan(&v)
	if err != nil {
		return def
	}
	return v
}

// ── main ──

func main() {
	cfg := loadConfig()

	fmt.Printf("loghall v%s — waiting for PostgreSQL...\n", VERSION)

	// wait for pg
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp",
			fmt.Sprintf("%s:%d", cfg.DBHost, cfg.DBPort), 2*time.Second)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	broadcaster := NewBroadcaster()
	db, err := NewDatabase(cfg, broadcaster.Publish)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()

	fwd := NewForwarder(func(s, m string) {})
	db.forwarder = fwd
	db.reloadRules(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// start listeners
	go runUDP(ctx, fmt.Sprintf("%s:%d", cfg.Bind, cfg.UDPPort), db)
	go runTCP(ctx, fmt.Sprintf("%s:%d", cfg.Bind, cfg.TCPPort), db)

	// HTTP server
	staticDir := os.Getenv("STATIC_DIR")
	if staticDir == "" {
		staticDir = "static"
	}
	api := &APIServer{
		db:          db,
		broadcaster: broadcaster,
		forwarder:   fwd,
		version:     VERSION,
		uiUser:      cfg.UIUser,
		uiPass:      cfg.UIPassword,
		staticDir:   staticDir,
	}

	httpAddr := fmt.Sprintf("%s:%d", cfg.Bind, cfg.HTTPPort)
	httpServer := &http.Server{Addr: httpAddr, Handler: api}
	go func() {
		log.Printf("HTTP listening on %s", httpAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("http: %v", err)
		}
	}()

	fmt.Printf("loghall v%s\n", VERSION)
	fmt.Printf("  syslog  udp://%s:%d  tcp://%s:%d\n", cfg.Bind, cfg.UDPPort, cfg.Bind, cfg.TCPPort)
	fmt.Printf("  web ui  http://%s:%d", cfg.Bind, cfg.HTTPPort)
	if cfg.UIPassword != "" {
		fmt.Print("  (basic auth enabled)")
	}
	fmt.Println()
	fmt.Printf("  db      postgres://%s:%d/%s  retention=%dd\n",
		cfg.DBHost, cfg.DBPort, cfg.DBName, cfg.RetentionDays)

	// signal handling
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	fmt.Println("shutting down...")
	cancel()
	httpServer.Shutdown(context.Background())
}
