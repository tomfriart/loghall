package main

// Phase 0 de-risk spikes:
//  1. Parser corpus matrix — leodido/go-syslog v4 auto machine vs current parseSyslog
//  2. Storage round-trip — VictoriaLogs lib/logstorage open/add/query/facets/stats
//  3. Delete-task retention — filter-based delete semantics
//
// These tests are informational: the matrix logs a coverage table instead of
// failing on formats the fallback chain is expected to own.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
	syslog "github.com/leodido/go-syslog/v4"
	"github.com/leodido/go-syslog/v4/auto"
	"github.com/leodido/go-syslog/v4/ciscoios"
	"github.com/leodido/go-syslog/v4/rfc3164"
	"github.com/leodido/go-syslog/v4/rfc5424"
)

// ── 1. parser corpus matrix ──

type corpusItem struct {
	name string
	raw  string
}

func parserCorpus() []corpusItem {
	return []corpusItem{
		{"rfc5424-basic", `<14>1 2025-07-31T10:00:00+00:00 web-01 sshd 1234 - [foo bar="baz"] test message`},
		{"rfc5424-minimal-dash", `<13>1 - - - - - - hello`},
		{"rfc5424-dash-host", `<14>1 2025-07-31T10:00:00+00:00 - - - - - dash fields`},
		{"rfc5424-bom-msg", "<14>1 2025-07-31T10:00:00+00:01 web-01 nginx 1 - - \ufeffbom message"},
		{"rfc5424-multi-sd", `<14>1 2025-07-31T10:00:00+00:00 web-01 nginx 1 - [foo a="1"][bar b="2"] multi sd`},
		{"rfc5424-no-sd", `<14>1 2025-07-31T10:00:00+00:00 web-01 nginx 1 - - no sd here`},
		{"rfc5424-z-ts", `<14>1 2025-07-31T10:00:00Z web-01 nginx 1 - - z timestamp`},
		{"rfc5424-bom-in-sd", `<14>1 2025-07-31T10:00:00+00:00 web-01 nginx 1 - [meta \ufeffkey="val"] msg`},
		{"rfc3164-basic", `<14>Jul 31 10:00:00 web-01 sshd[1234]: test message`},
		{"rfc3164-nopid", `<14>Jul 31 10:00:00 web-01 nginx: test message`},
		{"rfc3164-notag", `<14>Jul 31 10:00:00 web-01 no-tag message`},
		{"rfc3164-unknown-host", `<14>Jul 31 10:00:00 unknown-host test: msg`},
		{"bare-bsd", `Jul 31 10:00:00 web-01 sshd[1234]: bare message`},
		{"pri-only-body", `<14>just a pri`},
		{"pri-only-empty", `<14>`},
		{"plain-text", `just plain text`},
		{"empty", ``},
		{"pri-191", `<191>test`},
		{"pri-0", `<0>test`},
		{"iso-bare", `2026-07-31T08:09:37Z ADC2-N502 SSLVPN 0-PPE-5 - - default Message 24104142 0`},
		{"iso-bare-offset", `2026-07-31T10:00:00+02:00 myhost myapp 1234 - - some message`},
		{"bsd-paren-host", `Jul 31 10:08:46 (CP-SPL-05 xpand[22297]): APPLIANCECONFIGURATION-CDX: started`},
		{"bsd-paren-nopid", `Jul 31 10:08:46 (host1 myapp): some message here`},
		{"iso-bare-notag", `2026-07-31T08:09:37Z server1 just some random text`},
		{"last-resort-tag-pid", `some garbage before sshd[1234]: actual message`},
		{"last-resort-tag-colon", `xyzzy nginx: 404 not found`},
		{"pri-then-tag", `<14>sshd[5678]: accepted password`},
		{"iso-tag-pid", `2025-01-15T12:00:00Z webserver nginx[9999]: GET /index.html 200`},
		{"rfc5424-no-pri", `1 2026-07-31T11:34:57Z ADC2-N502 SSLVPN 0-PPE-1 - - default Message 22792731 0 : "test data"`},
		{"rfc5424-no-pri-sd", `1 2026-07-31T11:34:57Z ADC2-N502 SSLVPN 0-PPE-1 - [exampleSDID@32473] testmsg`},
		{"cisco-colon-pri", `<189>:Dec 15 10:30:45: %LINEPROTO-5-UPDOWN: Line protocol on Interface FastEthernet0/1, changed state to down`},
		{"cisco-colon-pri-host", `<134>:Dec 15 10:30:45 ROUTER: %SYSLOG-5-CONFIG_I: Configured from console by admin`},
		{"cisco-star-ts", `*Dec 15 10:30:45.123: %SYSLOG-5-CONFIG_I: Configured from console by admin`},
		{"cisco-star-nofac", `*Jan  5 12:34:56: something happened`},
		{"iso-offset-nocolon", `2025-03-16T17:48:26+0200 hostname nginx: request started`},
		{"iso-offset-nocolon-pid", `2025-03-16T17:48:26+0200 host sshd[1234]: Accepted publickey`},
		{"fortinet-pri", `<134>date=2025-01-05 time=12:34:56 devname=FGT50E logid=0100020010 type=event subtype=system`},
		{"fortinet-nopri", `date=2025-06-20 time=08:00:00 devname=FG100 logid=999 type=traffic action=accept`},
		{"embedded-newline-5424", "<13>1 2026-07-31T12:23:48Z ADC2-NS02 SSLVPN 0-PPE-3 - - default Message 24660774 0 :  \"\n clnt npcb is 110cc0800\""},
		{"garbage-open-angle", `<`},
		{"garbage-angle-pair", `<>`},
		{"garbage-pri-999", `<999>`},
		{"garbage-invalid-utf8", string([]byte{0xff, 0xfe})},
	}
}

// sanitizeLikeIngest mirrors the NUL/newline sanitation parseSyslog applies
// before it starts matching formats.
func sanitizeLikeIngest(raw string) string {
	raw = strings.ReplaceAll(raw, "\x00", "")
	raw = strings.TrimRight(raw, "\r\n")
	if strings.ContainsAny(raw, "\r\n") {
		raw = strings.ReplaceAll(raw, "\r", "")
		raw = strings.ReplaceAll(raw, "\n", " ")
	}
	return raw
}

func newAutoMachine(withCisco bool) syslog.Machine {
	var opts []auto.Option
	var m3164 []syslog.MachineOption
	m3164 = append(m3164, rfc3164.WithYear(rfc3164.CurrentYear{}))
	if withCisco {
		m3164 = append(m3164, rfc3164.WithCiscoIOSComponents(ciscoios.All))
	}
	opts = append(opts, auto.WithRFC3164Options(m3164...))
	return auto.NewMachine(opts...)
}

// summarizeMessage extracts comparable fields from a leodido message.
func summarizeMessage(msg syslog.Message) string {
	if msg == nil {
		return "<nil>"
	}
	switch m := msg.(type) {
	case *rfc5424.SyslogMessage:
		return fmt.Sprintf("5424 pri=%s ts=%s host=%s app=%s procid=%s msgid=%s sd=%v msg=%q",
			ptrU8(m.Priority), ptrTime(m.Timestamp), ptrStr(m.Hostname), ptrStr(m.Appname),
			ptrStr(m.ProcID), ptrStr(m.MsgID), m.StructuredData != nil && len(*m.StructuredData) > 0, ptrMsg(m.Message))
	case *rfc3164.SyslogMessage:
		return fmt.Sprintf("3164 pri=%s ts=%s host=%s app=%s procid=%s msg=%q",
			ptrU8(m.Priority), ptrTime(m.Timestamp), ptrStr(m.Hostname), ptrStr(m.Appname),
			ptrStr(m.ProcID), ptrMsg(m.Message))
	}
	return fmt.Sprintf("<%T>", msg)
}

func ptrStr(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}

func ptrMsg(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func ptrU8(p *uint8) string {
	if p == nil {
		return "-"
	}
	return strconv.Itoa(int(*p))
}

func ptrTime(p *time.Time) string {
	if p == nil {
		return "-"
	}
	return p.UTC().Format(time.RFC3339)
}

// summarizeCurrent renders parseSyslog output in a comparable shape.
func summarizeCurrent(raw string) string {
	e := parseSyslog(raw, "10.0.0.1")
	ts := "-"
	if e.Ts != nil {
		ts = *e.Ts
	}
	sd := "false"
	if e.Structured != nil {
		sd = "true"
	}
	return fmt.Sprintf("pri=%d/%d ts=%s host=%s app=%s procid=%s msgid=%s sd=%s msg=%q",
		e.Facility, e.Severity, ts, e.Host, e.App, e.Procid, e.Msgid, sd, e.Message)
}

func TestSpikeParserMatrix(t *testing.T) {
	plain := newAutoMachine(false)
	cisco := newAutoMachine(true)

	leodidoOK := 0
	ciscoOK := 0
	total := 0

	t.Logf("%-26s | %-9s | %-9s | %s", "case", "leodido", "+cisco", "diff vs current")
	t.Logf("%s", strings.Repeat("-", 140))

	for _, c := range parserCorpus() {
		raw := sanitizeLikeIngest(c.raw)
		total++

		m1, err1 := plain.Parse([]byte(raw))
		m2, err2 := cisco.Parse([]byte(raw))
		if err1 == nil && m1 != nil {
			leodidoOK++
		}
		if err2 == nil && m2 != nil {
			ciscoOK++
		}

		cur := summarizeCurrent(raw)

		s1 := "FAIL"
		if err1 == nil && m1 != nil {
			s1 = "ok"
		}
		s2 := "FAIL"
		if err2 == nil && m2 != nil {
			s2 = "ok"
		}

		note := ""
		if err1 != nil {
			note = fmt.Sprintf("err1=%v", err1)
		}
		// Compare key fields with current parser when leodido succeeds
		if err1 == nil && m1 != nil {
			curHost := fieldOf(cur, "host")
			lHost := fieldOf(summarizeMessage(m1), "host")
			if curHost != lHost && curHost != "" && lHost != "-" {
				note += fmt.Sprintf(" hostDiff cur=%q leo=%q", curHost, lHost)
			}
		}
		t.Logf("%-26s | %-9s | %-9s | %s", c.name, s1, s2, note)

		if t.Failed() {
			break
		}
	}

	t.Logf("%s", strings.Repeat("-", 140))
	t.Logf("leodido auto: %d/%d parsed; with cisco components: %d/%d parsed (rest falls to parseSyslogFallback)",
		leodidoOK, total, ciscoOK, total)
}

// fieldOf extracts `key=value` from a summary string.
func fieldOf(summary, key string) string {
	kv := key + "="
	i := strings.Index(summary, kv)
	if i < 0 {
		return ""
	}
	rest := summary[i+len(kv):]
	if j := strings.IndexAny(rest, " "); j >= 0 {
		return rest[:j]
	}
	return rest
}

// ── 2. storage round-trip ──

func spikeTenant(t *testing.T) logstorage.TenantID {
	t.Helper()
	tid, err := logstorage.ParseTenantID("0:0")
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	return tid
}

func TestSpikeStorageRoundTrip(t *testing.T) {
	stor := logstorage.MustOpenStorage(t.TempDir(), &logstorage.StorageConfig{
		Retention:     30 * 24 * time.Hour,
		FlushInterval: time.Second,
	})
	defer stor.MustClose()

	tid := spikeTenant(t)
	now := time.Now()

	lr := logstorage.GetLogRows([]string{"host", "app"}, nil, nil, nil, "")
	for i := 0; i < 500; i++ {
		ts := now.Add(-time.Duration(i) * time.Second).UnixNano()
		fields := []logstorage.Field{
			{Name: "host", Value: fmt.Sprintf("web-%02d", i%3)},
			{Name: "app", Value: []string{"sshd", "nginx", "kernel"}[i%3]},
			{Name: "_msg", Value: fmt.Sprintf("spike message number %d", i)},
			{Name: "severity", Value: strconv.Itoa(i % 8)},
			{Name: "facility", Value: "1"},
			{Name: "src_ip", Value: "10.0.0.1"},
		}
		lr.MustAdd(tid, ts, fields, 2)
	}
	stor.MustAddRows(lr)
	logstorage.PutLogRows(lr)
	stor.DebugFlush()

	// full-text style query
	q, err := logstorage.ParseQuery(`_time:1h _msg:~"spike message"`)
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, q, false, nil)
	var mu sync.Mutex
	rows := 0
	msgCol := 0
	if err := stor.RunQuery(qctx, func(_ uint, db *logstorage.DataBlock) {
		mu.Lock()
		defer mu.Unlock()
		rows += db.RowsCount()
		if c := db.GetColumnByName("_msg"); c != nil {
			msgCol += len(c.Values)
		}
	}); err != nil {
		t.Fatalf("RunQuery: %v", err)
	}
	if rows == 0 {
		t.Fatal("expected rows from _msg search, got 0")
	}
	t.Logf("query rows=%d msgCol=%d", rows, msgCol)

	// filtered query
	qf, err := logstorage.ParseQuery(`_time:1h host:web-01`)
	if err != nil {
		t.Fatalf("ParseQuery filter: %v", err)
	}
	qctxf := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, qf, false, nil)
	hostRows := 0
	if err := stor.RunQuery(qctxf, func(_ uint, db *logstorage.DataBlock) {
		mu.Lock()
		defer mu.Unlock()
		hostRows += db.RowsCount()
		if c := db.GetColumnByName("host"); c != nil {
			for _, v := range c.Values {
				if v != "web-01" {
					t.Errorf("unexpected host %q", v)
				}
			}
		}
	}); err != nil {
		t.Fatalf("RunQuery filter: %v", err)
	}
	if hostRows == 0 || hostRows == rows {
		t.Fatalf("host filter should narrow results: all=%d filtered=%d", rows, hostRows)
	}
	t.Logf("host filter rows=%d (of %d)", hostRows, rows)

	// facets (hosts view)
	qAll, err := logstorage.ParseQuery(`_time:1h`)
	if err != nil {
		t.Fatalf("ParseQuery all: %v", err)
	}
	qctx2 := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, qAll, false, nil)
	// stream fields (host, app) — filter arg is a substring filter, not LogsQL
	vals, err := stor.GetStreamFieldValues(qctx2, "host", "", 10)
	if err != nil {
		t.Fatalf("GetStreamFieldValues: %v", err)
	}
	if len(vals) != 3 {
		t.Fatalf("expected 3 hosts, got %d: %v", len(vals), vals)
	}
	t.Logf("stream facets: %v", vals)

	// regular (non-stream) field facets
	sevVals, err := stor.GetFieldValues(qctx2, "severity", "", 10)
	if err != nil {
		t.Fatalf("GetFieldValues: %v", err)
	}
	if len(sevVals) == 0 {
		t.Fatal("expected severity facet values")
	}
	t.Logf("field facets: %v", sevVals)

	// stats pipe (dashboard replacement)
	qStats, err := logstorage.ParseQuery(`_time:1h | stats by (severity) count()`)
	if err != nil {
		t.Fatalf("ParseQuery stats: %v", err)
	}
	qctx3 := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, qStats, false, nil)
	var statCols []string
	if err := stor.RunQuery(qctx3, func(_ uint, db *logstorage.DataBlock) {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range db.GetColumns(false) {
			statCols = append(statCols, fmt.Sprintf("%s=%v", c.Name, c.Values))
		}
	}); err != nil {
		t.Fatalf("RunQuery stats: %v", err)
	}
	if len(statCols) == 0 {
		t.Fatal("stats query returned no columns")
	}
	t.Logf("stats: %s", strings.Join(statCols, " "))

	// hosts view shape: counts grouped by stream field
	qHosts, err := logstorage.ParseQuery(`_time:1h | stats by (host) count()`)
	if err != nil {
		t.Fatalf("ParseQuery hosts: %v", err)
	}
	qctxH := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, qHosts, false, nil)
	var hostStatCols []string
	if err := stor.RunQuery(qctxH, func(_ uint, db *logstorage.DataBlock) {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range db.GetColumns(false) {
			hostStatCols = append(hostStatCols, fmt.Sprintf("%s=%v", c.Name, c.Values))
		}
	}); err != nil {
		t.Fatalf("RunQuery hosts stats: %v", err)
	}
	t.Logf("hosts stats: %s", strings.Join(hostStatCols, " "))
	if len(hostStatCols) == 0 {
		t.Fatal("stats count by host returned nothing")
	}

	// count-by-time pipe (histogram replacement)
	qHist, err := logstorage.ParseQuery(`_time:1h`)
	if err != nil {
		t.Fatalf("ParseQuery hist: %v", err)
	}
	qHist.AddCountByTimePipe(60_000, 0, nil)
	qctx4 := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, qHist, false, nil)
	histRows := 0
	if err := stor.RunQuery(qctx4, func(_ uint, db *logstorage.DataBlock) {
		mu.Lock()
		defer mu.Unlock()
		histRows += db.RowsCount()
	}); err != nil {
		t.Fatalf("RunQuery count-by-time: %v", err)
	}
	t.Logf("count-by-time rows=%d", histRows)
	if histRows == 0 {
		t.Fatal("count-by-time returned no rows")
	}
}

// ── 3. delete-task retention ──

func TestSpikeDeleteTask(t *testing.T) {
	stor := logstorage.MustOpenStorage(t.TempDir(), &logstorage.StorageConfig{
		Retention:     30 * 24 * time.Hour,
		FlushInterval: time.Second,
	})
	defer stor.MustClose()

	tid := spikeTenant(t)
	old := time.Now().Add(-48 * time.Hour)
	recent := time.Now().Add(-1 * time.Minute)

	lr := logstorage.GetLogRows([]string{"host", "app"}, nil, nil, nil, "")
	for i := 0; i < 100; i++ {
		ts := old
		host := "oldhost"
		if i >= 50 {
			ts = recent
			host = "newhost"
		}
		fields := []logstorage.Field{
			{Name: "host", Value: host},
			{Name: "app", Value: "sshd"},
			{Name: "_msg", Value: fmt.Sprintf("row %d", i)},
		}
		lr.MustAdd(tid, ts.UnixNano(), fields, 2)
	}
	stor.MustAddRows(lr)
	logstorage.PutLogRows(lr)
	stor.DebugFlush()

	countHost := func(filter string) int {
		q, err := logstorage.ParseQuery(filter)
		if err != nil {
			t.Fatalf("ParseQuery(%q): %v", filter, err)
		}
		qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
			[]logstorage.TenantID{tid}, q, false, nil)
		n := 0
		if err := stor.RunQuery(qctx, func(_ uint, db *logstorage.DataBlock) {
			n += db.RowsCount()
		}); err != nil {
			t.Fatalf("RunQuery(%q): %v", filter, err)
		}
		return n
	}

	before := countHost(`_time:3d host:oldhost`)
	if before != 50 {
		t.Fatalf("expected 50 oldhost rows before delete, got %d", before)
	}

	// Delete oldhost rows older than 24h (all 50), leaving newhost untouched.
	f, err := logstorage.ParseFilter("host:oldhost")
	if err != nil {
		t.Fatalf("ParseFilter: %v", err)
	}
	cutoff := time.Now().Add(-24 * time.Hour).UnixNano()
	taskID := fmt.Sprintf("spike-host-retention-%d", time.Now().UnixNano())
	if err := stor.DeleteRunTask(context.Background(), taskID, cutoff,
		[]logstorage.TenantID{tid}, f); err != nil {
		t.Fatalf("DeleteRunTask: %v", err)
	}

	// watcher ticks ~1s; poll for completion
	deadline := time.After(30 * time.Second)
	for {
		if countHost(`_time:3d host:oldhost`) == 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("oldhost rows not deleted within 30s")
		case <-time.After(500 * time.Millisecond):
		}
	}

	after := countHost(`_time:3d host:newhost`)
	if after != 50 {
		t.Fatalf("newhost rows must be untouched, got %d", after)
	}
	t.Logf("delete task ok: oldhost 50→0, newhost still %d", after)

	// Stop-then-reuse check: task should have been consumed (no longer active).
	active, err := stor.DeleteActiveTasks(context.Background())
	if err != nil {
		t.Fatalf("DeleteActiveTasks: %v", err)
	}
	for _, at := range active {
		if at.TaskID == taskID {
			t.Fatalf("task %s still active after completion", taskID)
		}
	}
	t.Logf("active delete tasks after run: %d", len(active))
}

// Benchmark current parser as the Phase-0 performance baseline.
func BenchmarkParseSyslogBaseline(b *testing.B) {
	inputs := []string{
		`<14>1 2025-07-31T10:00:00+00:00 web-01 sshd 1234 - [foo bar="baz"] test message`,
		`<14>Jul 31 10:00:00 web-01 sshd[1234]: test message`,
		`Jul 31 10:08:46 (CP-SPL-05 xpand[22297]): APPLIANCECONFIGURATION-CDX: started`,
		`<134>date=2025-01-05 time=12:34:56 devname=FGT50E logid=0100020010 type=event subtype=system`,
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = parseSyslog(inputs[i%len(inputs)], "10.0.0.1")
	}
}

func BenchmarkAutoMachine(b *testing.B) {
	m := newAutoMachine(true)
	inputs := []string{
		`<14>1 2025-07-31T10:00:00+00:00 web-01 sshd 1234 - [foo bar="baz"] test message`,
		`<14>Jul 31 10:00:00 web-01 sshd[1234]: test message`,
		`Jul 31 10:08:46 (CP-SPL-05 xpand[22297]): APPLIANCECONFIGURATION-CDX: started`,
		`<134>date=2025-01-05 time=12:34:56 devname=FGT50E logid=0100020010 type=event subtype=system`,
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = m.Parse([]byte(inputs[i%len(inputs)]))
	}
}

// ── 4. pagination semantics: sort pipe + range filters ──

func TestSpikeSortPagination(t *testing.T) {
	stor := logstorage.MustOpenStorage(t.TempDir(), &logstorage.StorageConfig{
		Retention:     30 * 24 * time.Hour,
		FlushInterval: time.Second,
	})
	defer stor.MustClose()
	tid := spikeTenant(t)

	rows := logstorage.GetLogRows([]string{"host"}, nil, nil, nil, "")
	// ids of varying digit-length + same-host stream
	type r struct {
		id  string
		sec int64
		msg string
	}
	input := []r{
		{"900", 100, "m900"},
		{"1000", 101, "m1000"},
		{"1100", 102, "m1100"},
		{"99", 103, "m99"},
		{"2000", 104, "m2000"},
	}
	now := time.Now().Unix()
	for _, x := range input {
		fields := []logstorage.Field{
			{Name: "host", Value: "h1"},
			{Name: "_msg", Value: x.msg},
			{Name: "id", Value: x.id},
		}
		rows.MustAdd(tid, (now-int64(x.sec))*int64(time.Second), fields, 1)
	}
	stor.MustAddRows(rows)
	logstorage.PutLogRows(rows)
	stor.DebugFlush()

	run := func(qStr string) []string {
		t.Helper()
		q, err := logstorage.ParseQuery(qStr)
		if err != nil {
			t.Fatalf("ParseQuery(%q): %v", qStr, err)
		}
		qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
			[]logstorage.TenantID{tid}, q, false, nil)
		var got []string
		var mu sync.Mutex
		if err := stor.RunQuery(qctx, func(_ uint, db *logstorage.DataBlock) {
			msgCol := db.GetColumnByName("_msg")
			idCol := db.GetColumnByName("id")
			mu.Lock()
			defer mu.Unlock()
			for i := range msgCol.Values {
				id := ""
				if idCol != nil && i < len(idCol.Values) {
					id = idCol.Values[i]
				}
				got = append(got, fmt.Sprintf("%s/%s", id, msgCol.Values[i]))
			}
		}); err != nil {
			t.Fatalf("RunQuery(%q): %v", qStr, err)
		}
		return got
	}

	t1 := run(`_time:1h | sort by (id) desc`)
	t.Logf("sort by (id) desc:            %v", t1)
	t2 := run(`_time:1h | sort by (id) desc limit 2`)
	t.Logf("sort desc limit 2:            %v", t2)
	t3 := run(`_time:1h id:<1100 | sort by (id) desc`)
	t.Logf("range id:<1100 (numeric?):    %v", t3)
	t4 := run(`_time:1h | sort by (_time) desc`)
	t.Logf("sort by (_time) desc:         %v", t4)
	t5 := run(`_time:1h | sort by (_time) desc limit 3`)
	t.Logf("sort _time desc limit 3:      %v", t5)
	t6 := run(fmt.Sprintf(`_time:<%ds | sort by (_time) desc`, time.Now().Unix()-102))
	t.Logf("_time:<now-102s:              %v", t6)
	t7 := run(fmt.Sprintf(`_time:>=%ds`, time.Now().Unix()-102))
	t.Logf("_time:>=epoch-ish (age>=56y, expect 0): %v", t7)
	t6b := run(`_time:<1m`)
	t.Logf("_time:<1m (age<1m, newest minute):      %v", t6b)

	// stats on _time for last_hour-style queries
	q, _ := logstorage.ParseQuery(`_time:1h | stats by (severity) count()`)
	qctx := logstorage.NewQueryContext(context.Background(), &logstorage.QueryStats{},
		[]logstorage.TenantID{tid}, q, false, nil)
	if err := stor.RunQuery(qctx, func(_ uint, db *logstorage.DataBlock) {}); err != nil {
		t.Fatalf("stats: %v", err)
	}
}
