package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// ═══════════════════════════════════════════════════════════════════
// PARSER TESTS
// ═══════════════════════════════════════════════════════════════════

func TestRFC5424Basic(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00+00:00 web-01 sshd 1234 - [foo bar="baz"] test message`, "10.0.0.1")
	if e.Facility != 1 || e.Severity != 6 {
		t.Fatalf("pri: got fac=%d sev=%d", e.Facility, e.Severity)
	}
	if e.Host != "web-01" {
		t.Fatalf("host: got %q", e.Host)
	}
	if e.App != "sshd" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Procid != "1234" {
		t.Fatalf("procid: got %q", e.Procid)
	}
	if e.Structured == nil || e.Structured["foo"] == nil {
		t.Fatal("structured data not parsed")
	}
	if e.Message != "test message" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestRFC5424Minimal(t *testing.T) {
	e := parseSyslog(`<13>1 - - - - - - hello`, "10.0.0.1")
	if e.Facility != 1 || e.Severity != 5 {
		t.Fatalf("pri: got fac=%d sev=%d", e.Facility, e.Severity)
	}
	if e.Ts != nil {
		t.Fatalf("ts should be nil for dash, got %v", e.Ts)
	}
	if e.Host != "10.0.0.1" {
		t.Fatalf("host fallback: got %q", e.Host)
	}
}

func TestRFC5424DashFields(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00+00:00 - - - - - dash fields`, "10.0.0.1")
	if e.Host != "10.0.0.1" {
		t.Fatalf("host fallback: got %q", e.Host)
	}
	if e.App != "" {
		t.Fatalf("app should be empty for dash, got %q", e.App)
	}
}

func TestRFC5424BOM(t *testing.T) {
	// Use actual BOM character (U+FEFF), not literal \ufeff string
	e := parseSyslog("<14>1 2025-07-31T10:00:00+00:01 web-01 nginx 1 - - \ufeffbom message", "10.0.0.1")
	if e.Message != "bom message" {
		t.Fatalf("BOM not stripped: got %q", e.Message)
	}
}

func TestRFC5424MultipleSD(t *testing.T) {
	raw := `<14>1 2025-07-31T10:00:00+00:00 web-01 nginx 1 - [foo a="1"][bar b="2"] multi sd`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Structured == nil {
		t.Fatal("structured data not parsed")
	}
	if _, ok := e.Structured["foo"]; !ok {
		t.Fatal("missing foo SD")
	}
	if _, ok := e.Structured["bar"]; !ok {
		t.Fatal("missing bar SD")
	}
}

func TestRFC5424NoSD(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00+00:00 web-01 nginx 1 - - no sd here`, "10.0.0.1")
	if e.Structured != nil {
		t.Fatalf("structured should be nil, got %v", e.Structured)
	}
}

func TestRFC5424HostFallbackSrcIP(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00+00:00 - - - - - fallback`, "10.0.0.1")
	if e.Host != "10.0.0.1" {
		t.Fatalf("host fallback: got %q", e.Host)
	}
}

func TestRFC5424HostFallbackUnknown(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00+00:00 - - - - - fallback`, "")
	if e.Host != "" {
		t.Fatalf("host fallback empty srcIP: got %q, want empty", e.Host)
	}
}

func TestRFC3164Basic(t *testing.T) {
	e := parseSyslog(`<14>Jul 31 10:00:00 web-01 sshd[1234]: test message`, "10.0.0.1")
	if e.Facility != 1 || e.Severity != 6 {
		t.Fatalf("pri: got fac=%d sev=%d", e.Facility, e.Severity)
	}
	if e.Host != "web-01" {
		t.Fatalf("host: got %q", e.Host)
	}
	if e.App != "sshd" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Procid != "1234" {
		t.Fatalf("procid: got %q", e.Procid)
	}
	if e.Message != "test message" {
		t.Fatalf("message: got %q", e.Message)
	}
	if e.Ts == nil {
		t.Fatal("timestamp should not be nil")
	}
}

func TestRFC3164NoPID(t *testing.T) {
	e := parseSyslog(`<14>Jul 31 10:00:00 web-01 nginx: test message`, "10.0.0.1")
	if e.App != "nginx" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Procid != "" {
		t.Fatalf("procid should be empty, got %q", e.Procid)
	}
	if e.Message != "test message" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestRFC3164NoTag(t *testing.T) {
	e := parseSyslog(`<14>Jul 31 10:00:00 web-01 no-tag message`, "10.0.0.1")
	if e.Message != "no-tag message" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestRFC3164UnknownHost(t *testing.T) {
	e := parseSyslog(`<14>Jul 31 10:00:00 unknown-host test: msg`, "10.0.0.1")
	if e.Host != "unknown-host" {
		t.Fatalf("host: got %q", e.Host)
	}
}

func TestBareRFC3164(t *testing.T) {
	e := parseSyslog(`Jul 31 10:00:00 web-01 sshd[1234]: bare message`, "10.0.0.1")
	if e.Host != "web-01" {
		t.Fatalf("host: got %q", e.Host)
	}
	if e.App != "sshd" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Message != "bare message" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestPRIOnly(t *testing.T) {
	e := parseSyslog(`<14>just a pri`, "10.0.0.1")
	if e.Facility != 1 || e.Severity != 6 {
		t.Fatalf("pri: got fac=%d sev=%d", e.Facility, e.Severity)
	}
	if e.Message != "just a pri" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestPRIOnlyNoBody(t *testing.T) {
	e := parseSyslog(`<14>`, "10.0.0.1")
	if e.Facility != 1 || e.Severity != 6 {
		t.Fatalf("pri: got fac=%d sev=%d", e.Facility, e.Severity)
	}
}

func TestPlainTextFallback(t *testing.T) {
	e := parseSyslog(`just plain text`, "10.0.0.1")
	if e.Message != "just plain text" {
		t.Fatalf("message: got %q", e.Message)
	}
	if e.Facility != 1 || e.Severity != 6 {
		t.Fatalf("defaults: got fac=%d sev=%d", e.Facility, e.Severity)
	}
}

func TestEmptyMessage(t *testing.T) {
	e := parseSyslog(``, "10.0.0.1")
	if e.Message != "" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestDetectJSONDict(t *testing.T) {
	e := logEntry{Message: `{"key":"value","n":42}`}
	detectJSON(&e)
	if e.Structured == nil {
		t.Fatal("JSON not detected")
	}
}

func TestDetectJSONNonDict(t *testing.T) {
	e := logEntry{Message: `[1,2,3]`}
	detectJSON(&e)
	if e.Structured != nil {
		t.Fatal("non-dict JSON should not be detected")
	}
}

func TestDetectJSONInvalid(t *testing.T) {
	e := logEntry{Message: `{not json}`}
	detectJSON(&e)
	if e.Structured != nil {
		t.Fatal("invalid JSON should not be detected")
	}
}

func TestDetectJSONAlreadyHasSD(t *testing.T) {
	e := logEntry{Message: `{"key":"value"}`, Structured: map[string]interface{}{"existing": true}}
	detectJSON(&e)
	if _, ok := e.Structured["existing"]; !ok {
		t.Fatal("existing SD should not be overwritten")
	}
}

func TestDetectJSONStringValue(t *testing.T) {
	e := logEntry{Message: `"just a string"`}
	detectJSON(&e)
	if e.Structured != nil {
		t.Fatal("string JSON should not be detected")
	}
}

func TestSeverityRange(t *testing.T) {
	for i := 0; i <= 191; i++ {
		e := parseSyslog(fmt.Sprintf("<%d>test", i), "10.0.0.1")
		expectedFac := i / 8
		expectedSev := i % 8
		if e.Facility != expectedFac || e.Severity != expectedSev {
			t.Fatalf("pri %d: got fac=%d sev=%d, want fac=%d sev=%d", i, e.Facility, e.Severity, expectedFac, expectedSev)
		}
	}
}

func TestSeverityNames(t *testing.T) {
	names := []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
	for i, name := range names {
		if sevName(i) != name {
			t.Fatalf("sevName(%d): got %q, want %q", i, sevName(i), name)
		}
	}
}

func TestThreadSafeYear(t *testing.T) {
	// parse3164Ts uses time.Now().UTC().Year() — just verify it doesn't panic
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = parse3164Ts("Jul 31 10:00:00")
		}()
	}
	wg.Wait()
}

func TestRawFieldPreserved(t *testing.T) {
	raw := `<14>Jul 31 10:00:00 web-01 sshd[1234]: test`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Raw != raw {
		t.Fatalf("raw: got %q", e.Raw)
	}
}

func TestMessageWithNewlines(t *testing.T) {
	raw := "<14>Jul 31 10:00:00 web-01 app: line1\nline2\nline3"
	e := parseSyslog(raw, "10.0.0.1")
	if !strings.Contains(e.Message, "line1") {
		t.Fatalf("message missing line1: %q", e.Message)
	}
}

func TestFacilityNames(t *testing.T) {
	// pri=0 -> kern (fac=0)
	e := parseSyslog(`<0>test`, "10.0.0.1")
	if e.Facility != 0 {
		t.Fatalf("facility: got %d", e.Facility)
	}
}

func TestJSONDetect(t *testing.T) {
	e := logEntry{Message: `{"foo":"bar"}`}
	detectJSON(&e)
	if e.Structured == nil {
		t.Fatal("detect_json failed")
	}
}

func TestParseReturnsEntry(t *testing.T) {
	e := parseSyslog(`<14>Jul 31 10:00:00 web-01 test: hello`, "10.0.0.1")
	if e.Message == "" {
		t.Fatal("empty message")
	}
	if e.Raw == "" {
		t.Fatal("empty raw")
	}
}

func TestParseNeverPanics(t *testing.T) {
	inputs := []string{
		"", "<", ">", "<>", "<14>", "<999>", "\x00\x01\x02",
		string([]byte{0xff, 0xfe}), // invalid UTF-8
	}
	for _, in := range inputs {
		_ = parseSyslog(in, "10.0.0.1")
	}
}

func TestParseSyslogBOM(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00+00:00 web-01 nginx 1 - [meta \ufeffkey="val"] msg`, "10.0.0.1")
	if e.Message != "msg" {
		t.Fatalf("BOM in SD value: got %q", e.Message)
	}
}

func TestParseSyslogTimestampZ(t *testing.T) {
	e := parseSyslog(`<14>1 2025-07-31T10:00:00Z web-01 nginx 1 - - z timestamp`, "10.0.0.1")
	if e.Ts == nil {
		t.Fatal("timestamp nil")
	}
	if !strings.HasSuffix(*e.Ts, "+00:00") {
		t.Fatalf("Z not normalized: got %q", *e.Ts)
	}
}

// ═══════════════════════════════════════════════════════════════════
// BROADCASTER TESTS
// ═══════════════════════════════════════════════════════════════════

func TestBroadcasterSubscribeUnsubscribe(t *testing.T) {
	b := NewBroadcaster()
	ch := b.Subscribe()
	if ch == nil {
		t.Fatal("subscribe returned nil")
	}
	b.Unsubscribe(ch)
}

func TestBroadcasterPublishSingle(t *testing.T) {
	b := NewBroadcaster()
	ch := b.Subscribe()
	defer b.Unsubscribe(ch)
	b.Publish("log", "test")
	msg := <-ch
	if msg.Kind != "log" || msg.Data != "test" {
		t.Fatalf("unexpected: %+v", msg)
	}
}

func TestBroadcasterPublishBatch(t *testing.T) {
	b := NewBroadcaster()
	ch := b.Subscribe()
	defer b.Unsubscribe(ch)
	entries := []logEntry{{Message: "a"}, {Message: "b"}}
	b.PublishBatch("log", entries)
	msg := <-ch
	if msg.Kind != "log" {
		t.Fatalf("kind: %q", msg.Kind)
	}
}

func TestBroadcasterFullQueueNoCrash(t *testing.T) {
	b := NewBroadcaster()
	ch := b.Subscribe()
	defer b.Unsubscribe(ch)
	// fill the channel
	for i := 0; i < 2000; i++ {
		b.Publish("log", "fill")
	}
	// should not panic
	b.Publish("log", "overflow")
}

func TestBroadcasterMultipleSubscribers(t *testing.T) {
	b := NewBroadcaster()
	ch1 := b.Subscribe()
	ch2 := b.Subscribe()
	defer b.Unsubscribe(ch1)
	defer b.Unsubscribe(ch2)
	b.Publish("log", "test")
	m1 := <-ch1
	m2 := <-ch2
	if m1.Data != "test" || m2.Data != "test" {
		t.Fatal("not all subscribers received")
	}
}

func TestBroadcasterEmptyPublish(t *testing.T) {
	b := NewBroadcaster()
	// should not panic with no subscribers
	b.Publish("log", "test")
	b.PublishBatch("log", nil)
}

func TestBroadcasterHasSubscribers(t *testing.T) {
	b := NewBroadcaster()
	if b.HasSubscribers() {
		t.Fatal("should have no subscribers")
	}
	ch := b.Subscribe()
	if !b.HasSubscribers() {
		t.Fatal("should have subscribers")
	}
	b.Unsubscribe(ch)
	if b.HasSubscribers() {
		t.Fatal("should have no subscribers after unsub")
	}
}

// ═══════════════════════════════════════════════════════════════════
// TCP FRAMING TESTS
// ═══════════════════════════════════════════════════════════════════

func TestExtractFrameNewline(t *testing.T) {
	frame, consumed := extractFrame([]byte("hello\n"))
	if string(frame) != "hello" || consumed != 6 {
		t.Fatalf("got frame=%q consumed=%d", frame, consumed)
	}
}

func TestExtractFrameNewlineMultiple(t *testing.T) {
	frame, consumed := extractFrame([]byte("line1\nline2\n"))
	if string(frame) != "line1" || consumed != 6 {
		t.Fatalf("got frame=%q consumed=%d", frame, consumed)
	}
}

func TestExtractFrameNewlineEmpty(t *testing.T) {
	frame, consumed := extractFrame([]byte("\n"))
	if frame == nil || consumed != 1 {
		t.Fatalf("empty newline: got frame=%v consumed=%d", frame, consumed)
	}
	if len(frame) != 0 {
		t.Fatalf("empty frame: got %q", frame)
	}
}

func TestExtractFrameNoNewline(t *testing.T) {
	frame, consumed := extractFrame([]byte("incomplete"))
	if frame != nil || consumed != 0 {
		t.Fatalf("no newline: got frame=%v consumed=%d", frame, consumed)
	}
}

func TestExtractFrameEmpty(t *testing.T) {
	frame, consumed := extractFrame([]byte{})
	if frame != nil || consumed != 0 {
		t.Fatalf("empty: got frame=%v consumed=%d", frame, consumed)
	}
}

func TestExtractFrameOctetCounting(t *testing.T) {
	frame, consumed := extractFrame([]byte("5 hello"))
	if string(frame) != "hello" || consumed != 7 {
		t.Fatalf("octet: got frame=%q consumed=%d", frame, consumed)
	}
}

func TestExtractFrameOctetCountingLarge(t *testing.T) {
	msg := strings.Repeat("x", 1000)
	input := []byte("1000 " + msg)
	frame, consumed := extractFrame(input)
	if string(frame) != msg || consumed != len(input) {
		t.Fatalf("large octet: got consumed=%d want=%d", consumed, len(input))
	}
}

func TestExtractFrameOctetCountingPartial(t *testing.T) {
	frame, consumed := extractFrame([]byte("5 hel"))
	if frame != nil || consumed != 0 {
		t.Fatalf("partial: got frame=%v consumed=%d", frame, consumed)
	}
}

func TestExtractFrameOctetCountingMax(t *testing.T) {
	msg := strings.Repeat("y", MAX_MSG)
	input := []byte(strconv.Itoa(MAX_MSG) + " " + msg)
	frame, consumed := extractFrame(input)
	if len(frame) != MAX_MSG || consumed != len(input) {
		t.Fatalf("max: got len=%d consumed=%d", len(frame), consumed)
	}
}

func TestExtractFrameOctetCountingOversized(t *testing.T) {
	input := []byte(fmt.Sprintf("%d oversized", MAX_MSG+1))
	frame, _ := extractFrame(input)
	if frame != nil {
		t.Fatal("oversized should return nil")
	}
}

func TestExtractFrameOctetCountingTrailing(t *testing.T) {
	frame, consumed := extractFrame([]byte("5 hello extra"))
	if string(frame) != "hello" || consumed != 7 {
		t.Fatalf("trailing: got frame=%q consumed=%d", frame, consumed)
	}
}

func TestExtractFrameNonDigitStart(t *testing.T) {
	frame, consumed := extractFrame([]byte("abc\n"))
	if string(frame) != "abc" || consumed != 4 {
		t.Fatalf("non-digit: got frame=%q consumed=%d", frame, consumed)
	}
}

// ═══════════════════════════════════════════════════════════════════
// FORWARDER TESTS
// ═══════════════════════════════════════════════════════════════════

func TestForwarderInit(t *testing.T) {
	f := NewForwarder(nil)
	if f == nil {
		t.Fatal("NewForwarder returned nil")
	}
	if f.minSeverity != 7 {
		t.Fatalf("default minSeverity: got %d", f.minSeverity)
	}
}

func TestForwarderConfigure(t *testing.T) {
	f := NewForwarder(nil)
	f.Configure(true, "10.0.0.1", 514, "udp", 5)
	if !f.enabled {
		t.Fatal("should be enabled")
	}
	if f.host != "10.0.0.1" {
		t.Fatalf("host: got %q", f.host)
	}
	if f.port != 514 {
		t.Fatalf("port: got %d", f.port)
	}
	if f.proto != "udp" {
		t.Fatalf("proto: got %q", f.proto)
	}
	if f.minSeverity != 5 {
		t.Fatalf("minSeverity: got %d", f.minSeverity)
	}
}

func TestForwarderInvalidProto(t *testing.T) {
	f := NewForwarder(nil)
	f.Configure(true, "10.0.0.1", 514, "invalid", 7)
	if f.proto != "" {
		t.Fatalf("proto should stay empty for invalid, got %q", f.proto)
	}
}

func TestForwarderNoHostDisabled(t *testing.T) {
	f := NewForwarder(nil)
	f.Configure(true, "", 514, "udp", 7)
	if f.enabled {
		t.Fatal("should be disabled when no host")
	}
}

func TestForwarderDisable(t *testing.T) {
	f := NewForwarder(nil)
	f.Configure(true, "10.0.0.1", 514, "udp", 7)
	f.Configure(false, "10.0.0.1", 514, "udp", 7)
	if f.enabled {
		t.Fatal("should be disabled")
	}
}

func TestForwarderStats(t *testing.T) {
	f := NewForwarder(nil)
	stats := f.Stats()
	if stats["enabled"] != false {
		t.Fatal("stats should show disabled")
	}
	if stats["sent"] != int64(0) {
		t.Fatal("sent should be 0")
	}
	if stats["dropped"] != int64(0) {
		t.Fatal("dropped should be 0")
	}
}

func TestForwarderFeedDisabled(t *testing.T) {
	f := NewForwarder(nil)
	f.Configure(false, "10.0.0.1", 514, "udp", 7)
	f.Feed(&logEntry{Severity: 0, Raw: "test"})
	if f.dropped != 0 {
		t.Fatal("disabled forwarder should not count drops")
	}
}

func TestForwarderFeedAboveThreshold(t *testing.T) {
	// built directly (no run() consumer) so the len() assertions are deterministic
	f := &Forwarder{queue: make(chan []byte, 10000)}
	f.Configure(true, "10.0.0.1", 514, "udp", 5)
	f.Feed(&logEntry{Severity: 6, Raw: "test"})
	// severity 6 > threshold 5, should be dropped (not queued)
	if len(f.queue) != 0 {
		t.Fatal("should not queue above threshold")
	}
}

func TestForwarderFeedBelowThreshold(t *testing.T) {
	// built directly (no run() consumer) — a live consumer would race len()
	f := &Forwarder{queue: make(chan []byte, 10000)}
	f.Configure(true, "10.0.0.1", 514, "udp", 7)
	f.Feed(&logEntry{Severity: 3, Raw: "test"})
	if len(f.queue) != 1 {
		t.Fatal("should queue below threshold")
	}
}

// ═══════════════════════════════════════════════════════════════════
// IP ALLOWLIST TESTS
// ═══════════════════════════════════════════════════════════════════

func TestIPAllowedNoRules(t *testing.T) {
	db := &Database{}
	if !db.ipAllowed("10.0.0.1") {
		t.Fatal("should allow when no rules")
	}
}

func TestIPAllowedMatchingCIDR(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/24")
	db := &Database{allowNetworks: []net.IPNet{*ipNet}}
	if !db.ipAllowed("10.0.0.1") {
		t.Fatal("should allow matching CIDR")
	}
}

func TestIPAllowedNonMatchingCIDR(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/24")
	db := &Database{allowNetworks: []net.IPNet{*ipNet}}
	if db.ipAllowed("192.168.1.1") {
		t.Fatal("should reject non-matching CIDR")
	}
	if atomic.LoadInt64(&db.rejected) != 1 {
		t.Fatal("rejected counter should be 1")
	}
}

func TestIPAllowedInvalidIP(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/24")
	db := &Database{allowNetworks: []net.IPNet{*ipNet}}
	if !db.ipAllowed("not-an-ip") {
		t.Fatal("invalid IP should be allowed (fail-open)")
	}
}

// ═══════════════════════════════════════════════════════════════════
// UTILITY FUNCTION TESTS
// ═══════════════════════════════════════════════════════════════════

func TestTruncateShort(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Fatalf("got %q", got)
	}
}

func TestTruncateLong(t *testing.T) {
	got := truncate("hello world", 5)
	if got != "hello" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeTabNewline(t *testing.T) {
	got := sanitizeTabNewline("a\tb\nc")
	if got != "a b\\nc" {
		t.Fatalf("got %q", got)
	}
}

func TestStrPtrValNil(t *testing.T) {
	if strPtrVal(nil) != nil {
		t.Fatal("nil should return nil")
	}
}

func TestStrPtrValEmpty(t *testing.T) {
	s := ""
	if strPtrVal(&s) != nil {
		t.Fatal("empty should return nil")
	}
}

func TestStrPtrValContent(t *testing.T) {
	s := "hello"
	v := strPtrVal(&s)
	if v != "hello" {
		t.Fatalf("got %v", v)
	}
}

func TestRuleMatchesBasic(t *testing.T) {
	r := rule{MaxSeverity: 7, Pattern: "error"}
	e := &logEntry{Severity: 3, Message: "something error occurred"}
	if !ruleMatches(r, e) {
		t.Fatal("should match")
	}
}

func TestRuleMatchesSeverity(t *testing.T) {
	r := rule{MaxSeverity: 3}
	e := &logEntry{Severity: 5}
	if ruleMatches(r, e) {
		t.Fatal("should not match severity > max")
	}
}

func TestRuleMatchesHost(t *testing.T) {
	r := rule{MaxSeverity: 7, Host: "web-01"}
	e := &logEntry{Severity: 3, Host: "web-02"}
	if ruleMatches(r, e) {
		t.Fatal("should not match different host")
	}
}

func TestRuleMatchesHostCase(t *testing.T) {
	r := rule{MaxSeverity: 7, Host: "Web-01"}
	e := &logEntry{Severity: 3, Host: "web-01"}
	if !ruleMatches(r, e) {
		t.Fatal("should match case-insensitive host")
	}
}

func TestRuleMatchesApp(t *testing.T) {
	r := rule{MaxSeverity: 7, App: "nginx"}
	e := &logEntry{Severity: 3, App: "apache"}
	if ruleMatches(r, e) {
		t.Fatal("should not match different app")
	}
}

func TestRuleMatchesPatternPlain(t *testing.T) {
	r := rule{MaxSeverity: 7, Pattern: "error"}
	e := &logEntry{Severity: 3, Message: "An error occurred"}
	if !ruleMatches(r, e) {
		t.Fatal("should match plain pattern (case-insensitive)")
	}
}

func TestRuleMatchesPatternRegex(t *testing.T) {
	rx := regexp.MustCompile(`(?i)fail\d+`)
	r := rule{MaxSeverity: 7, Pattern: "fail\\d+", compiledRe: rx}
	e := &logEntry{Severity: 3, Message: "operation fail42 completed"}
	if !ruleMatches(r, e) {
		t.Fatal("should match regex pattern")
	}
}

func TestRuleMatchesNoPattern(t *testing.T) {
	r := rule{MaxSeverity: 7}
	e := &logEntry{Severity: 3}
	if !ruleMatches(r, e) {
		t.Fatal("should match when no pattern")
	}
}

func TestEnvInt(t *testing.T) {
	t.Setenv("TEST_ENV_INT_42", "42")
	if envInt("TEST_ENV_INT_42", 0) != 42 {
		t.Fatal("envInt failed")
	}
	if envInt("NONEXISTENT", 99) != 99 {
		t.Fatal("envInt default failed")
	}
}

func TestParse3164Ts(t *testing.T) {
	ts := parse3164Ts("Jul 31 10:00:00")
	if ts == "" || !strings.HasPrefix(ts, "20") {
		t.Fatalf("parse3164Ts: got %q", ts)
	}
}

func TestGzipBytesRoundtrip(t *testing.T) {
	original := []byte("hello gzip world")
	compressed, err := gzipBytes(original)
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	decompressed, err := gunzipBytes(compressed)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	if string(decompressed) != string(original) {
		t.Fatalf("roundtrip failed: got %q", decompressed)
	}
}

func TestMathFloor(t *testing.T) {
	bucket := math.Floor(1234567890.7/60) * 60
	if bucket != 1234567860 {
		t.Fatalf("floor bucket: got %f", bucket)
	}
}

// ═══════════════════════════════════════════════════════════════════
// CONCURRENT SAFETY TESTS
// ═══════════════════════════════════════════════════════════════════

func TestConcurrentParse(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				_ = parseSyslog(`<14>Jul 31 10:00:00 web-01 sshd[1234]: test message concurrent`, "10.0.0.1")
			}
		}()
	}
	wg.Wait()
}

func TestConcurrentBroadcaster(t *testing.T) {
	b := NewBroadcaster()
	subs := make([]chan bcastMsg, 4)
	for i := range subs {
		subs[i] = b.Subscribe()
	}
	defer func() {
		for _, ch := range subs {
			b.Unsubscribe(ch)
		}
	}()

	var wg sync.WaitGroup
	// publishers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				b.Publish("log", "test")
			}
		}()
	}
	// subscribers
	for _, ch := range subs {
		wg.Add(1)
		go func(ch chan bcastMsg) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				<-ch
			}
		}(ch)
	}
	wg.Wait()
}

// ═══════════════════════════════════════════════════════════════════
// FALLBACK PARSER TESTS
// ═══════════════════════════════════════════════════════════════════

func TestIsoBareTimestamp(t *testing.T) {
	e := parseSyslog(`2026-07-31T08:09:37Z ADC2-N502 SSLVPN 0-PPE-5 - - default Message 24104142 0`, "10.0.3.14")
	if e.Host != "ADC2-N502" {
		t.Fatalf("host: got %q, want ADC2-N502", e.Host)
	}
	if e.App != "SSLVPN" {
		t.Fatalf("app: got %q, want SSLVPN", e.App)
	}
	if e.Ts == nil {
		t.Fatal("ts: got nil")
	}
	if !strings.Contains(*e.Ts, "2026-07-31") {
		t.Fatalf("ts: got %q", *e.Ts)
	}
	if e.Message != "0-PPE-5 - - default Message 24104142 0" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestIsoBareTimestampWithOffset(t *testing.T) {
	e := parseSyslog(`2026-07-31T10:00:00+02:00 myhost myapp 1234 - - some message`, "10.0.0.1")
	if e.Host != "myhost" {
		t.Fatalf("host: got %q", e.Host)
	}
	if e.App != "myapp" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Ts == nil {
		t.Fatal("ts: got nil")
	}
}

func TestBsdParenthesizedHost(t *testing.T) {
	e := parseSyslog(`Jul 31 10:08:46 (CP-SPL-05 xpand[22297]): APPLIANCECONFIGURATION-CDX: started`, "10.0.3.5")
	if e.Host != "CP-SPL-05" {
		t.Fatalf("host: got %q, want CP-SPL-05", e.Host)
	}
	if e.App != "xpand" {
		t.Fatalf("app: got %q, want xpand", e.App)
	}
	if e.Procid != "22297" {
		t.Fatalf("procid: got %q, want 22297", e.Procid)
	}
	if e.Ts == nil {
		t.Fatal("ts: got nil")
	}
	if !strings.Contains(e.Message, "APPLIANCECONFIGURATION-CDX") {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestBsdParenthesizedHostNoPid(t *testing.T) {
	e := parseSyslog(`Jul 31 10:08:46 (host1 myapp): some message here`, "10.0.0.1")
	if e.Host != "host1" {
		t.Fatalf("host: got %q, want host1", e.Host)
	}
	if e.App != "myapp" {
		t.Fatalf("app: got %q, want myapp", e.App)
	}
}

func TestIsoBareNoTagFallback(t *testing.T) {
	e := parseSyslog(`2026-07-31T08:09:37Z server1 just some random text`, "10.0.0.1")
	if e.Host != "server1" {
		t.Fatalf("host: got %q, want server1", e.Host)
	}
	if e.App != "just" {
		t.Fatalf("app: got %q, want just", e.App)
	}
	if e.Message != "some random text" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestLastResortTagExtraction(t *testing.T) {
	e := parseSyslog(`some garbage before sshd[1234]: actual message`, "10.0.0.1")
	if e.App != "sshd" {
		t.Fatalf("app: got %q, want sshd", e.App)
	}
	if e.Procid != "1234" {
		t.Fatalf("procid: got %q, want 1234", e.Procid)
	}
}

func TestLastResortTagNoPid(t *testing.T) {
	e := parseSyslog(`xyzzy nginx: 404 not found`, "10.0.0.1")
	if e.App != "nginx" {
		t.Fatalf("app: got %q, want nginx", e.App)
	}
	if e.Message != "404 not found" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestPriOnlyThenTagFallback(t *testing.T) {
	e := parseSyslog(`<14>sshd[5678]: accepted password`, "10.0.0.1")
	if e.Facility != 1 || e.Severity != 6 {
		t.Fatalf("pri: got fac=%d sev=%d", e.Facility, e.Severity)
	}
	if e.App != "sshd" {
		t.Fatalf("app: got %q, want sshd", e.App)
	}
	if e.Procid != "5678" {
		t.Fatalf("procid: got %q, want 5678", e.Procid)
	}
}

func TestIsoBareTagWithPid(t *testing.T) {
	e := parseSyslog(`2025-01-15T12:00:00Z webserver nginx[9999]: GET /index.html 200`, "10.0.0.1")
	if e.Host != "webserver" {
		t.Fatalf("host: got %q", e.Host)
	}
	if e.App != "nginx" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Procid != "9999" {
		t.Fatalf("procid: got %q", e.Procid)
	}
	if e.Message != "GET /index.html 200" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestPlainMessageNoParsing(t *testing.T) {
	e := parseSyslog(`just a plain message with no structure`, "10.0.0.1")
	if e.Host != "10.0.0.1" {
		t.Fatalf("host: got %q, want srcIP", e.Host)
	}
	if e.App != "" {
		t.Fatalf("app: got %q, want empty", e.App)
	}
	if e.Message != "just a plain message with no structure" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestRFC5424NoPRI(t *testing.T) {
	raw := `1 2026-07-31T11:34:57Z ADC2-N502 SSLVPN 0-PPE-1 - - default Message 22792731 0 : "test data"`
	e := parseSyslog(raw, "10.0.3.14")
	if e.Host != "ADC2-N502" {
		t.Fatalf("host: got %q, want ADC2-N502", e.Host)
	}
	if e.App != "SSLVPN" {
		t.Fatalf("app: got %q, want SSLVPN", e.App)
	}
	if e.Procid != "0-PPE-1" {
		t.Fatalf("procid: got %q, want 0-PPE-1", e.Procid)
	}
	if e.Msgid != "-" {
		t.Fatalf("msgid: got %q, want -", e.Msgid)
	}
	if e.Message != `default Message 22792731 0 : "test data"` {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestRFC5424NoPRIDashSD(t *testing.T) {
	raw := `1 2026-07-31T11:34:57Z ADC2-N502 SSLVPN 0-PPE-1 - [exampleSDID@32473] testmsg`
	e := parseSyslog(raw, "10.0.3.14")
	if e.Host != "ADC2-N502" {
		t.Fatalf("host: got %q", e.Host)
	}
	if e.App != "SSLVPN" {
		t.Fatalf("app: got %q", e.App)
	}
	if e.Procid != "0-PPE-1" {
		t.Fatalf("procid: got %q", e.Procid)
	}
	if e.Structured == nil {
		t.Fatal("structured data should not be nil")
	}
	if e.Message != "testmsg" {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestLiteralNewlineConversion(t *testing.T) {
	raw := `some message with\nactual newlines\n`
	e := parseSyslog(raw, "10.0.0.1")
	// Parser preserves literal \n; frontend markup() converts for display
	if e.Message != `some message with\nactual newlines\n` {
		t.Fatalf("message: got %q, want literal \\n preserved", e.Message)
	}
}

func TestLiteralNewlinePreservedInBSD(t *testing.T) {
	raw := `<13>Jul 31 12:00:01 web1 nginx: line1\nline2`
	e := parseSyslog(raw, "10.0.0.1")
	if e.App != "nginx" {
		t.Fatalf("app: got %q", e.App)
	}
	// Literal \n preserved in parser; frontend converts for display
	if e.Message != `line1\nline2` {
		t.Fatalf("message: got %q, want literal \\n preserved", e.Message)
	}
}

// ═══════════════════════════════════════════════════════════════════
// NEW FORMAT PARSER TESTS
// ═══════════════════════════════════════════════════════════════════

func TestCiscoColonPriBasic(t *testing.T) {
	raw := `<189>:Dec 15 10:30:45: %LINEPROTO-5-UPDOWN: Line protocol on Interface FastEthernet0/1, changed state to down`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Facility != 23 || e.Severity != 5 {
		t.Fatalf("pri: got fac=%d sev=%d, want 23/5", e.Facility, e.Severity)
	}
	if e.Ts == nil {
		t.Fatal("ts should not be nil")
	}
	if !strings.Contains(*e.Ts, "12-15") && !strings.Contains(*e.Ts, "1215") {
		t.Fatalf("ts: got %q, expected Dec 15", *e.Ts)
	}
	if e.App != "LINEPROTO-5" && e.App != "LINEPROTO-5-UPDOWN" {
		t.Fatalf("app: got %q", e.App)
	}
	if !strings.Contains(e.Message, "Line protocol") {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestCiscoColonPriWithHost(t *testing.T) {
	raw := `<134>:Dec 15 10:30:45 ROUTER: %SYSLOG-5-CONFIG_I: Configured from console by admin`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Host != "ROUTER" {
		t.Fatalf("host: got %q, want ROUTER", e.Host)
	}
	if e.App != "SYSLOG-5" && e.App != "SYSLOG-5-CONFIG_I" {
		t.Fatalf("app: got %q", e.App)
	}
}

func TestCiscoStarTsBasic(t *testing.T) {
	raw := `*Dec 15 10:30:45.123: %SYSLOG-5-CONFIG_I: Configured from console by admin`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Ts == nil {
		t.Fatal("ts should not be nil")
	}
	if e.App != "SYSLOG-5" && e.App != "SYSLOG-5-CONFIG_I" {
		t.Fatalf("app: got %q", e.App)
	}
	if !strings.Contains(e.Message, "Configured from console") {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestCiscoStarTsNoFacility(t *testing.T) {
	raw := `*Jan  5 12:34:56: something happened`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Ts == nil {
		t.Fatal("ts should not be nil")
	}
	if !strings.Contains(e.Message, "something happened") {
		t.Fatalf("message: got %q", e.Message)
	}
}

func TestIsoBareNoColonOffset(t *testing.T) {
	raw := `2025-03-16T17:48:26+0200 hostname nginx: request started`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Host != "hostname" {
		t.Fatalf("host: got %q, want hostname", e.Host)
	}
	if e.App != "nginx" {
		t.Fatalf("app: got %q, want nginx", e.App)
	}
	if e.Ts == nil {
		t.Fatal("ts should not be nil")
	}
	if !strings.Contains(*e.Ts, "2025-03-16") {
		t.Fatalf("ts: got %q", *e.Ts)
	}
}

func TestIsoBareNoColonOffsetWithPid(t *testing.T) {
	raw := `2025-03-16T17:48:26+0200 host sshd[1234]: Accepted publickey`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Host != "host" {
		t.Fatalf("host: got %q, want host", e.Host)
	}
	if e.App != "sshd" {
		t.Fatalf("app: got %q, want sshd", e.App)
	}
	if e.Procid != "1234" {
		t.Fatalf("procid: got %q, want 1234", e.Procid)
	}
}

func TestFortinetKeyValue(t *testing.T) {
	raw := `<134>date=2025-01-05 time=12:34:56 devname=FGT50E logid=0100020010 type=event subtype=system`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Facility != 16 || e.Severity != 6 {
		t.Fatalf("pri: got fac=%d sev=%d, want 16/6", e.Facility, e.Severity)
	}
	if e.Host != "FGT50E" {
		t.Fatalf("host: got %q, want FGT50E", e.Host)
	}
	if e.App != "event" {
		t.Fatalf("app: got %q, want event", e.App)
	}
	if e.Ts == nil {
		t.Fatal("ts should not be nil")
	}
	if !strings.Contains(*e.Ts, "2025-01-05") {
		t.Fatalf("ts: got %q", *e.Ts)
	}
	if e.Structured == nil {
		t.Fatal("structured should not be nil")
	}
	if e.Structured["subtype"] != "system" {
		t.Fatalf("structured subtype: got %v", e.Structured["subtype"])
	}
}

func TestFortinetKeyValueNoPri(t *testing.T) {
	raw := `date=2025-06-20 time=08:00:00 devname=FG100 logid=999 type=traffic action=accept`
	e := parseSyslog(raw, "10.0.0.1")
	if e.Host != "FG100" {
		t.Fatalf("host: got %q, want FG100", e.Host)
	}
	if e.Structured == nil {
		t.Fatal("structured should not be nil")
	}
	if e.Structured["action"] != "accept" {
		t.Fatalf("structured action: got %v", e.Structured["action"])
	}
}

func TestExtractFrameNUL(t *testing.T) {
	frame, consumed := extractFrame([]byte("hello\x00world\x00"))
	if string(frame) != "hello" || consumed != 6 {
		t.Fatalf("got frame=%q consumed=%d", frame, consumed)
	}
	frame2, consumed2 := extractFrame([]byte("hello\x00world\x00")[6:])
	if string(frame2) != "world" || consumed2 != 6 {
		t.Fatalf("got frame2=%q consumed2=%d", frame2, consumed2)
	}
}

func TestExtractFrameNULSingle(t *testing.T) {
	frame, consumed := extractFrame([]byte("msg\x00"))
	if string(frame) != "msg" || consumed != 4 {
		t.Fatalf("got frame=%q consumed=%d", frame, consumed)
	}
}

func TestExtractFrameNULOnly(t *testing.T) {
	frame, consumed := extractFrame([]byte("\x00"))
	if frame == nil || consumed != 1 {
		t.Fatalf("got frame=%v consumed=%d", frame, consumed)
	}
	if len(frame) != 0 {
		t.Fatalf("expected empty frame, got %q", frame)
	}
}

func TestExtractFrameNULIncomplete(t *testing.T) {
	frame, consumed := extractFrame([]byte("no terminus"))
	if frame != nil || consumed != 0 {
		t.Fatalf("no NUL: got frame=%v consumed=%d", frame, consumed)
	}
}

func TestParseKeyValue(t *testing.T) {
	kv := parseKeyValue(`date=2025-01-05 time=12:34:56 msg="hello world" flag=true`)
	if kv["date"] != "2025-01-05" {
		t.Fatalf("date: got %q", kv["date"])
	}
	if kv["time"] != "12:34:56" {
		t.Fatalf("time: got %q", kv["time"])
	}
	if kv["msg"] != "hello world" {
		t.Fatalf("msg: got %q", kv["msg"])
	}
	if kv["flag"] != "true" {
		t.Fatalf("flag: got %q", kv["flag"])
	}
}

func TestEmbeddedNewlineRFC5424NoPRI(t *testing.T) {
	// Check Point SSLVPN messages embed literal newlines in the payload
	raw := "1 2026-07-31T12:23:48Z ADC2-NS02 SSLVPN 0-PPE-3 - - default Message 24660774 0 :  \"\n clnt npcb is 110cc0800, srvr is 110d594c0\""
	e := parseSyslog(raw, "172.25.0.1")
	if e.Host != "ADC2-NS02" {
		t.Fatalf("host: got %q, want ADC2-NS02", e.Host)
	}
	if e.App != "SSLVPN" {
		t.Fatalf("app: got %q, want SSLVPN", e.App)
	}
	if e.Procid != "0-PPE-3" {
		t.Fatalf("procid: got %q, want 0-PPE-3", e.Procid)
	}
}

func TestEmbeddedNewlineRFC5424WithPRI(t *testing.T) {
	// Similar pattern but with PRI prefix
	raw := "<13>1 2026-07-31T12:23:48Z ADC2-NS02 SSLVPN 0-PPE-3 - - default Message 24660774 0 :  \"\n clnt npcb is 110cc0800\""
	e := parseSyslog(raw, "172.25.0.1")
	if e.Host != "ADC2-NS02" {
		t.Fatalf("host: got %q, want ADC2-NS02", e.Host)
	}
	if e.App != "SSLVPN" {
		t.Fatalf("app: got %q, want SSLVPN", e.App)
	}
}

// ═══════════════════════════════════════════════════════════════════
// HTTP HANDLER TESTS — backed by a throwaway logstorage + meta store

func testDB(t *testing.T) *Database {
	t.Helper()
	b := NewBroadcaster()
	db, err := NewDatabase(config{DataDir: t.TempDir(), RetentionDays: 90}, b)
	if err != nil {
		t.Fatalf("testDB: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	db.writerLoop(ctx)
	t.Cleanup(func() {
		cancel()
		db.Close()
	})
	return db
}

func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	return httptest.NewServer(api)
}

func TestHTTPHealth(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	req := httptest.NewRequest("GET", "/api/health", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("health: got %d", w.Code)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("health: json: %v", err)
	}
	if m["version"] != "test" {
		t.Fatalf("health version: got %v", m["version"])
	}
	if !m["ok"].(bool) {
		t.Fatal("health ok: expected true")
	}
}

func TestHTTPHealthNoAuth(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	req := httptest.NewRequest("GET", "/api/health", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("health no-auth: got %d", w.Code)
	}
}

// TestStreamSurvivesWriteTimeout guards the per-route WriteTimeout
// exemption: the SSE stream must keep delivering events after the
// server-wide WriteTimeout has elapsed (net/http sets that deadline
// once at request start and would otherwise sever the connection).
func TestStreamSurvivesWriteTimeout(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	srv := &http.Server{Handler: api, WriteTimeout: 300 * time.Millisecond}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })

	resp, err := http.Get("http://" + ln.Addr().String() + "/api/stream")
	if err != nil {
		t.Fatalf("sse get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("sse: got %d", resp.StatusCode)
	}
	br := bufio.NewReader(resp.Body)

	// let the server's per-request write deadline pass, then publish
	time.Sleep(600 * time.Millisecond)
	db.broadcaster.Publish("logs", map[string]string{"probe": "after-timeout"})

	lines := make(chan string)
	errc := make(chan error, 1)
	go func() {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				errc <- err
				return
			}
			lines <- line
		}
	}()

	timeout := time.After(3 * time.Second)
	for {
		select {
		case line := <-lines:
			if strings.Contains(line, "after-timeout") {
				return
			}
		case err := <-errc:
			t.Fatalf("sse stream severed by WriteTimeout: %v", err)
		case <-timeout:
			t.Fatal("broadcast event not received within 3s")
		}
	}
}

// TestHealthUnauthenticatedWithPassword: the Docker healthcheck sends no
// credentials, so /api/health must stay open even with UI_PASSWORD set.
func TestHealthUnauthenticatedWithPassword(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", uiUser: "admin", uiPass: "secret", broadcaster: db.broadcaster}
	req := httptest.NewRequest("GET", "/api/health", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("health with password: got %d, want 200", w.Code)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("health json: %v", err)
	}
	for _, k := range []string{"uptime_s", "heap_mb", "goroutines", "queue", "dropped"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("health missing runtime field %q", k)
		}
	}
	// everything else still requires auth
	req = httptest.NewRequest("GET", "/api/stats", nil)
	w = httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("stats with password: got %d, want 401", w.Code)
	}
}

func TestHTTPAuthRequired(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", uiUser: "admin", uiPass: "secret", broadcaster: db.broadcaster}
	req := httptest.NewRequest("GET", "/api/stats", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("auth required: got %d, want 401", w.Code)
	}
}

func TestHTTPAuthValid(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", uiUser: "admin", uiPass: "secret", broadcaster: db.broadcaster}
	req := httptest.NewRequest("GET", "/api/stats", nil)
	req.SetBasicAuth("admin", "secret")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("auth valid: got %d", w.Code)
	}
}

func TestHTTP404(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	req := httptest.NewRequest("GET", "/api/nonexistent", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 404 {
		t.Fatalf("404: got %d", w.Code)
	}
}

func TestHTTPStatsEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("stats: got %d", r.StatusCode)
	}
	var s map[string]interface{}
	json.NewDecoder(r.Body).Decode(&s)
	r.Body.Close()
	total, _ := s["total"].(float64)
	if total != 0 {
		t.Fatalf("stats empty: total=%v, want 0", total)
	}
}

func TestHTTPHostsEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/hosts")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("hosts: got %d", r.StatusCode)
	}
	var hosts []interface{}
	json.NewDecoder(r.Body).Decode(&hosts)
	r.Body.Close()
	if len(hosts) != 0 {
		t.Fatalf("hosts empty: got %d", len(hosts))
	}
}

func TestHTTPAppsEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/apps")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("apps: got %d", r.StatusCode)
	}
}

func TestHTTPSettingsGet(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("settings get: got %d", r.StatusCode)
	}
	var cfg map[string]interface{}
	json.NewDecoder(r.Body).Decode(&cfg)
	r.Body.Close()
	if cfg["retention_days"] == nil {
		t.Fatal("settings: missing retention_days")
	}
}

func TestHTTPSettingsPost(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	body := `{"retention_days":30}`
	r, err := http.Post(ts.URL+"/api/settings", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("settings post: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPRulesGetEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("rules get: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPRulesCreateAndDelete(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	body := `{"name":"test-rule","pattern":"error","max_severity":3}`
	r, err := http.Post(ts.URL+"/api/rules", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("rule create: got %d", r.StatusCode)
	}
	r.Body.Close()
	// get rules
	r2, _ := http.Get(ts.URL + "/api/rules")
	var rules []map[string]interface{}
	json.NewDecoder(r2.Body).Decode(&rules)
	r2.Body.Close()
	if len(rules) != 1 {
		t.Fatalf("rules after create: got %d, want 1", len(rules))
	}
	id := int(rules[0]["id"].(float64))
	// delete
	req, _ := http.NewRequest("DELETE", fmt.Sprintf("%s/api/rules/%d", ts.URL, id), nil)
	r3, _ := http.DefaultClient.Do(req)
	if r3.StatusCode != 200 {
		t.Fatalf("rule delete: got %d", r3.StatusCode)
	}
	r3.Body.Close()
}

func TestHTTPViewsGetEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/views")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("views get: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPViewsCreateAndDelete(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	body := `{"name":"test-view","hash":"abc123"}`
	r, err := http.Post(ts.URL+"/api/views", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("view create: got %d", r.StatusCode)
	}
	r.Body.Close()
	// get views
	r2, _ := http.Get(ts.URL + "/api/views")
	var views []map[string]interface{}
	json.NewDecoder(r2.Body).Decode(&views)
	r2.Body.Close()
	if len(views) != 1 {
		t.Fatalf("views after create: got %d, want 1", len(views))
	}
	id := int(views[0]["id"].(float64))
	// delete
	req, _ := http.NewRequest("DELETE", fmt.Sprintf("%s/api/views/%d", ts.URL, id), nil)
	r3, _ := http.DefaultClient.Do(req)
	if r3.StatusCode != 200 {
		t.Fatalf("view delete: got %d", r3.StatusCode)
	}
	r3.Body.Close()
}

func TestHTTPAlertsEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/alerts")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("alerts get: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPAlertsAck(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Post(ts.URL+"/api/alerts/ack", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("alerts ack: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPHistogramEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/histogram")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("histogram: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPPulse(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/pulse")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("pulse: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPEventsEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("events: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPRetentionHostsGetEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/retention/hosts")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("retention hosts: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPRetentionHostsSetAndDelete(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	body := `{"host":"web-01","days":7}`
	r, err := http.Post(ts.URL+"/api/retention/hosts", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("retention host set: got %d", r.StatusCode)
	}
	r.Body.Close()
	// delete
	req, _ := http.NewRequest("DELETE", ts.URL+"/api/retention/hosts?host=web-01", nil)
	r2, _ := http.DefaultClient.Do(req)
	if r2.StatusCode != 200 {
		t.Fatalf("retention host delete: got %d", r2.StatusCode)
	}
	r2.Body.Close()
}

func TestHTTPRetentionSevsGetEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/retention/severities")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("retention sevs: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPRetentionSevsSetAndDelete(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	body := `{"severity":3,"days":14}`
	r, err := http.Post(ts.URL+"/api/retention/severities", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("retention sev set: got %d", r.StatusCode)
	}
	r.Body.Close()
	// delete
	req, _ := http.NewRequest("DELETE", ts.URL+"/api/retention/severities?severity=3", nil)
	r2, _ := http.DefaultClient.Do(req)
	if r2.StatusCode != 200 {
		t.Fatalf("retention sev delete: got %d", r2.StatusCode)
	}
	r2.Body.Close()
}

func TestHTTPClearLogs(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Post(ts.URL+"/api/logs/clear", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("clear logs: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPDeleteHostLogsNoBody(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Post(ts.URL+"/api/logs/delete", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("delete host logs empty: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPRebuildStats(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Post(ts.URL+"/api/maintenance/rebuild-stats", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("rebuild stats: got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestHTTPExportCSVEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/export?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("export csv: got %d", r.StatusCode)
	}
	if ct := r.Header.Get("Content-Type"); ct != "text/csv" {
		t.Fatalf("content-type: got %q", ct)
	}
	rows, err := csv.NewReader(r.Body).ReadAll()
	if err != nil {
		t.Fatalf("empty export must still be valid csv: %v", err)
	}
	if len(rows) != 1 || len(rows[0]) != 11 || rows[0][0] != "id" {
		t.Fatalf("empty export header: got %v", rows)
	}
}

func TestHTTPExportJSONEmpty(t *testing.T) {
	ts := testServer(t)
	defer ts.Close()
	r, err := http.Get(ts.URL + "/api/export?format=json")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("export json: got %d", r.StatusCode)
	}
	var out []interface{}
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
		t.Fatalf("empty export must be valid json: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("empty export rows: %d", len(out))
	}
}

// ═══════════════════════════════════════════════════════════════════
// EXPORT TESTS (streaming, host extraction, formats)
// ═══════════════════════════════════════════════════════════════════

// seedLogs ingests RFC5424 lines and waits until storage reports them all.
func seedLogs(t *testing.T, db *Database, lines ...string) {
	t.Helper()
	for _, l := range lines {
		db.Ingest([]byte(l), "udp", "10.0.0.1")
	}
	want := int64(len(lines))
	// streamVisible reports how many rows are reachable by queries that
	// project _stream. VictoriaLogs drops such blocks until a freshly
	// registered stream's tags become visible in the indexdb (a few
	// seconds; VictoriaMetrics#6042), so row-count readiness alone is not
	// enough for the export/list queries, which used to run too early and
	// see partially dropped results.
	streamVisible := func() int64 {
		var total int64
		var mu sync.Mutex
		err := db.runQuery(context.Background(), "* | stats by (_stream) count()",
			func(blk *logstorage.DataBlock) {
				c := blk.GetColumnByName("count(*)")
				if c == nil {
					c = blk.GetColumnByName("count()")
				}
				if c == nil {
					return
				}
				var s int64
				for _, v := range c.Values {
					x, _ := strconv.ParseInt(v, 10, 64)
					s += x
				}
				mu.Lock()
				total += s
				mu.Unlock()
			})
		if err != nil {
			return 0
		}
		return total
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if db.countQuery(context.Background(), "*") >= want && streamVisible() >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("seedLogs: only %d of %d rows queryable (stream-visible %d)",
				db.countQuery(context.Background(), "*"), want, streamVisible())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func syslogLine(pri int, ts, host, app, msg string) string {
	return fmt.Sprintf("<%d>1 %s %s %s 123 - - %s", pri, ts, host, app, msg)
}

func exportReq(api *APIServer, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

var csvHeader = []string{"id", "received_at", "ts", "host", "app", "procid",
	"facility", "severity", "proto", "src_ip", "message"}

func TestHTTPExportCSVFilteredByHost(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db,
		syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "first web message"),
		syslogLine(11, "2026-09-27T10:00:01Z", "db-02", "postgres", "db message"),
		syslogLine(13, "2026-09-27T10:00:02Z", "web-01", "sshd", "second web message"),
	)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := exportReq(api, "/api/export?format=csv&host=web-01")
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/csv" {
		t.Fatalf("content-type: %q", ct)
	}
	disp := w.Header().Get("Content-Disposition")
	if !strings.Contains(disp, `filename="loghall_web-01_all.csv"`) {
		t.Fatalf("disposition: %q", disp)
	}
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows: got %d, want 3 (header + 2 host rows)", len(rows))
	}
	if strings.Join(rows[0], ",") != strings.Join(csvHeader, ",") {
		t.Fatalf("header: %v", rows[0])
	}
	gotMsgs := map[string]bool{}
	var prevID int64
	for _, r := range rows[1:] {
		if r[3] != "web-01" {
			t.Fatalf("host leak: %q", r[3])
		}
		id, _ := strconv.ParseInt(r[0], 10, 64)
		if id <= prevID {
			t.Fatalf("ids not ascending: %d after %d", id, prevID)
		}
		prevID = id
		gotMsgs[r[10]] = true
	}
	if !gotMsgs["first web message"] || !gotMsgs["second web message"] || len(gotMsgs) != 2 {
		t.Fatalf("messages: %v", gotMsgs)
	}
}

func TestHTTPExportJSONGlobalOrder(t *testing.T) {
	db := testDB(t)
	const n = 9000 // crosses multiple write batches and sort output blocks
	lines := make([]string, n)
	for i := range lines {
		lines[i] = syslogLine(11, "2026-09-27T10:00:00Z",
			"host"+strconv.Itoa(i%3), "app", "msg "+strconv.Itoa(i))
	}
	seedLogs(t, db, lines...)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := exportReq(api, "/api/export?format=json")
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	var out []logEntry
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("json parse: %v", err)
	}
	if len(out) != n {
		t.Fatalf("rows: got %d, want %d", len(out), n)
	}
	for i := 1; i < len(out); i++ {
		if out[i].ID <= out[i-1].ID {
			t.Fatalf("ids not globally ascending at %d: %d then %d",
				i, out[i-1].ID, out[i].ID)
		}
	}
}

func TestHTTPExportLimit(t *testing.T) {
	db := testDB(t)
	lines := make([]string, 5)
	for i := range lines {
		lines[i] = syslogLine(11, "2026-09-27T10:00:00Z", "lim", "app", "row "+strconv.Itoa(i))
	}
	seedLogs(t, db, lines...)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := exportReq(api, "/api/export?format=csv&limit=2")
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows: got %d, want 3 (header + 2)", len(rows))
	}
	id0, _ := strconv.ParseInt(rows[1][0], 10, 64)
	id1, _ := strconv.ParseInt(rows[2][0], 10, 64)
	if id1 <= id0 {
		t.Fatalf("limit rows not ascending: %d, %d", id0, id1)
	}
}

func TestHTTPExportText(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db,
		syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "hello text export"))
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := exportReq(api, "/api/export?format=txt")
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/plain" {
		t.Fatalf("content-type: %q", ct)
	}
	if disp := w.Header().Get("Content-Disposition"); !strings.Contains(disp, ".log") {
		t.Fatalf("disposition: %q", disp)
	}
	body := w.Body.String()
	if !strings.Contains(body, "web-01") || !strings.Contains(body, "hello text export") {
		t.Fatalf("body: %q", body)
	}
}

func TestHTTPExportFilenameWindow(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := exportReq(api, "/api/export?format=csv&since=1790500000&until=1790503600")
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	want := `loghall_` +
		time.Unix(1790500000, 0).UTC().Format("20060102-1504") + "_" +
		time.Unix(1790503600, 0).UTC().Format("20060102-1504") + ".csv"
	disp := w.Header().Get("Content-Disposition")
	if !strings.Contains(disp, `filename="`+want+`"`) {
		t.Fatalf("disposition: %q, want %q", disp, want)
	}
	// window matches nothing: still a well-formed, header-only csv
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil || len(rows) != 1 {
		t.Fatalf("empty window csv: rows=%d err=%v", len(rows), err)
	}
}

func TestHealthBuildInfo(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/health", nil))
	var m map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("health json: %v", err)
	}
	if m["build"] != BUILD_NUM {
		t.Fatalf("health build: got %v, want %v", m["build"], BUILD_NUM)
	}
	if m["build_date"] != BUILD_DATE {
		t.Fatalf("health build_date: got %v, want %v", m["build_date"], BUILD_DATE)
	}
}

// ═══════════════════════════════════════════════════════════════════
// BACKUP TESTS
// ═══════════════════════════════════════════════════════════════════

func postBackup(api *APIServer) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/maintenance/backup", nil))
	return w
}

func TestBackupRequiresPost(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/maintenance/backup", nil))
	if w.Code != 405 {
		t.Fatalf("backup GET: got %d, want 405", w.Code)
	}
}

// TestBackupRestoreRoundtrip proves a backup taken while ingest is running
// is complete and restorable: restore the backup into a fresh data dir,
// open it as a second database, and check the row count sits between the
// pre-backup seed and the fully drained live database.
func TestBackupRestoreRoundtrip(t *testing.T) {
	db := testDB(t)
	const seeded = 400
	lines := make([]string, 0, seeded)
	for i := 0; i < seeded; i++ {
		lines = append(lines, syslogLine(11,
			fmt.Sprintf("2026-09-27T10:00:%02dZ", i%60), "web-01", "nginx",
			fmt.Sprintf("msg %d", i)))
	}
	seedLogs(t, db, lines...)

	// hammer ingest while the backup runs: intake may pause for the drain
	// but must stay functional
	var during int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				db.Ingest([]byte(syslogLine(11, "2026-09-27T11:00:00Z",
					"live-01", "app", "during")), "udp", "10.0.0.2")
				atomic.AddInt64(&during, 1)
				time.Sleep(time.Millisecond)
			}
		}
	}()

	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := postBackup(api)
	close(stop)
	wg.Wait()
	if w.Code != 200 {
		t.Fatalf("backup: got %d: %s", w.Code, w.Body.String())
	}
	var m map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("backup json: %v", err)
	}
	path, _ := m["path"].(string)
	if path == "" {
		t.Fatal("backup: no path in response")
	}
	if _, err := os.Stat(filepath.Join(path, "backup.json")); err != nil {
		t.Fatalf("manifest missing (backup incomplete?): %v", err)
	}

	// restore: the backup dir is data-dir shaped — copy it to a fresh
	// location and open it as a second, independent database
	restore := t.TempDir()
	if _, _, err := copyTree(path, restore); err != nil {
		t.Fatalf("restore copy: %v", err)
	}
	db2, err := NewDatabase(config{DataDir: restore, RetentionDays: 90}, NewBroadcaster())
	if err != nil {
		t.Fatalf("open restored db: %v", err)
	}
	defer db2.Close()

	ctx := context.Background()
	got := db2.countQuery(ctx, "*")
	if got < seeded {
		t.Fatalf("restored count: got %d, want >= %d", got, seeded)
	}

	// let the live db absorb every during-backup row, then the backup must
	// be a subset of live
	wantLive := seeded + atomic.LoadInt64(&during)
	deadline := time.Now().Add(10 * time.Second)
	var live int64
	for {
		live = db.countQuery(ctx, "*")
		if live >= wantLive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("live did not drain: got %d rows, want %d", live, wantLive)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got > live {
		t.Fatalf("backup has %d rows but live only %d — backup is not a subset", got, live)
	}
}

// TestBackupPrunesOld: only the newest 7 backup dirs are kept.
func TestBackupPrunesOld(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db, syslogLine(11, "2026-09-27T10:00:00Z", "web-01", "nginx", "one"))
	bdir := filepath.Join(db.cfg.DataDir, "backups")
	for i := 1; i <= 9; i++ {
		if err := os.MkdirAll(filepath.Join(bdir, fmt.Sprintf("%010d", i)), 0o755); err != nil {
			t.Fatalf("fake backup %d: %v", i, err)
		}
	}
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := postBackup(api)
	if w.Code != 200 {
		t.Fatalf("backup: got %d: %s", w.Code, w.Body.String())
	}
	des, err := os.ReadDir(bdir)
	if err != nil {
		t.Fatal(err)
	}
	if len(des) != 7 {
		t.Fatalf("backups after prune: got %d, want 7", len(des))
	}
	if _, err := os.Stat(filepath.Join(bdir, "0000000001")); !os.IsNotExist(err) {
		t.Fatal("oldest fake backup was not pruned")
	}
}

// TestLegacyPostgresDirStartup: the production data dir (and the Unraid
// DATA_PATH) may still contain PostgreSQL-era files next to the new
// logstorage/meta.db. Startup must ignore them and keep working.
func TestLegacyPostgresDirStartup(t *testing.T) {
	legacy := filepath.Join("..", "data")
	if fi, err := os.Stat(legacy); err != nil || !fi.IsDir() {
		t.Skip("no legacy data dir next to go/")
	}
	if _, err := os.Stat(filepath.Join(legacy, "PG_VERSION")); err != nil {
		t.Skip("legacy dir has no PostgreSQL files")
	}
	dst := t.TempDir()
	if _, _, err := copyTree(legacy, dst); err != nil {
		t.Fatalf("copy legacy dir: %v", err)
	}
	db, err := NewDatabase(config{DataDir: dst, RetentionDays: 90}, NewBroadcaster())
	if err != nil {
		t.Fatalf("startup on legacy dir: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	db.writerLoop(ctx)
	// ingest + query must work with PG files present
	seedLogs(t, db, syslogLine(11, "2026-09-30T10:00:00Z", "legacy-01", "sshd", "after cutover"))
	if n := db.countQuery(ctx, "*"); n < 1 {
		t.Fatalf("query after legacy-dir startup: got %d rows", n)
	}
	cancel()
	db.Close()
}
