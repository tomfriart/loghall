package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
	syslog "github.com/leodido/go-syslog/v4"
	"github.com/leodido/go-syslog/v4/auto"
	"github.com/leodido/go-syslog/v4/ciscoios"
	"github.com/leodido/go-syslog/v4/rfc3164"
	"github.com/leodido/go-syslog/v4/rfc5424"
)

// VERSION is the release version. BUILD_NUM and BUILD_DATE are stamped at
// build time via -ldflags (see Dockerfile.go):
//
//	-X main.BUILD_NUM=<epoch-seconds> -X main.BUILD_DATE=<RFC3339 UTC>
//
// Untamped dev builds report "dev" with an empty date.
var (
	VERSION    = "4.0.0"
	BUILD_NUM  = "dev"
	BUILD_DATE = ""
	// processStart feeds /api/health uptime for 24/7 monitoring.
	processStart = time.Now()
)

// buildInfo renders "v4.0.0 (build 1790…, 2026-09-27T12:00:00Z)" for the
// banner, startup event, and logs. Short form when unstamped.
func buildInfo() string {
	s := "v" + VERSION + " (build " + BUILD_NUM
	if BUILD_DATE != "" {
		s += ", " + BUILD_DATE
	}
	return s + ")"
}

// ── config ──

type config struct {
	Bind          string
	UDPPort       int
	TCPPort       int
	HTTPPort      int
	DataDir       string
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
		DataDir:       envStr("DATA_DIR", "./data"),
		RetentionDays: envInt("RETENTION_DAYS", 30),
		UIUser:        envStr("UI_USER", "admin"),
		UIPassword:    envStr("UI_PASSWORD", ""),
	}
}

// ── parser ──

var (
	rfc5424Re     = regexp.MustCompile(`^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s?(.*)$`)
	rfc3164Re     = regexp.MustCompile(`^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s?(.*)$`)
	rfc3164BareRe = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s?(.*)$`)
	tagRe         = regexp.MustCompile(`^([\w\.\-/]+)(?:\[(\d+)\])?:\s?(.*)$`)
	tagReParen    = regexp.MustCompile(`^([\w\.\-/]+)(?:\[(\d+)\])?\)?:\s?(.*)$`)
	tagNoColonRe  = regexp.MustCompile(`([\w\.\-/]+)\[(\d+)\]`)
	priRe         = regexp.MustCompile(`^<(\d{1,3})>`)
	tagColonRe    = regexp.MustCompile(`([\w\.\-/]+):\s`)
	isoBareRe     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$`)
	bsdParenRe    = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\(([^)]+)\)\s?(.*)$`)
	// RFC 5424 without <PRI> prefix (relay-stripped): VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP STRUCTURED-DATA [SP MSG]
	rfc5424NoPriRe = regexp.MustCompile(`^(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$`)

	// Cisco IOS: <PRI>:TIMESTAMP ... (colon after PRI, not space)
	ciscoColonPriRe = regexp.MustCompile(`^<(\d{1,3})>:([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}):?\s+(.*)$`)
	// Cisco IOS with * prefix: *Dec 15 10:30:45.123: message
	ciscoStarTsRe = regexp.MustCompile(`^\*([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}(?:\.\d+)?):?\s+(.*)$`)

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

// parseSyslog is the two-stage front-end:
//
// Stage 1 — leodido/go-syslog v4 auto machine: the same strict RFC 3164/5424
// parsing library Telegraf's syslog input is built on. Handles canonical
// <PRI>-prefixed RFC 5424, RFC 3164 and Cisco IOS colon-prefixed messages.
// Stage 2 — parseSyslogFallback: the legacy hand-written chain for every
// vendor format the strict machine rejects (bare BSD, Cisco *-timestamps,
// Fortinet key=value, PRI-only, relay-stripped 5424, last-resort tag hunt).
//
// A message is only accepted from stage 1 when the strict machine parsed it
// AND the mapping produces a structurally valid entry; otherwise stage 2 runs.
var leodidoMachines = sync.Pool{
	New: func() any {
		return auto.NewMachine(
			auto.WithRFC3164Options(
				rfc3164.WithYear(rfc3164.CurrentYear{}),
				rfc3164.WithCiscoIOSComponents(ciscoios.All),
			),
		)
	},
}

func parseSyslog(raw string, srcIP string) logEntry {
	raw = sanitizeSyslogLine(raw)
	// Every format stage 1 handles starts with '<'; skip the machine for
	// vendor formats (bare BSD, ISO, key=value, plain text) entirely.
	if len(raw) > 0 && raw[0] == '<' {
		m := leodidoMachines.Get().(syslog.Machine)
		msg, err := m.Parse([]byte(raw))
		leodidoMachines.Put(m)
		if err == nil && msg != nil {
			if e, ok := leodidoToEntry(msg, raw, srcIP); ok {
				return e
			}
		}
	}
	return parseSyslogFallback(raw, srcIP)
}

// sanitizeSyslogLine strips NUL bytes (PostgreSQL UTF-8 rejects 0x00),
// trailing CRLF and embedded newlines (syslog messages are single-line per
// RFC; some devices like Check Point embed literal newlines in payloads).
func sanitizeSyslogLine(raw string) string {
	raw = strings.ReplaceAll(raw, "\x00", "")
	raw = strings.TrimRight(raw, "\r\n")
	if strings.ContainsAny(raw, "\r\n") {
		raw = strings.ReplaceAll(raw, "\r", "")
		raw = strings.ReplaceAll(raw, "\n", " ")
	}
	return raw
}

func parseSyslogFallback(raw string, srcIP string) logEntry {
	raw = sanitizeSyslogLine(raw)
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

	// ── RFC 5424 with <PRI>VERSION ──
	if m := rfc5424Re.FindStringSubmatch(raw); m != nil && m[2] == "1" {
		pri, _ := strconv.Atoi(m[1])
		if pri <= 191 {
			e.Facility, e.Severity = pri/8, pri%8
		}
		ts := m[3]
		if ts != "-" {
			if strings.HasSuffix(ts, "Z") {
				ts = ts[:len(ts)-1] + "+00:00"
			}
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

	// ── Cisco IOS: <PRI>:TIMESTAMP ... (colon after PRI, not space) ──
	if m := ciscoColonPriRe.FindStringSubmatch(raw); m != nil {
		pri, _ := strconv.Atoi(m[1])
		if pri <= 191 {
			e.Facility, e.Severity = pri/8, pri%8
		}
		ts := parse3164Ts(m[2])
		e.Ts = &ts
		rest := strings.TrimSpace(m[3])
		// Cisco IOS format: "HOST: %FAC-SEV-MNEMONIC: msg" or "%FAC-SEV-MNEMONIC: msg" (no host)
		if strings.HasPrefix(rest, "%") {
			// no separate host — mnemonic comes first
			colonIdx := strings.Index(rest, ": ")
			if colonIdx > 0 {
				mnemonic := strings.TrimPrefix(rest[:colonIdx], "%")
				e.Message = rest[colonIdx+2:]
				if fm := strings.SplitN(mnemonic, "-", 3); len(fm) >= 2 {
					e.App = mnemonic
				} else {
					e.App = mnemonic
				}
			} else {
				e.Message = rest
			}
		} else {
			parts := strings.SplitN(rest, ": ", 2)
			if len(parts) == 2 {
				e.Host = strings.TrimSpace(parts[0])
				msgPart := parts[1]
				if strings.HasPrefix(msgPart, "%") {
					// Extract mnemonic up to next ": " or end
					mnEnd := strings.Index(msgPart, ": ")
					if mnEnd > 0 {
						mnemonic := strings.TrimPrefix(msgPart[:mnEnd], "%")
						e.App = mnemonic
						e.Message = msgPart[mnEnd+2:]
					} else {
						e.App = strings.TrimPrefix(msgPart, "%")
						e.Message = msgPart
					}
				} else if tm := tagRe.FindStringSubmatch(msgPart); tm != nil {
					e.App = tm[1]
					e.Procid = tm[2]
					e.Message = tm[3]
					return e
				} else {
					e.App = msgPart
				}
				if e.Message == "" {
					e.Message = rest
				}
			} else {
				e.Message = rest
			}
		}
		return e
	}

	// ── RFC 3164 with <PRI> ──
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
		} else if tm := tagReParen.FindStringSubmatch(rest); tm != nil {
			e.App = tm[1]
			e.Procid = tm[2]
			e.Message = tm[3]
			// strip leading paren from host (e.g. "(CP-SPL-05" -> "CP-SPL-05")
			e.Host = strings.TrimPrefix(e.Host, "(")
		} else {
			e.Message = rest
		}
		return e
	}

	// ── PRI only (no timestamp/version) ──
	if m := priRe.FindStringSubmatch(raw); m != nil {
		pri, _ := strconv.Atoi(m[1])
		if pri <= 191 {
			e.Facility, e.Severity = pri/8, pri%8
		}
		e.Message = raw[len(m[0]):]
	}

	// ── RFC 5424 without <PRI> prefix (relay-stripped): VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG] ──
	if e.App == "" {
		if m := rfc5424NoPriRe.FindStringSubmatch(raw); m != nil {
			ver, _ := strconv.Atoi(m[1])
			if ver == 1 {
				ts := m[2]
				if strings.HasSuffix(ts, "Z") {
					ts = ts[:len(ts)-1] + "+00:00"
				}
				e.Ts = &ts
				e.Host = m[3]
				e.App = m[4]
				e.Procid = m[5]
				e.Msgid = m[6]
				rest := strings.TrimSpace(m[7])
				sd, msg := parseSD(rest)
				if sd != nil {
					e.Structured = sd
				}
				e.Message = msg
				return e
			}
		}
	}

	// ── fallback: bare BSD with parenthesized host (CP-SPL-05 style) ──
	if e.App == "" {
		if m := bsdParenRe.FindStringSubmatch(raw); m != nil {
			ts := parse3164Ts(m[1])
			e.Ts = &ts
			inside := strings.TrimSpace(m[2])
			rest := strings.TrimSpace(m[3])
			// strip leading ": " from rest if present
			rest = strings.TrimPrefix(rest, ": ")
			// inside is "CP-SPL-05 xpand[22297]" — split last token as app[pid]
			insideParts := strings.Fields(inside)
			if len(insideParts) >= 2 {
				e.Host = strings.Join(insideParts[:len(insideParts)-1], " ")
				tagPart := insideParts[len(insideParts)-1]
				if tm := tagNoColonRe.FindStringSubmatch(tagPart); tm != nil {
					e.App = tm[1]
					e.Procid = tm[2]
				} else if tm := tagRe.FindStringSubmatch(tagPart); tm != nil {
					e.App = tm[1]
					e.Procid = tm[2]
				} else {
					e.App = tagPart
				}
			} else if len(insideParts) == 1 {
				e.Host = insideParts[0]
			}
			e.Message = rest
			return e
		}
	}

	// ── fallback: Cisco IOS *-prefixed timestamp: *Dec 15 10:30:45.123: message ──
	if e.App == "" {
		if m := ciscoStarTsRe.FindStringSubmatch(raw); m != nil {
			ts := parse3164Ts(m[1])
			e.Ts = &ts
			rest := strings.TrimSpace(m[2])
			// rest is like "%SYSLOG-5-CONFIG_I: msg" or "ROUTER: %SYSLOG-5-CONFIG_I: msg"
			if strings.HasPrefix(rest, "%") {
				colonIdx := strings.Index(rest, ": ")
				if colonIdx > 0 {
					mnemonic := strings.TrimPrefix(rest[:colonIdx], "%")
					e.App = mnemonic
					e.Message = rest[colonIdx+2:]
				} else {
					e.App = strings.TrimPrefix(rest, "%")
					e.Message = rest
				}
			} else if tm := tagRe.FindStringSubmatch(rest); tm != nil {
				e.App = tm[1]
				e.Procid = tm[2]
				e.Message = tm[3]
			} else {
				e.Message = rest
			}
			return e
		}
	}

	// ── fallback: bare BSD timestamp without <PRI> ──
	if e.App == "" {
		if m := rfc3164BareRe.FindStringSubmatch(raw); m != nil {
			ts := parse3164Ts(m[1])
			e.Ts = &ts
			e.Host = m[2]
			rest := strings.TrimSpace(m[3])
			if tm := tagRe.FindStringSubmatch(rest); tm != nil {
				e.App = tm[1]
				e.Procid = tm[2]
				e.Message = tm[3]
			} else {
				e.Message = rest
			}
			return e
		}
	}

	// ── fallback: ISO timestamp without <PRI> (relay/stripped format) ──
	if e.App == "" {
		if m := isoBareRe.FindStringSubmatch(raw); m != nil {
			ts := m[1]
			if strings.HasSuffix(ts, "Z") {
				ts = ts[:len(ts)-1] + "+00:00"
			}
			e.Ts = &ts
			e.Host = m[2]
			rest := strings.TrimSpace(m[3])
			if tm := tagRe.FindStringSubmatch(rest); tm != nil {
				e.App = tm[1]
				e.Procid = tm[2]
				e.Message = tm[3]
			} else {
				// tag[pid] without colon
				if tm := tagNoColonRe.FindStringSubmatch(rest); tm != nil {
					e.App = tm[1]
					e.Procid = tm[2]
					e.Message = tm[3]
				} else {
					// split first word as app, rest as message
					parts := strings.SplitN(rest, " ", 2)
					if len(parts) >= 1 {
						e.App = parts[0]
					}
					if len(parts) >= 2 {
						e.Message = parts[1]
					}
				}
			}
			return e
		}
	}

	// ── fallback: Fortinet/SonicWall key=value format (e.g. "date=2025-01-05 time=12:34:56 devname=...") ──
	if e.App == "" {
		// strip PRI if present
		rest := raw
		if m := priRe.FindStringSubmatch(rest); m != nil {
			pri, _ := strconv.Atoi(m[1])
			if pri <= 191 {
				e.Facility, e.Severity = pri/8, pri%8
			}
			rest = rest[len(m[0]):]
		}
		if strings.HasPrefix(rest, "date=") || strings.HasPrefix(rest, "time=") {
			kvPairs := parseKeyValue(rest)
			if v, ok := kvPairs["date"]; ok {
				timeStr := v
				if t, ok := kvPairs["time"]; ok {
					timeStr += "T" + t
				}
				if _, err := time.Parse(time.RFC3339, timeStr); err == nil {
					e.Ts = &timeStr
				} else {
					e.Ts = &timeStr
				}
			}
			if v, ok := kvPairs["devname"]; ok {
				e.Host = v
			} else if v, ok := kvPairs["hostname"]; ok {
				e.Host = v
			}
			if v, ok := kvPairs["type"]; ok {
				e.App = v
			} else if v, ok := kvPairs["logid"]; ok {
				e.App = v
			}
			e.Message = rest
			e.Structured = kvPairsToInterface(kvPairs)
			return e
		}
	}

	// ── last resort: try tag[pid] or tag: anywhere in the first 200 chars ──
	if e.App == "" && len(raw) > 0 {
		searchLimit := 200
		if searchLimit > len(raw) {
			searchLimit = len(raw)
		}
		haystack := raw[:searchLimit]
		// try tag[pid]: or tag: first
		if tm := tagRe.FindStringSubmatch(haystack); tm != nil {
			e.App = tm[1]
			e.Procid = tm[2]
			e.Message = strings.TrimSpace(tm[3])
			return e
		}
		// try tag[pid] without colon (skip past "):" or ":" after it)
		if tm := tagNoColonRe.FindStringSubmatch(haystack); tm != nil {
			e.App = tm[1]
			e.Procid = tm[2]
			idx := strings.Index(haystack, tm[0])
			after := haystack[idx+len(tm[0]):]
			after = strings.TrimLeft(after, ": ")
			e.Message = strings.TrimSpace(after)
			return e
		}
		// try tag: (no pid)
		if tm := tagColonRe.FindStringSubmatch(haystack); tm != nil {
			e.App = tm[1]
			idx := strings.Index(haystack, tm[0])
			e.Message = strings.TrimSpace(haystack[idx+len(tm[0]):])
			return e
		}
	}

	return e
}

// leodidoToEntry maps a leodido/go-syslog message onto logEntry, preserving
// the legacy parser's field semantics exactly. Returns false when the mapped
// entry would be structurally invalid, sending the raw line to the fallback.
func leodidoToEntry(msg syslog.Message, raw, srcIP string) (logEntry, bool) {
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
	switch m := msg.(type) {
	case *rfc5424.SyslogMessage:
		// Legacy chain only claims <PRI>VERSION messages with VERSION == 1;
		// anything else (relay-stripped, other versions) belongs to stage 2.
		if m.Version != 1 || m.Priority == nil {
			return e, false
		}
		e.Facility, e.Severity = int(*m.Priority)/8, int(*m.Priority)%8
		if m.Timestamp != nil {
			ts := formatRFC3339Ts(m.Timestamp)
			e.Ts = &ts
		}
		if m.Hostname != nil && *m.Hostname != "" {
			e.Host = *m.Hostname
		}
		if m.Appname != nil {
			e.App = *m.Appname
		}
		if m.ProcID != nil {
			e.Procid = *m.ProcID
		}
		if m.MsgID != nil {
			e.Msgid = *m.MsgID
		}
		if m.StructuredData != nil && len(*m.StructuredData) > 0 {
			sd := make(map[string]interface{}, len(*m.StructuredData))
			for id, params := range *m.StructuredData {
				sd[id] = params
			}
			e.Structured = sd
		}
		e.Message = cleanSyslogMessage(derefStr(m.Message))
		return e, true
	case *rfc3164.SyslogMessage:
		if m.Priority == nil || m.Timestamp == nil {
			return e, false
		}
		e.Facility, e.Severity = int(*m.Priority)/8, int(*m.Priority)%8
		ts := formatBSDTs(m.Timestamp)
		e.Ts = &ts
		if m.Hostname != nil && *m.Hostname != "" {
			e.Host = *m.Hostname
		}
		if m.Appname != nil {
			// Cisco IOS mnemonics arrive tagged with a leading '%';
			// the legacy parser stores them without it.
			e.App = strings.TrimPrefix(*m.Appname, "%")
		}
		if m.ProcID != nil {
			e.Procid = *m.ProcID
		}
		e.Message = cleanSyslogMessage(derefStr(m.Message))
		// Cisco IOS <PRI>:TIMESTAMP HOST: %MNEMONIC: msg — leodido's grammar
		// requires a space after HOSTNAME, so "HOST:" is consumed as the tag
		// and the mnemonic-bearing message stays intact. The legacy chain
		// treats it as the host; re-apply that split.
		if m.Hostname == nil && m.Appname != nil && strings.HasPrefix(e.Message, "%") && isCiscoColonPRI(raw) {
			e.Host = *m.Appname
			if mnEnd := strings.Index(e.Message, ": "); mnEnd > 0 {
				e.App = strings.TrimPrefix(e.Message[:mnEnd], "%")
				e.Message = e.Message[mnEnd+2:]
			} else {
				e.App = strings.TrimPrefix(e.Message, "%")
			}
		}
		return e, true
	}
	return e, false
}

// isCiscoColonPRI reports whether raw is the Cisco IOS colon-prefixed form
// <PRI>:TIMESTAMP ... (colon directly after the closing angle bracket).
func isCiscoColonPRI(raw string) bool {
	i := strings.IndexByte(raw, '>')
	return i >= 0 && i+1 < len(raw) && raw[i+1] == ':'
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// cleanSyslogMessage matches the legacy parseSD message handling: trim
// surrounding whitespace, then strip a leading UTF-8 BOM (RFC 5424 §6.4).
func cleanSyslogMessage(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "\ufeff") {
		s = s[len("\ufeff"):]
	}
	return s
}

// formatRFC3339Ts renders a parsed RFC 5424 timestamp the way the legacy
// string-based path did: keep fractional seconds, normalize any UTC offset
// to ±HH:MM, and render a zero offset as "+00:00" (never "Z").
func formatRFC3339Ts(t *time.Time) string {
	base := t.Format("2006-01-02T15:04:05.999999999")
	_, off := t.Zone()
	if off == 0 {
		return base + "+00:00"
	}
	sign := "+"
	if off < 0 {
		sign = "-"
		off = -off
	}
	return fmt.Sprintf("%s%s%02d:%02d", base, sign, off/3600, (off%3600)/60)
}

// formatBSDTs renders an RFC 3164 timestamp with the current year fixed by
// the machine (rfc3164.CurrentYear) in the legacy parse3164Ts shape:
// YYYY-MM-DDTHH:MM:SS[.frac]+00:00 in UTC.
func formatBSDTs(t *time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.999999999") + "+00:00"
}

func parseSD(rest string) (map[string]interface{}, string) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil, rest
	}
	if strings.HasPrefix(rest, "-") {
		msg := strings.TrimSpace(rest[1:])
		if strings.HasPrefix(msg, "\ufeff") {
			msg = msg[len("\ufeff"):]
		}
		return nil, msg
	}
	if !strings.HasPrefix(rest, "[") {
		// strip UTF-8 BOM if present before SD content
		if strings.HasPrefix(rest, "\ufeff") {
			rest = rest[len("\ufeff"):]
		}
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
	// RFC 5424 allows a UTF-8 BOM before MSG
	if strings.HasPrefix(msg, "\ufeff") {
		msg = msg[len("\ufeff"):]
	}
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
	if len(msg) < 3 || len(msg) > 10000 || e.Structured != nil {
		return
	}
	// Fast structural check before expensive json.Unmarshal
	if msg[0] != '{' || msg[len(msg)-1] != '}' {
		return
	}
	// Quick bracket balance check (avoids unmarshal on obviously malformed input)
	depth := 0
	for i := 1; i < len(msg)-1; i++ {
		switch msg[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return
			}
		}
	}
	if depth != 0 {
		return
	}
	var obj map[string]interface{}
	if json.Unmarshal([]byte(msg), &obj) == nil {
		e.Structured = map[string]interface{}{"json": obj}
	}
}

func parseKeyValue(s string) map[string]string {
	kv := make(map[string]string)
	s = strings.TrimSpace(s)
	for len(s) > 0 {
		eq := strings.Index(s, "=")
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(s[:eq])
		s = s[eq+1:]
		if len(s) > 0 && s[0] == '"' {
			s = s[1:]
			end := strings.Index(s, `"`)
			if end < 0 {
				kv[key] = s
				break
			}
			kv[key] = s[:end]
			s = strings.TrimSpace(s[end+1:])
		} else {
			sp := strings.IndexAny(s, " \t")
			if sp < 0 {
				kv[key] = s
				break
			}
			kv[key] = s[:sp]
			s = strings.TrimSpace(s[sp:])
		}
	}
	return kv
}

func kvPairsToInterface(kv map[string]string) map[string]interface{} {
	m := make(map[string]interface{}, len(kv))
	for k, v := range kv {
		m[k] = v
	}
	return m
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

func (b *Broadcaster) PublishBatch(kind string, items []logEntry) {
	if len(items) == 0 {
		return
	}
	b.mu.RLock()
	for ch := range b.subs {
		select {
		case ch <- bcastMsg{Kind: kind, Data: items}:
		default:
		}
	}
	b.mu.RUnlock()
}

func (b *Broadcaster) HasSubscribers() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs) > 0
}

// ── database ──

// logStreamFields are the indexed stream fields (host+app); every other
// column is stored as a regular field inside the same logstorage partition.
var logStreamFields = []string{"host", "app"}

type Database struct {
	storage *logstorage.Storage
	meta    *MetaStore
	tenant  logstorage.TenantID
	cfg     config

	nextID int64 // monotonic log id, seeded from UnixMicro() at startup (micro keeps ids within JS float64 exact range; ns ids collide there)

	dropped int64
	queue   chan interface{}

	alertChan chan []alertRow2

	broadcast   func(string, interface{})
	broadcaster *Broadcaster

	rulesMu    sync.RWMutex
	rulesCache []rule

	forwarder *Forwarder

	allowNetworks []net.IPNet
	allowCache    sync.Map
	rejected      int64

	sevFilterMu    sync.RWMutex
	sevFilterCache map[string]map[int]bool

	eventQueue chan eventRow

	// online backup coordination: ingestMu blocks intake briefly while the
	// writer queue drains (backup step 1); writeInFlight counts batches
	// dequeued but not yet persisted, so "queue empty && inFlight == 0"
	// means every accepted row is already in storage. backupRunning is the
	// busy flag — ingestMu itself must not be used for that (TryLock would
	// spuriously fail on any in-flight Ingest RLock).
	ingestMu      sync.RWMutex
	writeInFlight int64
	backupRunning atomic.Bool

	// cached stored-row total (see TotalLogs)
	totalMu  sync.Mutex
	totalVal int64
	totalAt  time.Time

	// dataBytes caches the data directory size; walking thousands of part
	// files on every Settings request was the slowest call in the UI.
	// Refreshed by sizeLoop; -1 means not computed yet.
	dataBytes atomic.Int64

	// shutdown coordination: stopCh signals background loops, the wait groups
	// make Close wait for every goroutine that may still touch storage/meta.
	stopCh   chan struct{}
	stopOnce sync.Once
	loopsWG  sync.WaitGroup
	bgWG     sync.WaitGroup
	writerWG sync.WaitGroup
}

type eventRow struct {
	ts      float64
	source  string
	level   string
	message string
}

type rule struct {
	ID          int
	Name        string
	Enabled     int
	Pattern     string
	IsRegex     int
	MaxSeverity int
	Host        string
	App         string
	CreatedAt   float64
	compiledRe  *regexp.Regexp
}

func NewDatabase(cfg config, bCast *Broadcaster) (*Database, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	meta, err := OpenMetaStore(filepath.Join(cfg.DataDir, "meta.db"))
	if err != nil {
		return nil, err
	}

	if v, err := strconv.Atoi(meta.GetSetting("retention_days", "")); err == nil && v > 0 {
		cfg.RetentionDays = v
	}

	stor, err := openStorage(filepath.Join(cfg.DataDir, "logstorage"), &logstorage.StorageConfig{
		// Retention is enforced by our own override-aware purge loop (delete
		// tasks), so the uniform storage-level retention is effectively off.
		Retention:     100 * 365 * 24 * time.Hour,
		FlushInterval: time.Second,
	})
	if err != nil {
		meta.Close()
		return nil, err
	}

	tid, err := logstorage.ParseTenantID("0:0")
	if err != nil {
		stor.MustClose()
		meta.Close()
		return nil, fmt.Errorf("tenant id: %w", err)
	}

	db := &Database{
		storage:     stor,
		meta:        meta,
		tenant:      tid,
		cfg:         cfg,
		nextID:      time.Now().UnixMicro(),
		queue:       make(chan interface{}, 1_000_000),
		alertChan:   make(chan []alertRow2, 50_000),
		broadcast:   bCast.Publish,
		broadcaster: bCast,
		eventQueue:  make(chan eventRow, 5000),
	}
	db.loadAllowCIDRs()
	db.loadSevFilters()
	_ = db.reloadRules(context.Background())

	db.stopCh = make(chan struct{})
	db.dataBytes.Store(-1)
	db.loopsWG.Add(4)
	go func() { defer db.loopsWG.Done(); db.alertWorker() }()
	go func() { defer db.loopsWG.Done(); db.retentionLoop() }()
	go func() { defer db.loopsWG.Done(); db.eventDrainLoop() }()
	go func() { defer db.loopsWG.Done(); db.sizeLoop() }()

	return db, nil
}

// openStorage converts MustOpenStorage panics into errors.
func openStorage(path string, scfg *logstorage.StorageConfig) (s *logstorage.Storage, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("open storage: %v", r)
		}
	}()
	return logstorage.MustOpenStorage(path, scfg), nil
}

func (db *Database) Close() {
	// Stop background loops first, then wait for every goroutine that queries
	// storage (rebuild, purge, writers) before closing it: Storage.MustClose
	// races with in-flight RunQuery/PutLogRows.
	db.stopOnce.Do(func() { close(db.stopCh) })

	// Watchdog: if a phase stalls, say exactly where — a silent hang here
	// previously burned the entire docker stop grace period.
	var phase int32 // atomic: 1=loops 2=bg 3=writers 4=storage 5=meta
	watchdog := make(chan struct{})
	go func() {
		select {
		case <-watchdog:
		case <-time.After(8 * time.Second):
			log.Printf("shutdown watchdog: Close stuck at phase %d for 8s (1=loops 2=bg 3=writers 4=storage 5=meta)",
				atomic.LoadInt32(&phase))
		}
	}()

	t0 := time.Now()
	atomic.StoreInt32(&phase, 1)
	db.loopsWG.Wait()
	atomic.StoreInt32(&phase, 2)
	db.bgWG.Wait()
	atomic.StoreInt32(&phase, 3)
	db.writerWG.Wait()
	atomic.StoreInt32(&phase, 4)
	db.storage.MustClose()
	atomic.StoreInt32(&phase, 5)
	_ = db.meta.Close()
	close(watchdog)
	if d := time.Since(t0); d > time.Second {
		log.Printf("storage closed in %s", d.Round(time.Millisecond))
	}
}

func (db *Database) loadAllowCIDRs() {
	cidrs := db.meta.GetSetting("allow_cidrs", "")
	var nets []net.IPNet
	for _, part := range strings.Split(cidrs, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(part)
		if err != nil {
			continue
		}
		nets = append(nets, *ipNet)
	}
	db.allowNetworks = nets
	db.allowCache = sync.Map{}
}

func (db *Database) ipAllowed(ip string) bool {
	if len(db.allowNetworks) == 0 {
		return true
	}
	if v, ok := db.allowCache.Load(ip); ok {
		return v.(bool)
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return true
	}
	for _, n := range db.allowNetworks {
		if n.Contains(parsed) {
			db.allowCache.Store(ip, true)
			return true
		}
	}
	db.allowCache.Store(ip, false)
	atomic.AddInt64(&db.rejected, 1)
	return false
}

func (db *Database) loadSevFilters() {
	db.sevFilterMu.Lock()
	db.sevFilterCache = db.meta.SevFilterAll()
	db.sevFilterMu.Unlock()
}

func (db *Database) shouldDrop(host string, severity int) bool {
	db.sevFilterMu.RLock()
	s, ok := db.sevFilterCache[host]
	db.sevFilterMu.RUnlock()
	if !ok {
		return false
	}
	return s[severity]
}

func (db *Database) LogEvent(source, level, message string) {
	ts := float64(time.Now().UnixNano()) / 1e9
	msg := message
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	select {
	case db.eventQueue <- eventRow{ts: ts, source: source, level: level, message: msg}:
	default:
	}
}

func (db *Database) eventDrainLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-db.stopCh:
			return
		case <-ticker.C:
		drain:
			for {
				select {
				case ev := <-db.eventQueue:
					if err := db.meta.EventsAdd(ev); err != nil {
						log.Printf("event drain: %v", err)
					}
				default:
					break drain
				}
			}
		}
	}
}

func (db *Database) Ingest(raw []byte, proto, srcIP string) {
	// Held for the whole accept so an online backup can gate intake: the
	// lock is taken before anything is "accepted", so a row is either in
	// the queue before backup's drain (included in the backup) or lands
	// after quiesce (live only — backup RPO is the quiesce point).
	db.ingestMu.RLock()
	defer db.ingestMu.RUnlock()
	if !db.ipAllowed(srcIP) {
		return
	}
	// Fast reject when writers are hopelessly behind: do NOT pay the parse
	// cost for messages that only end up dropped — under sustained
	// overdrive, parsing every doomed message wastes the CPU that the
	// writers need, collapsing total throughput (observed: 360k/s stored
	// while dropping, vs 1.05M/s at capacity).
	if len(db.queue) >= cap(db.queue) {
		db.dropFull()
		return
	}
	entry := parseSyslog(string(raw), srcIP)
	entry.Proto = proto
	entry.SrcIP = srcIP
	if db.shouldDrop(entry.Host, entry.Severity) {
		return
	}
	select {
	case db.queue <- entry:
	default:
		db.dropFull()
	}
}

// dropFull records a queue-full drop, rate-limited to one log/event per 1000.
func (db *Database) dropFull() {
	if n := atomic.AddInt64(&db.dropped, 1); n%1000 == 0 {
		log.Printf("queue full: %d messages dropped (queue=%d)", n, cap(db.queue))
		db.LogEvent("ingest", "warning", fmt.Sprintf("queue full: %d messages dropped", n))
	}
}

func (db *Database) Dropped() int64 { return atomic.LoadInt64(&db.dropped) }
func (db *Database) QueueLen() int  { return len(db.queue) }

// ── writer ──

const NUM_WRITERS = 4
const BATCH_SIZE = 10000

func (db *Database) writerLoop(ctx context.Context) {
	for i := 0; i < NUM_WRITERS; i++ {
		db.writerWG.Add(1)
		go func(id int) {
			defer db.writerWG.Done()
			db.writerWorker(id, ctx)
		}(i)
	}
}

func (db *Database) writerWorker(id int, ctx context.Context) {
	var stats struct {
		drainTime float64
		writeTime float64
		total     int
	}
	for {
		// Wait for first message with short timeout
		select {
		case <-ctx.Done():
			// Drain remaining queue entries before exiting
			db.drainQueue(id)
			return
		case e := <-db.queue:
			if v, ok := e.(logEntry); ok {
				// count the batch from first dequeue to write-complete so a
				// backup's drain check ("queue==0 && inFlight==0") cannot
				// observe a dequeued-but-unwritten row
				atomic.AddInt64(&db.writeInFlight, 1)
				detectJSON(&v)
				// Right-size initial batch
				qLen := len(db.queue)
				batchCap := 1024
				if qLen > batchCap {
					batchCap = qLen
				}
				if batchCap > BATCH_SIZE {
					batchCap = BATCH_SIZE
				}
				batch := make([]logEntry, 0, batchCap)
				batch = append(batch, v)

			drain:
				for len(batch) < BATCH_SIZE {
					select {
					case <-ctx.Done():
						break drain
					case e := <-db.queue:
						if v, ok := e.(logEntry); ok {
							detectJSON(&v)
							batch = append(batch, v)
						}
					default:
						break drain
					}
				}
				if len(batch) == 0 {
					continue
				}
				t0 := time.Now()
				wrote := false
				for attempt := 0; attempt < 5; attempt++ {
					if db.writeBatch(ctx, batch) {
						wrote = true
						break
					}
					time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
				}
				elapsed := time.Since(t0).Seconds()
				if !wrote {
					// Per-message fallback: try writing each entry individually
					log.Printf("writer[%d]: batch of %d failed, trying per-message fallback", id, len(batch))
					db.writeBatchIndividually(ctx, batch)
				}
				atomic.AddInt64(&db.writeInFlight, -1)
				stats.writeTime += elapsed
				stats.total += len(batch)
				if stats.total >= 50000 {
					log.Printf("writer[%d]: %d msgs  write=%.3fs  rate=%.0f/s",
						id, stats.total, stats.writeTime,
						float64(stats.total)/(stats.writeTime+0.001))
					stats = struct {
						drainTime float64
						writeTime float64
						total     int
					}{}
				}
			}
		case <-time.After(100 * time.Millisecond):
			continue
		}
	}
}

// drainQueue drains all remaining entries from the queue and writes them to the database.
func (db *Database) drainQueue(id int) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var batch []logEntry
	timeout := time.After(5 * time.Second)
drain:
	for {
		select {
		case e := <-db.queue:
			if v, ok := e.(logEntry); ok {
				batch = append(batch, v)
			}
			if len(batch) >= BATCH_SIZE {
				if !db.writeBatch(ctx, batch) {
					db.writeBatchIndividually(ctx, batch)
				}
				batch = batch[:0]
			}
		case <-timeout:
			break drain
		default:
			break drain
		}
	}
	if len(batch) > 0 {
		if !db.writeBatch(ctx, batch) {
			db.writeBatchIndividually(ctx, batch)
		}
	}
	log.Printf("writer[%d]: drain complete", id)
}

// writeBatchIndividually writes each entry one at a time as a fallback when batch writes fail.
func (db *Database) writeBatchIndividually(ctx context.Context, entries []logEntry) {
	for _, e := range entries {
		for attempt := 0; attempt < 3; attempt++ {
			if db.writeBatch(ctx, []logEntry{e}) {
				break
			}
			time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
		}
	}
}

// writeBatch stores entries into logstorage and fans out side effects
// (broadcast, forwarder, alerts, counters). Returns false if the storage
// rejected the batch so the caller can retry entries individually.
func (db *Database) writeBatch(ctx context.Context, entries []logEntry) (ok bool) {
	if len(entries) == 0 {
		return true
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("write batch: %v", r)
			ok = false
		}
	}()

	lr := logstorage.GetLogRows(logStreamFields, nil, nil, nil, "")
	defer logstorage.PutLogRows(lr)

	for i := range entries {
		e := &entries[i]
		e.ID = atomic.AddInt64(&db.nextID, 1)
		fields := []logstorage.Field{
			{Name: "host", Value: e.Host},
			{Name: "app", Value: e.App},
			{Name: "_msg", Value: sanitizeTabNewline(e.Message)},
			{Name: "severity", Value: strconv.Itoa(e.Severity)},
			{Name: "facility", Value: strconv.Itoa(e.Facility)},
			{Name: "procid", Value: e.Procid},
			{Name: "msgid", Value: e.Msgid},
			{Name: "proto", Value: e.Proto},
			{Name: "src_ip", Value: e.SrcIP},
			{Name: "ts", Value: tsString(e.Ts)},
			{Name: "structured", Value: structuredString(e.Structured)},
			{Name: "id", Value: strconv.FormatInt(e.ID, 10)},
			{Name: "received_at", Value: strconv.FormatFloat(e.ReceivedAt, 'f', -1, 64)},
		}
		lr.MustAdd(db.tenant, int64(e.ReceivedAt*1e9), fields, len(logStreamFields))
	}
	db.storage.MustAddRows(lr)

	// broadcast
	if db.broadcaster != nil {
		db.broadcaster.PublishBatch("log", entries)
	}

	// forward to relay
	if db.forwarder != nil {
		for i := range entries {
			db.forwarder.Feed(&entries[i])
		}
	}

	// async alert evaluation (the stored-row total is read live, see TotalLogs)
	db.computeAlerts(entries)

	return true
}

// tsString renders an optional timestamp field for storage.
func tsString(s *string) string {
	if s == nil {
		return ""
	}
	v := strings.ReplaceAll(*s, "\t", " ")
	return strings.ReplaceAll(v, "\n", " ")
}

// structuredString renders structured JSON for storage (empty when absent).
func structuredString(m map[string]interface{}) string {
	if m == nil {
		return ""
	}
	if b, err := json.Marshal(m); err == nil {
		return string(b)
	}
	return ""
}

func (db *Database) computeAlerts(entries []logEntry) {
	db.rulesMu.RLock()
	rules := db.rulesCache
	db.rulesMu.RUnlock()
	if len(rules) == 0 {
		return
	}

	var out []alertRow2
	for i := range entries {
		e := &entries[i]
		for _, r := range rules {
			if ruleMatches(r, e) {
				out = append(out, alertRow2{
					LogID:     e.ID, // assigned by writeBatch before alerts run
					RuleID:    r.ID,
					RuleName:  r.Name,
					Host:      e.Host,
					Severity:  e.Severity,
					Message:   truncate(e.Message, 500),
					CreatedAt: e.ReceivedAt,
				})
			}
		}
	}
	if len(out) == 0 {
		return
	}
	select {
	case db.alertChan <- out:
	default:
		log.Printf("alert channel full, dropping alert batch")
	}
}

func (db *Database) alertWorker() {
	for {
		var batch []alertRow2
		select {
		case <-db.stopCh:
			return
		case batch = <-db.alertChan:
		}
		if err := db.meta.AlertsAdd(batch); err != nil {
			log.Printf("alerts add: %v", err)
			continue
		}
		if db.broadcast != nil {
			for _, a := range batch {
				db.broadcast("alert", map[string]interface{}{
					"rule": a.RuleName, "log_id": a.LogID, "host": a.Host,
					"severity": a.Severity, "message": a.Message, "created_at": a.CreatedAt,
				})
			}
		}
	}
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

// sizeLoop keeps dataBytes current: once at startup, then every minute.
func (db *Database) sizeLoop() {
	db.dataBytes.Store(dirSize(db.cfg.DataDir))
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-db.stopCh:
			return
		case <-ticker.C:
			db.dataBytes.Store(dirSize(db.cfg.DataDir))
		}
	}
}

// DataBytes returns the cached data directory size, computing it inline
// only if the background loop has not produced a value yet.
func (db *Database) DataBytes() int64 {
	if n := db.dataBytes.Load(); n >= 0 {
		return n
	}
	return dirSize(db.cfg.DataDir)
}

func (db *Database) retentionLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-db.stopCh:
			return
		case <-ticker.C:
			db.purge()
		}
	}
}

// lqlQuote wraps s as a LogsQL quoted term.
func lqlQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// purge schedules logstorage delete tasks that honor the legacy retention
// semantics: a global cutoff whose hosts/severities with their own override
// are excluded, then one task per override tier, then alert pruning.
func (db *Database) purge() {
	ctx := context.Background()
	now := float64(time.Now().Unix())
	retentionDays := db.cfg.RetentionDays
	if v, err := strconv.Atoi(db.meta.GetSetting("retention_days", "")); err == nil && v > 0 {
		retentionDays = v
	}
	cutoff := now - float64(retentionDays)*86400

	hostOverrides, _ := db.meta.HostRetentionList()
	sevOverrides, _ := db.meta.SevRetentionList()

	// default retention, excluding hosts/severities with their own overrides
	var defFilter []string
	for _, h := range hostOverrides {
		defFilter = append(defFilter, "NOT host:"+lqlQuote(h.Host))
	}
	for _, sv := range sevOverrides {
		defFilter = append(defFilter, "NOT severity:"+strconv.Itoa(sv.Severity))
	}
	db.deleteOlderThan(ctx, "default", cutoff, strings.Join(defFilter, " "))

	// severity tier overrides (hosts with their own override stay excluded)
	for _, sv := range sevOverrides {
		sevCutoff := now - float64(sv.Days)*86400
		f := "severity:" + strconv.Itoa(sv.Severity)
		for _, h := range hostOverrides {
			f += " NOT host:" + lqlQuote(h.Host)
		}
		db.deleteOlderThan(ctx, fmt.Sprintf("sev-%d", sv.Severity), sevCutoff, f)
	}

	// host overrides
	for _, h := range hostOverrides {
		hostCutoff := now - float64(h.Days)*86400
		db.deleteOlderThan(ctx, "host-"+h.Host, hostCutoff, "host:"+lqlQuote(h.Host))
	}

	// prune alerts older than the global cutoff (legacy: created_at < cutoff)
	if err := db.meta.AlertsPrune(cutoff); err != nil {
		log.Printf("alerts prune: %v", err)
	}
}

// deleteOlderThan schedules a delete task for rows matching filter with
// _time <= cutoff. The stored-row total is read live from storage
// (TotalLogs), so there is no counter to keep in step here.
func (db *Database) deleteOlderThan(ctx context.Context, name string, cutoff float64, filter string) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		filter = "*"
	}
	f, err := logstorage.ParseFilter(filter)
	if err != nil {
		log.Printf("purge filter %s: %v", name, err)
		return
	}
	defer db.invalidateTotal()
	taskID := "purge-" + regexp.MustCompile(`[^a-zA-Z0-9_-]+`).ReplaceAllString(name, "-") +
		"-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := db.storage.DeleteRunTask(ctx, taskID, int64(cutoff*1e9),
		[]logstorage.TenantID{db.tenant}, f); err != nil {
		log.Printf("purge task %s: %v", name, err)
	}
}

func nowSec() float64 { return float64(time.Now().Unix()) }

// errBackupBusy is returned when a backup is already running.
var errBackupBusy = errors.New("backup already in progress")

// backup creates a consistent, restorable copy of the data dir under
// <DataDir>/backups/<unix-ts>/, following VictoriaLogs' own backup flow:
//
//  1. gate intake (ingestMu.Lock) so the writer queue can drain
//  2. wait until queue==0 && writeInFlight==0 (every accepted row in storage)
//  3. DebugFlush + hardlinked partition snapshots (self-flushing; the same
//     production-tested path vlstorage's backup API uses)
//  4. ungate intake — blocked only for steps 1-3 (milliseconds plus drain)
//  5. copy the snapshot trees + a consistent meta.db (bbolt Tx.WriteTo)
//  6. delete the snapshots, write backup.json LAST (completeness marker),
//     prune old backups
//
// Queries and ingest stay online throughout the copy. Snapshots hardlink
// immutable part files, so retention deletes racing the copy are safe.
func (db *Database) backup() (map[string]interface{}, error) {
	start := time.Now()

	if !db.backupRunning.CompareAndSwap(false, true) {
		return nil, errBackupBusy
	}
	defer db.backupRunning.Store(false)

	db.ingestMu.Lock()
	drained := func() bool {
		return len(db.queue) == 0 && atomic.LoadInt64(&db.writeInFlight) == 0
	}
	deadline := time.Now().Add(60 * time.Second)
	for !drained() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !drained() {
		db.ingestMu.Unlock()
		return nil, fmt.Errorf("writer queue did not drain (queue=%d inflight=%d)",
			len(db.queue), atomic.LoadInt64(&db.writeInFlight))
	}
	db.storage.DebugFlush()

	// Snapshot creation can panic (Must* helpers); recover so one failed
	// backup can never take the server down, and always clean up snapshots.
	var snapPaths []string
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("partition snapshot: %v", r)
			}
		}()
		snapPaths = db.storage.PartitionSnapshotMustCreate("")
		return nil
	}()
	db.ingestMu.Unlock() // intake resumes before the (potentially long) copy
	defer func() {
		for _, p := range snapPaths {
			if e := db.storage.PartitionSnapshotDelete(p); e != nil {
				log.Printf("backup: cannot delete snapshot %s: %v", p, e)
			}
		}
	}()
	if err != nil {
		return nil, err
	}

	// materialize: snapshot trees → backup dir (data-dir layout)
	dst := filepath.Join(db.cfg.DataDir, "backups", strconv.FormatInt(time.Now().Unix(), 10))
	if err := os.RemoveAll(dst); err != nil { // same-second rerun
		return nil, err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return nil, err
	}
	var files int
	var bytes int64
	for _, sp := range snapPaths {
		// sp = .../logstorage/partitions/<YYYYMMDD>/snapshots/<name>
		day := filepath.Base(filepath.Dir(filepath.Dir(sp)))
		if len(day) != 8 {
			return nil, fmt.Errorf("unexpected snapshot path %q", sp)
		}
		f, b, err := copyTree(sp, filepath.Join(dst, "logstorage", "partitions", day))
		if err != nil {
			return nil, fmt.Errorf("copy snapshot %s: %w", sp, err)
		}
		files += f
		bytes += b
	}

	// consistent meta.db (settings, rules, views, alerts, overrides)
	mf, err := os.Create(filepath.Join(dst, "meta.db"))
	if err != nil {
		return nil, err
	}
	if err := db.meta.CopyTo(mf); err != nil {
		mf.Close()
		return nil, fmt.Errorf("meta.db snapshot: %w", err)
	}
	if err := mf.Close(); err != nil {
		return nil, err
	}

	manifest := map[string]interface{}{
		"ok": true, "path": dst, "version": VERSION,
		"created_at":   time.Now().UTC().Format(time.RFC3339),
		"partitions":   len(snapPaths),
		"files":        files,
		"bytes":        bytes,
		"duration_ms":  time.Since(start).Milliseconds(),
		"layout":       "loghall-backup-v1",
		"restored_via": "replace data dir's logstorage/partitions + meta.db",
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	// manifest written last: its presence marks the backup complete
	if err := os.WriteFile(filepath.Join(dst, "backup.json"), mb, 0o644); err != nil {
		return nil, err
	}
	db.pruneBackups(7)
	return manifest, nil
}

// pruneBackups keeps the newest `keep` backup directories, removing older
// ones (backup dir names are unix-seconds, so name order is age order).
func (db *Database) pruneBackups(keep int) {
	dir := filepath.Join(db.cfg.DataDir, "backups")
	des, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, de := range des {
		if de.IsDir() {
			names = append(names, de.Name())
		}
	}
	sort.Strings(names)
	for len(names) > keep {
		if err := os.RemoveAll(filepath.Join(dir, names[0])); err != nil {
			log.Printf("backup prune %s: %v", names[0], err)
			break
		}
		names = names[1:]
	}
}

// copyTree recursively copies regular files from src to dst (merging into
// dst when it already exists), returning file and byte counts. A missing
// src is not an error: retention may detach a partition between snapshot
// creation and copy — that data is expired anyway.
func copyTree(src, dst string) (int, int64, error) {
	files := 0
	var bytes int64
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		rel, rerr := filepath.Rel(src, path)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		n, err := copyFile(path, target)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		files++
		bytes += n
		return nil
	})
	return files, bytes, err
}

// copyFile writes src to dst (creating parents via copyTree's MkdirAll),
// preserving the source mode.
func copyFile(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return 0, err
	}
	n, cerr := io.Copy(out, in)
	if cerr != nil {
		out.Close()
		return n, cerr
	}
	if fi, err := in.Stat(); err == nil {
		_ = os.Chmod(dst, fi.Mode().Perm())
	}
	return n, out.Close()
}

// runQuery executes a LogsQL query. The storage invokes the callback
// concurrently from multiple readers — fn must synchronize its own state.
func (db *Database) runQuery(ctx context.Context, qStr string, fn func(*logstorage.DataBlock)) error {
	q, err := logstorage.ParseQuery(qStr)
	if err != nil {
		return fmt.Errorf("parse query %q: %w", qStr, err)
	}
	qctx := logstorage.NewQueryContext(ctx, &logstorage.QueryStats{},
		[]logstorage.TenantID{db.tenant}, q, false, nil)
	return db.storage.RunQuery(qctx, func(_ uint, blk *logstorage.DataBlock) {
		fn(blk)
	})
}

// totalTTL bounds how stale the header/dashboard "stored messages" total may
// be. Counting is cheap for logstorage (block headers carry row counts), and
// the cache keeps many open tabs from issuing one count each.
const totalTTL = 5 * time.Second

// TotalLogs returns the number of stored rows, read from storage itself.
// It replaced a hand-maintained counter that drifted from the real row count
// (asynchronous delete tasks, crashes between write and increment). Calls
// are single-flight; on a query error the last good value is returned.
func (db *Database) TotalLogs(ctx context.Context) int64 {
	db.totalMu.Lock()
	defer db.totalMu.Unlock()
	if !db.totalAt.IsZero() && time.Since(db.totalAt) < totalTTL {
		return db.totalVal
	}
	n, err := db.countQueryErr(ctx, "*")
	if err != nil {
		log.Printf("total count: %v", err)
		return db.totalVal
	}
	db.totalVal, db.totalAt = n, time.Now()
	return n
}

// invalidateTotal forces the next TotalLogs call to recount (after deletes).
func (db *Database) invalidateTotal() {
	db.totalMu.Lock()
	db.totalAt = time.Time{}
	db.totalMu.Unlock()
}

// countQuery returns the number of rows matching the filter expression,
// logging (and returning the partial count) on error.
func (db *Database) countQuery(ctx context.Context, filter string) int64 {
	n, err := db.countQueryErr(ctx, filter)
	if err != nil {
		log.Printf("count query: %v", err)
	}
	return n
}

// countQueryErr returns the number of rows matching the filter expression.
func (db *Database) countQueryErr(ctx context.Context, filter string) (int64, error) {
	var n int64
	var mu sync.Mutex
	err := db.runQuery(ctx, filter+" | stats count()", func(blk *logstorage.DataBlock) {
		col := blk.GetColumnByName("count(*)")
		if col == nil {
			col = blk.GetColumnByName("count()")
		}
		if col == nil {
			return
		}
		var c int64
		for _, v := range col.Values {
			x, _ := strconv.ParseInt(v, 10, 64)
			c += x
		}
		mu.Lock()
		n += c
		mu.Unlock()
	})
	return n, err
}

// ── compression ──

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gunzipBytes(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// ── rules ──

func (db *Database) reloadRules(ctx context.Context) error {
	rules := db.meta.RulesEnabled()
	for i := range rules {
		rules[i].Enabled = 1
		if rules[i].IsRegex != 0 && rules[i].Pattern != "" {
			if rx, err := regexp.Compile(`(?i)` + rules[i].Pattern); err == nil {
				rules[i].compiledRe = rx
			}
		}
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
	// bump receive buffer to survive bursts
	if err := conn.SetReadBuffer(4 * 1024 * 1024); err != nil {
		log.Printf("udp SO_RCVBUF: %v", err)
	}
	log.Printf("UDP listening on %s", addr)

	// On shutdown keep reading briefly instead of closing at once: datagrams
	// already in the kernel receive buffer are accepted rather than lost.
	go func() {
		<-ctx.Done()
		_ = conn.SetReadDeadline(time.Now().Add(intakeDrainGrace))
	}()

	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return // grace period over: intake closed
			}
			log.Printf("udp read: %v", err)
			continue
		}
		srcIP := ""
		if raddr != nil {
			srcIP = raddr.IP.String()
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		// truncate oversized UDP datagrams (safe limit: 60KB)
		if len(raw) > 60000 {
			raw = raw[:60000]
		}
		db.Ingest(raw, "udp", srcIP)
	}
}

// ── TCP listener ──

// intakeDrainGrace is how long listeners keep reading after shutdown starts,
// so data already received by the kernel is ingested before writers drain.
const intakeDrainGrace = 250 * time.Millisecond

// tcpIdleTimeout closes TCP sessions that send nothing for this long.
const tcpIdleTimeout = 10 * time.Minute

// tcpConns tracks open TCP sessions so shutdown can bound their reads.
// Deadlines are only set under mu, so a session can never extend its idle
// deadline after shutdown has shortened it.
type tcpConns struct {
	mu      sync.Mutex
	closing bool
	set     map[net.Conn]struct{}
}

// add registers conn; false if shutdown already started.
func (t *tcpConns) add(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return false
	}
	t.set[c] = struct{}{}
	return true
}

func (t *tcpConns) remove(c net.Conn) {
	t.mu.Lock()
	delete(t.set, c)
	t.mu.Unlock()
}

// extend pushes c's read deadline out by the idle timeout, unless shutting down.
func (t *tcpConns) extend(c net.Conn) {
	if t == nil { // untracked session (tests)
		_ = c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closing {
		_ = c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
	}
}

// close starts shutdown: every session gets a short final read window.
func (t *tcpConns) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closing = true
	for c := range t.set {
		_ = c.SetReadDeadline(time.Now().Add(intakeDrainGrace))
	}
}

// runTCP serves syslog over TCP until ctx is cancelled, then stops
// accepting, lets open sessions ingest what they already received, and
// returns only after every session handler has finished.
func runTCP(ctx context.Context, addr string, db *Database) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	log.Printf("TCP listening on %s", addr)

	conns := &tcpConns{set: map[net.Conn]struct{}{}}
	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		ln.Close()
		conns.close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("tcp accept: %v", err)
			continue
		}
		if !conns.add(conn) {
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conns.remove(conn)
			handleTCP(conn, db, conns)
		}()
	}
	wg.Wait()
}

func handleTCP(conn net.Conn, db *Database, conns *tcpConns) {
	defer conn.Close()
	srcIP := ""
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcIP = addr.IP.String()
	}
	if !db.ipAllowed(srcIP) {
		return
	}

	conns.extend(conn)
	var buf []byte
	tmp := make([]byte, 8192)
	const MAX_BUF = MAX_MSG * 2
	for {
		n, err := conn.Read(tmp)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) &&
				!strings.Contains(err.Error(), "i/o timeout") {
				log.Printf("tcp read: %v", err)
			}
			// On connection close, try to ingest any remaining buffered data
			if len(buf) > 0 {
				// Try to extract complete frames from remaining buffer
				for len(buf) > 0 {
					frame, consumed := extractFrame(buf)
					if frame == nil {
						// No complete frame — ingest the remainder as-is
						cp := make([]byte, len(buf))
						copy(cp, buf)
						db.Ingest(cp, "tcp", srcIP)
						break
					}
					cp := make([]byte, len(frame))
					copy(cp, frame)
					db.Ingest(cp, "tcp", srcIP)
					buf = buf[consumed:]
				}
			}
			return
		}
		conns.extend(conn)
		buf = append(buf, tmp[:n]...)
		// Cap buffer to prevent OOM from slow-loris or broken clients
		if len(buf) > MAX_BUF {
			log.Printf("tcp: buffer overflow from %s, flushing %d bytes", srcIP, len(buf))
			// Try to split on newlines before giving up — don't ingest entire buffer as one message
			for len(buf) > 0 {
				frame, consumed := extractFrame(buf)
				if frame == nil {
					break
				}
				cp := make([]byte, len(frame))
				copy(cp, frame)
				db.Ingest(cp, "tcp", srcIP)
				buf = buf[consumed:]
			}
			// If anything remains after extraction, drop it (corrupt/overly large)
			if len(buf) > 0 {
				log.Printf("tcp: discarding %d unparseable bytes from %s", len(buf), srcIP)
				buf = buf[:0]
			}
			continue
		}
		for {
			frame, consumed := extractFrame(buf)
			if frame == nil {
				break
			}
			cp := make([]byte, len(frame))
			copy(cp, frame)
			db.Ingest(cp, "tcp", srcIP)
			buf = buf[consumed:]
		}
	}
}

const MAX_MSG = 64 * 1024

func extractFrame(buf []byte) ([]byte, int) {
	if len(buf) == 0 {
		return nil, 0
	}
	// RFC 6587 octet counting: "1234 <msg>"
	if buf[0] >= '0' && buf[0] <= '9' {
		sp := -1
		limit := 10
		if limit > len(buf) {
			limit = len(buf)
		}
		for i := 0; i < limit; i++ {
			if buf[i] == ' ' {
				sp = i
				break
			}
			if buf[i] < '0' || buf[i] > '9' {
				break
			}
		}
		if sp > 0 {
			n, err := strconv.Atoi(string(buf[:sp]))
			if err == nil && n > 0 && n <= MAX_MSG {
				end := sp + 1 + n
				if len(buf) >= end {
					return buf[sp+1 : end], end
				}
				return nil, 0 // wait for more data
			}
		}
	}
	// Newline-delimited framing
	for i := 0; i < len(buf); i++ {
		if buf[i] == '\n' {
			return buf[:i], i + 1
		}
	}
	// NUL-delimited framing (some Cisco/TCP syslog implementations)
	for i := 0; i < len(buf); i++ {
		if buf[i] == 0 {
			return buf[:i], i + 1
		}
	}
	return nil, 0
}

// ── forwarder ──

type Forwarder struct {
	enabled     bool
	host        string
	port        int
	proto       string
	minSeverity int
	queue       chan []byte
	dropped     int64
	sent        int64
	lastError   string
	mu          sync.RWMutex
	onEvent     func(string, string)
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
	if f == nil {
		return
	}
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
	if f == nil {
		return map[string]interface{}{
			"enabled": false, "sent": 0, "dropped": 0,
			"queue": 0, "last_error": "",
		}
	}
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
	var conn net.Conn
	var connAddr string
	var connProto string
	backoff := time.Second

	for {
		raw, ok := <-f.queue
		if !ok {
			if conn != nil {
				conn.Close()
			}
			return
		}
		f.mu.RLock()
		enabled, host, port, proto := f.enabled, f.host, f.port, f.proto
		f.mu.RUnlock()
		if !enabled {
			if conn != nil {
				conn.Close()
				conn = nil
			}
			continue
		}

		addr := net.JoinHostPort(host, strconv.Itoa(port))

		// Reconnect if config changed or connection lost
		if conn != nil && (connAddr != addr || connProto != proto) {
			conn.Close()
			conn = nil
		}

		if conn == nil {
			var err error
			if proto == "tcp" {
				conn, err = net.DialTimeout("tcp", addr, 5*time.Second)
			} else {
				conn, err = net.DialTimeout("udp", addr, 2*time.Second)
			}
			if err != nil {
				conn = nil
				f.mu.Lock()
				f.lastError = err.Error()
				f.mu.Unlock()
				if f.onEvent != nil {
					f.onEvent("forwarder", fmt.Sprintf("connect to %s failed: %v", addr, err))
				}
				// Re-queue the message instead of dropping it
				select {
				case f.queue <- raw:
				default:
					atomic.AddInt64(&f.dropped, 1)
				}
				time.Sleep(backoff)
				if backoff < 10*time.Second {
					backoff *= 2
				}
				continue
			}
			connAddr = addr
			connProto = proto
			backoff = time.Second
		}

		var err error
		if proto == "tcp" {
			_, err = conn.Write(append(raw, '\n'))
		} else {
			// truncate oversized UDP datagrams
			toSend := raw
			if len(toSend) > 60000 {
				toSend = toSend[:60000]
			}
			_, err = conn.Write(toSend)
		}
		if err != nil {
			f.mu.Lock()
			f.lastError = err.Error()
			f.mu.Unlock()
			if f.onEvent != nil {
				f.onEvent("forwarder", fmt.Sprintf("send to %s failed: %v", addr, err))
			}
			conn.Close()
			conn = nil
			// Re-queue the message instead of dropping it
			select {
			case f.queue <- raw:
			default:
				atomic.AddInt64(&f.dropped, 1)
			}
			time.Sleep(backoff)
			if backoff < 10*time.Second {
				backoff *= 2
			}
		} else {
			atomic.AddInt64(&f.sent, 1)
			f.mu.Lock()
			f.lastError = ""
			f.mu.Unlock()
		}
	}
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

	// closing is closed when HTTP shutdown begins; long-lived SSE streams
	// watch it, since Shutdown does not cancel in-flight request contexts.
	// nil (tests) never fires.
	closing chan struct{}
}

func (s *APIServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// /api/health stays unauthenticated so container/orchestrator
	// healthchecks keep working when UI_PASSWORD is set; it exposes only
	// version and runtime stats.
	if s.uiPass != "" && path != "/api/health" {
		user, pass, ok := r.BasicAuth()
		if !ok || user != s.uiUser || pass != s.uiPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="syslog"`)
			http.Error(w, "Unauthorized", 401)
			return
		}
	}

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
		// cheap runtime stats for 24/7 monitoring; kept unauthenticated
		// (see ServeHTTP) so the container healthcheck keeps working even
		// when UI_PASSWORD is set.
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		s.jsonResp(w, map[string]interface{}{"ok": true, "version": s.version,
			"build": BUILD_NUM, "build_date": BUILD_DATE, "time": time.Now().Unix(),
			"uptime_s": int(time.Since(processStart).Seconds()),
			"heap_mb":  ms.HeapAlloc >> 20, "goroutines": runtime.NumGoroutine(),
			"queue": s.db.QueueLen(), "dropped": s.db.Dropped()})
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
	case "/api/filters/hosts":
		if r.Method == "GET" {
			s.handleSevFilterGet(w, r)
		} else if r.Method == "POST" {
			s.handleSevFilterSet(w, r)
		} else if r.Method == "DELETE" {
			s.handleSevFilterDelete(w, r)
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
	case "/api/maintenance/backup":
		s.handleBackup(w, r)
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
		if r.Method == "POST" && strings.HasPrefix(path, "/api/alerts/ack/") {
			s.handleAlertAckOne(w, r, path)
			return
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
	ct := mime.TypeByExtension(filepath.Ext(name))
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

// ── individual handlers ──

// lqlEscape escapes s for use inside a LogsQL double-quoted term.
func lqlEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// lqlRegexContains builds a `_msg:~"..."` clause matching q as a
// case-insensitive literal substring (legacy `message ILIKE %q%`).
func lqlRegexContains(q string) string {
	re := `(?i)\Q` + strings.ReplaceAll(q, `\E`, `\E\\E\Q`) + `\E`
	re = strings.ReplaceAll(re, `\`, `\\`)
	re = strings.ReplaceAll(re, `"`, `\"`)
	return `_msg:~"` + re + `"`
}

// lqlTime renders unix seconds as an absolute LogsQL timestamp (UTC).
func lqlTime(ts float64) string {
	return time.Unix(0, int64(ts*1e9)).UTC().Format(time.RFC3339Nano)
}

// buildLQL translates the legacy buildWhere parameters into a LogsQL filter.
func buildLQL(p map[string]string) string {
	var parts []string
	if q := p["q"]; q != "" {
		parts = append(parts, lqlRegexContains(q))
	}
	if sev := p["severity"]; sev != "" {
		var or []string
		for _, x := range strings.Split(sev, ",") {
			x = strings.TrimSpace(x)
			if x == "" {
				continue
			}
			v, err := strconv.Atoi(x)
			if err != nil {
				v = 0 // legacy bound Atoi failures as 0
			}
			or = append(or, "severity:"+strconv.Itoa(v))
		}
		if len(or) > 0 {
			parts = append(parts, "("+strings.Join(or, " OR ")+")")
		}
	}
	if fac := p["facility"]; fac != "" {
		v, err := strconv.Atoi(fac)
		if err != nil {
			v = 0
		}
		parts = append(parts, "facility:"+strconv.Itoa(v))
	}
	if h := p["host"]; h != "" {
		parts = append(parts, `host:"`+lqlEscape(h)+`"`)
	}
	if a := p["app"]; a != "" {
		parts = append(parts, `app:"`+lqlEscape(a)+`"`)
	}
	if sv := p["since"]; sv != "" {
		if v, err := strconv.ParseFloat(sv, 64); err == nil {
			parts = append(parts, "_time:>="+lqlTime(v))
		}
	}
	if uv := p["until"]; uv != "" {
		if v, err := strconv.ParseFloat(uv, 64); err == nil {
			parts = append(parts, "_time:<="+lqlTime(v))
		}
	}
	if bid := p["before_id"]; bid != "" {
		if v, err := strconv.ParseInt(bid, 10, 64); err == nil {
			parts = append(parts, "id:<"+strconv.FormatInt(v, 10))
		}
	}
	return strings.Join(parts, " ")
}

// lqlStar turns an empty filter into the match-all filter: LogsQL rejects
// queries that consist of pipes only.
func lqlStar(f string) string {
	if strings.TrimSpace(f) == "" {
		return "*"
	}
	return f
}

// logColumns is the explicit `| fields` projection used by row-returning
// queries. It matches exactly what blockEntries reads. It also keeps the
// fields filter from including _stream: VictoriaLogs resolves _stream per
// block via the indexdb, and blocks of streams registered within the last
// few seconds fail that lookup and are silently dropped from the result
// (VictoriaMetrics#6042). Projecting an explicit column list never asks
// for _stream, so freshly ingested rows stay visible.
const logColumns = "id, received_at, ts, host, app, procid, msgid, " +
	"facility, severity, proto, src_ip, _msg"

// blockEntries converts a raw-log query block into logEntry values.
// Empty or missing columns map to zero values, matching the legacy row scan.
func blockEntries(blk *logstorage.DataBlock) []logEntry {
	idC := blk.GetColumnByName("id")
	raC := blk.GetColumnByName("received_at")
	tsC := blk.GetColumnByName("ts")
	hostC := blk.GetColumnByName("host")
	appC := blk.GetColumnByName("app")
	procC := blk.GetColumnByName("procid")
	msgidC := blk.GetColumnByName("msgid")
	facC := blk.GetColumnByName("facility")
	sevC := blk.GetColumnByName("severity")
	protoC := blk.GetColumnByName("proto")
	srcC := blk.GetColumnByName("src_ip")
	msgC := blk.GetColumnByName("_msg")
	n := blk.RowsCount()
	out := make([]logEntry, 0, n)
	for i := 0; i < n; i++ {
		var e logEntry
		if idC != nil {
			e.ID, _ = strconv.ParseInt(idC.Values[i], 10, 64)
		}
		if raC != nil {
			e.ReceivedAt, _ = strconv.ParseFloat(raC.Values[i], 64)
		}
		if tsC != nil && tsC.Values[i] != "" {
			v := tsC.Values[i]
			e.Ts = &v
		}
		if hostC != nil {
			e.Host = hostC.Values[i]
		}
		if appC != nil {
			e.App = appC.Values[i]
		}
		if procC != nil {
			e.Procid = procC.Values[i]
		}
		if msgidC != nil {
			e.Msgid = msgidC.Values[i]
		}
		if facC != nil {
			e.Facility, _ = strconv.Atoi(facC.Values[i])
		}
		if sevC != nil {
			e.Severity, _ = strconv.Atoi(sevC.Values[i])
		}
		if protoC != nil {
			e.Proto = protoC.Values[i]
		}
		if srcC != nil {
			e.SrcIP = srcC.Values[i]
		}
		if msgC != nil {
			e.Message = msgC.Values[i]
		}
		out = append(out, e)
	}
	return out
}

// sevBand maps a severity to the response bands: err=0-3, warn=4, info=5-7.
func sevBand(sev int) int {
	if sev <= 3 {
		return 0
	}
	if sev == 4 {
		return 1
	}
	return 2
}

// queryTimeout caps interactive UI queries so a runaway scan cannot pile up
// behind a closed browser tab. Exports are exempt (they stream full ranges).
const queryTimeout = 60 * time.Second

// reqCtx returns a context that is cancelled when the client disconnects or
// after queryTimeout, whichever comes first.
func reqCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), queryTimeout)
}

// logsSlackNs bounds how far id order and _time order may disagree. ids are
// assigned at write time, _time is the receive time, so parallel writers and
// a queue backlog can reorder them by (at most) the queue latency — seconds.
// The windowed search below is exact as long as the skew stays below this.
const logsSlackNs = int64(300 * time.Second)

// logsWindowSteps are the successive look-back spans of the windowed search.
// Each step only scans the new slice of time it adds, so the worst case (a
// filter matching fewer than `limit` rows) reads every row once — the same
// as a single unbounded query — while the common case touches minutes.
var logsWindowSteps = []time.Duration{
	15 * time.Minute, 2 * time.Hour, 16 * time.Hour, 128 * time.Hour, 1024 * time.Hour,
}

// lqlTimeNs renders unix nanoseconds as an absolute LogsQL timestamp (UTC).
func lqlTimeNs(ns int64) string {
	return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
}

// mergeTopByID merges two disjoint row sets and keeps the `limit` highest ids,
// newest first. The result is never nil so it encodes as [] in JSON.
func mergeTopByID(a, b []logEntry, limit int) []logEntry {
	out := make([]logEntry, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// queryLogs returns the `limit` rows with the highest id matching the filter
// params — the exact result of `<filter> | sort by (id) desc limit N` — but
// without sorting the whole store. It searches backwards in time over
// disjoint slices ending at `hi` (now, or before_ts+slack when paginating)
// and stops once it holds `limit` rows whose oldest is more than logsSlackNs
// inside the searched span: any row outside the span is then older than the
// slack allows and cannot have a higher id than the rows found.
func (db *Database) queryLogs(ctx context.Context, p map[string]string, limit int) ([]logEntry, error) {
	base := buildLQL(p)
	tail := fmt.Sprintf(" | sort by (id) desc limit %d | fields %s", limit, logColumns)
	run := func(timeFilter string) ([]logEntry, error) {
		qStr := lqlStar(strings.TrimSpace(base+" "+timeFilter)) + tail
		out := make([]logEntry, 0)
		var mu sync.Mutex
		err := db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
			entries := blockEntries(blk)
			mu.Lock()
			out = append(out, entries...)
			mu.Unlock()
		})
		return out, err
	}
	if limit <= 0 {
		return run("")
	}

	floorNs := int64(math.MinInt64) // `since` lower bound, already in base
	if v, err := strconv.ParseFloat(p["since"], 64); err == nil {
		floorNs = int64(v * 1e9)
	}
	hiNs := time.Now().UnixNano()
	upper := ""
	if p["before_id"] != "" {
		if v, err := strconv.ParseFloat(p["before_ts"], 64); err == nil {
			hiNs = int64(v*1e9) + logsSlackNs
			upper = "_time:<=" + lqlTimeNs(hiNs)
		}
	}

	acc := make([]logEntry, 0)
	var prevLo int64
	first := true
	for _, step := range logsWindowSteps {
		lo := hiNs - int64(step)
		if lo <= floorNs {
			break // the since floor is reached: the final pass covers the rest
		}
		var tf string
		if first {
			tf = upper + " _time:>=" + lqlTimeNs(lo)
		} else {
			tf = "_time:>=" + lqlTimeNs(lo) + " _time:<=" + lqlTimeNs(prevLo-1)
		}
		rows, err := run(tf)
		if err != nil {
			return nil, err
		}
		acc = mergeTopByID(acc, rows, limit)
		if len(acc) >= limit {
			oldest := int64(math.MaxInt64)
			for i := range acc {
				if ns := int64(acc[i].ReceivedAt * 1e9); ns < oldest {
					oldest = ns
				}
			}
			if oldest >= lo+logsSlackNs {
				return acc, nil
			}
		}
		prevLo, first = lo, false
	}
	tf := upper
	if !first {
		tf = "_time:<=" + lqlTimeNs(prevLo-1)
	}
	rows, err := run(tf)
	if err != nil {
		return nil, err
	}
	return mergeTopByID(acc, rows, limit), nil
}

func (s *APIServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	p := s.qs(r)

	limit := 100
	if v, err := strconv.Atoi(p["limit"]); err == nil {
		limit = v
	}
	if limit > 1000 {
		limit = 1000
	}

	logs, err := s.db.queryLogs(ctx, p, limit)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"logs": logs})
}

func (s *APIServer) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	now := float64(time.Now().Unix())
	minuteNow := math.Floor(now/60) * 60
	var mu sync.Mutex

	total := s.db.TotalLogs(ctx)

	// legacy `bucket > now-86400` on minute buckets ⇔ rows at or after
	// floor(now/60)*60 - 86340; the hour window ⇔ floor(now/60)*60 - 3540.
	since24 := minuteNow - 86340
	sinceHour := minuteNow - 3540

	// 24h severity distribution
	bySev := map[string]int{"0": 0, "1": 0, "2": 0, "3": 0, "4": 0, "5": 0, "6": 0, "7": 0}
	if err := s.db.runQuery(ctx,
		"_time:>="+lqlTime(since24)+" | stats by (severity) count()", func(blk *logstorage.DataBlock) {
			sevC := blk.GetColumnByName("severity")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			if sevC == nil || cntC == nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i := range sevC.Values {
				v, _ := strconv.Atoi(cntC.Values[i])
				k := sevC.Values[i]
				if _, ok := bySev[k]; ok {
					bySev[k] += v
				}
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	lastHour := s.db.countQuery(ctx, "_time:>="+lqlTime(sinceHour))

	// top hosts over 24h
	type hostKv struct {
		K string `json:"host"`
		V int    `json:"c"`
	}
	var topHosts []hostKv
	if err := s.db.runQuery(ctx,
		"_time:>="+lqlTime(since24)+" | stats by (host) count()", func(blk *logstorage.DataBlock) {
			kC := blk.GetColumnByName("host")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			if kC == nil || cntC == nil {
				return
			}
			var got []hostKv
			for i := range kC.Values {
				v, _ := strconv.Atoi(cntC.Values[i])
				got = append(got, hostKv{K: kC.Values[i], V: v})
			}
			sort.Slice(got, func(a, b int) bool { return got[a].V > got[b].V })
			if len(got) > 10 {
				got = got[:10]
			}
			mu.Lock()
			topHosts = append(topHosts, got...)
			mu.Unlock()
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	if topHosts != nil && len(topHosts) > 10 {
		topHosts = topHosts[:10]
	}

	// top apps over 24h (legacy excluded empty app names)
	type appKv struct {
		K string `json:"app"`
		V int    `json:"c"`
	}
	var topApps []appKv
	if err := s.db.runQuery(ctx,
		"_time:>="+lqlTime(since24)+" | stats by (app) count()", func(blk *logstorage.DataBlock) {
			kC := blk.GetColumnByName("app")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			if kC == nil || cntC == nil {
				return
			}
			var got []appKv
			for i := range kC.Values {
				if kC.Values[i] == "" {
					continue
				}
				v, _ := strconv.Atoi(cntC.Values[i])
				got = append(got, appKv{K: kC.Values[i], V: v})
			}
			sort.Slice(got, func(a, b int) bool { return got[a].V > got[b].V })
			if len(got) > 10 {
				got = got[:10]
			}
			mu.Lock()
			topApps = append(topApps, got...)
			mu.Unlock()
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	if topApps == nil {
		topApps = []appKv{}
	} else if len(topApps) > 10 {
		topApps = topApps[:10]
	}

	// timeline: last hour per minute, folded into err/warn/info bands
	type timelineBucket struct {
		T    float64 `json:"t"`
		Err  int     `json:"err"`
		Warn int     `json:"warn"`
		Info int     `json:"info"`
	}
	start := sinceHour
	tlMap := make(map[int64][3]int)
	if err := s.db.runQuery(ctx,
		"_time:>="+lqlTime(start)+" | stats by (_time:60s, severity) count()", func(blk *logstorage.DataBlock) {
			tC := blk.GetColumnByName("_time")
			sevC := blk.GetColumnByName("severity")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			if tC == nil || sevC == nil || cntC == nil {
				return
			}
			for i := range tC.Values {
				ts, err := time.Parse(time.RFC3339Nano, tC.Values[i])
				if err != nil {
					continue
				}
				sev, err := strconv.Atoi(sevC.Values[i])
				if err != nil {
					continue
				}
				v, _ := strconv.Atoi(cntC.Values[i])
				b := ts.Unix()
				mu.Lock()
				cur := tlMap[b]
				cur[sevBand(sev)] += v
				tlMap[b] = cur
				mu.Unlock()
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	var buckets []timelineBucket
	for t := start; t < start+60*60; t += 60 {
		vals := tlMap[int64(t)]
		buckets = append(buckets, timelineBucket{T: float64(t), Err: vals[0], Warn: vals[1], Info: vals[2]})
	}

	unacked := s.db.meta.AlertsUnackedCount()

	s.jsonResp(w, map[string]interface{}{
		"total":          total,
		"last_hour":      lastHour,
		"by_severity":    bySev,
		"top_hosts":      topHosts,
		"top_apps":       topApps,
		"timeline":       buckets,
		"unacked_alerts": unacked,
		"dropped":        s.db.Dropped(),
		"queue_depth":    s.db.QueueLen(),
		"fts":            false,
	})
}

func (s *APIServer) handleHosts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	var mu sync.Mutex

	type hostRow struct {
		Host      string  `json:"host"`
		C         int64   `json:"c"`
		LastSeen  float64 `json:"last_seen"`
		Worst     int     `json:"worst"`
		AvgPerMin int     `json:"avg_per_min"`
	}

	// per-host totals, last seen and worst severity (all time)
	perHost := map[string]*hostRow{}
	if err := s.db.runQuery(ctx, `* | stats by (host) count(), max(_time), min(severity)`,
		func(blk *logstorage.DataBlock) {
			kC := blk.GetColumnByName("host")
			cntC := blk.GetColumnByName("count(*)")
			if cntC == nil {
				cntC = blk.GetColumnByName("count()")
			}
			maxC := blk.GetColumnByName("max(_time)")
			minC := blk.GetColumnByName("min(severity)")
			if kC == nil || cntC == nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i := range kC.Values {
				h := &hostRow{Host: kC.Values[i]}
				h.C, _ = strconv.ParseInt(cntC.Values[i], 10, 64)
				if maxC != nil && i < len(maxC.Values) {
					if ts, err := time.Parse(time.RFC3339Nano, maxC.Values[i]); err == nil {
						h.LastSeen = float64(ts.UnixNano()) / 1e9
					}
				}
				if minC != nil && i < len(minC.Values) {
					h.Worst, _ = strconv.Atoi(minC.Values[i])
				} else {
					h.Worst = 7
				}
				perHost[kC.Values[i]] = h
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	// distinct active minutes per host for avg_per_min
	minutes := map[string]int{}
	if err := s.db.runQuery(ctx, `* | stats by (host, _time:60s) count()`,
		func(blk *logstorage.DataBlock) {
			kC := blk.GetColumnByName("host")
			if kC == nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i := range kC.Values {
				minutes[kC.Values[i]]++
			}
		}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	result := make([]hostRow, 0)
	for _, h := range perHost {
		if m := minutes[h.Host]; m > 0 {
			h.AvgPerMin = int(h.C) / m
		}
		result = append(result, *h)
	}
	sort.Slice(result, func(a, b int) bool { return result[a].LastSeen > result[b].LastSeen })
	if len(result) > 200 {
		result = result[:200]
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleApps(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	var mu sync.Mutex
	type appCount struct {
		app string
		c   int
	}
	var list []appCount
	if err := s.db.runQuery(ctx, `* | stats by (app) count()`, func(blk *logstorage.DataBlock) {
		kC := blk.GetColumnByName("app")
		cntC := blk.GetColumnByName("count(*)")
		if cntC == nil {
			cntC = blk.GetColumnByName("count()")
		}
		if kC == nil || cntC == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for i := range kC.Values {
			if kC.Values[i] == "" {
				continue
			}
			v, _ := strconv.Atoi(cntC.Values[i])
			list = append(list, appCount{app: kC.Values[i], c: v})
		}
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	sort.Slice(list, func(a, b int) bool { return list[a].c > list[b].c })
	if len(list) > 200 {
		list = list[:200]
	}
	apps := make([]string, 0, len(list))
	for _, a := range list {
		apps = append(apps, a.app)
	}
	s.jsonResp(w, apps)
}

// histogramBucket is shared across all histogram handlers.
type histogramBucket struct {
	T    float64 `json:"t"`
	Err  int     `json:"err"`
	Warn int     `json:"warn"`
	Info int     `json:"info"`
}

// histogramResult converts a bucket map into the final JSON response format.
func histogramResult(tlMap map[int][3]int, since, until, width float64, bucketsN int) ([]histogramBucket, int) {
	out := make([]histogramBucket, bucketsN)
	var total int
	for n := 0; n < bucketsN; n++ {
		vals := tlMap[n]
		out[n] = histogramBucket{T: since + float64(n)*width, Err: vals[0], Warn: vals[1], Info: vals[2]}
		total += vals[0] + vals[1] + vals[2]
	}
	return out, total
}

func (s *APIServer) handleHistogram(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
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

	// same filter set as the legacy raw/agg paths
	var filters []string
	if h := p["host"]; h != "" {
		filters = append(filters, `host:"`+lqlEscape(h)+`"`)
	}
	if a := p["app"]; a != "" {
		filters = append(filters, `app:"`+lqlEscape(a)+`"`)
	}
	if sev := p["severity"]; sev != "" {
		var or []string
		for _, x := range strings.Split(sev, ",") {
			x = strings.TrimSpace(x)
			if x == "" {
				continue
			}
			v, err := strconv.Atoi(x)
			if err != nil {
				v = 0
			}
			or = append(or, "severity:"+strconv.Itoa(v))
		}
		if len(or) > 0 {
			filters = append(filters, "("+strings.Join(or, " OR ")+")")
		}
	}
	if q := p["q"]; q != "" {
		filters = append(filters, lqlRegexContains(q))
	}
	if fac := p["facility"]; fac != "" {
		v, err := strconv.Atoi(fac)
		if err != nil {
			v = 0
		}
		filters = append(filters, "facility:"+strconv.Itoa(v))
	}

	// Bucket on the legacy grid: b = floor((received_at - since) / width).
	// `offset = -since` anchors the _time buckets to `since` exactly.
	stepNs := int64(width * 1e9)
	if stepNs < 1 {
		stepNs = 1
	}
	offNs := -int64(since * 1e9)
	qStr := strings.TrimSpace(lqlStar(strings.Join(filters, " ")) +
		" _time:>=" + lqlTime(since) + " _time:<=" + lqlTime(until) +
		fmt.Sprintf(" | stats by (_time:%dns offset %dns, severity) count()", stepNs, offNs))

	tlMap := make(map[int][3]int)
	var mu sync.Mutex
	if err := s.db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
		tC := blk.GetColumnByName("_time")
		sevC := blk.GetColumnByName("severity")
		cntC := blk.GetColumnByName("count(*)")
		if cntC == nil {
			cntC = blk.GetColumnByName("count()")
		}
		if tC == nil || sevC == nil || cntC == nil {
			return
		}
		for i := range tC.Values {
			ts, err := time.Parse(time.RFC3339Nano, tC.Values[i])
			if err != nil {
				continue
			}
			sev, err := strconv.Atoi(sevC.Values[i])
			if err != nil {
				continue
			}
			v, _ := strconv.Atoi(cntC.Values[i])
			tsSec := float64(ts.UnixNano()) / 1e9
			b := int(math.Round((tsSec - since) / width))
			if b < 0 || b >= bucketsN {
				continue
			}
			mu.Lock()
			cur := tlMap[b]
			cur[sevBand(sev)] += v
			tlMap[b] = cur
			mu.Unlock()
		}
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	out, total := histogramResult(tlMap, since, until, width, bucketsN)
	s.jsonResp(w, map[string]interface{}{
		"since": since, "until": until, "width": width, "buckets": out, "total": total,
	})
}

func (s *APIServer) handlePulse(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	now := time.Now().Unix()

	qStr := "_time:>=" + lqlTime(float64(now-59)) + " | stats by (_time:1s, severity) count()"
	tMap := make(map[int64][3]int)
	var mu sync.Mutex
	if err := s.db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
		tC := blk.GetColumnByName("_time")
		sevC := blk.GetColumnByName("severity")
		cntC := blk.GetColumnByName("count(*)")
		if cntC == nil {
			cntC = blk.GetColumnByName("count()")
		}
		if tC == nil || sevC == nil || cntC == nil {
			return
		}
		for i := range tC.Values {
			ts, err := time.Parse(time.RFC3339Nano, tC.Values[i])
			if err != nil {
				continue
			}
			sev, err := strconv.Atoi(sevC.Values[i])
			if err != nil {
				continue
			}
			v, _ := strconv.Atoi(cntC.Values[i])
			mu.Lock()
			cur := tMap[ts.Unix()]
			cur[sevBand(sev)] += v
			tMap[ts.Unix()] = cur
			mu.Unlock()
		}
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}

	var result [][3]int
	for t := now - 59; t <= now; t++ {
		if v, ok := tMap[t]; ok {
			result = append(result, v)
		} else {
			result = append(result, [3]int{0, 0, 0})
		}
	}
	s.jsonResp(w, result)
}

// noWriteTimeout exempts a long-lived response (SSE session, streaming
// export download, slow maintenance job) from the server-wide WriteTimeout.
// net/http sets that deadline once when the request starts, so any handler
// running longer than WriteTimeout would be severed mid-stream even while
// actively writing (SSE pings every 15s do not refresh it).
func noWriteTimeout(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

func (s *APIServer) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", 500)
		return
	}
	noWriteTimeout(w)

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
		case <-s.closing:
			// server shutting down: end the stream so http.Server.Shutdown
			// does not wait out its timeout (browsers reconnect on their own)
			return
		}
	}
}

// dirSize sums the sizes of all files below path (data dir usage).
func dirSize(path string) int64 {
	var n int64
	_ = filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			n += info.Size()
		}
		return nil
	})
	return n
}

func (s *APIServer) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	getSetting := func(key, def string) string {
		return s.db.meta.GetSetting(key, def)
	}
	fwdStats := s.forwarder.Stats()
	dbBytes := s.db.DataBytes()

	// disk usage
	disk := map[string]int64{"total": 0, "free": 0, "used": 0}
	if total, free, err := getDiskUsage("/data"); err == nil {
		disk["total"] = total
		disk["free"] = free
		disk["used"] = total - free
	} else if total, free, err := getDiskUsage("."); err == nil {
		disk["total"] = total
		disk["free"] = free
		disk["used"] = total - free
	}

	retDays := s.db.cfg.RetentionDays
	if v := getSetting("retention_days", ""); v != "" {
		if d, err := strconv.Atoi(v); err == nil && d > 0 {
			retDays = d
		}
	}
	fwdPort := 514
	if v := getSetting("forward_port", ""); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			fwdPort = p
		}
	}
	fwdMinSev := 7
	if v := getSetting("forward_min_severity", ""); v != "" {
		if s, err := strconv.Atoi(v); err == nil && s >= 0 && s <= 7 {
			fwdMinSev = s
		}
	}
	s.jsonResp(w, map[string]interface{}{
		"retention_days":      retDays,
		"compress_after_days": func() int { v, _ := strconv.Atoi(getSetting("compress_after_days", "0")); return v }(),
		"db_bytes":            dbBytes,
		"disk":                disk,
		"fts":                 false,
		"allow_cidrs":         getSetting("allow_cidrs", ""),
		"rejected":            s.db.rejected,
		"theme":               getSetting("theme", "dark"),
		"forward": map[string]interface{}{
			"enabled":      getSetting("forward_enabled", "0") == "1",
			"host":         getSetting("forward_host", ""),
			"port":         fwdPort,
			"proto":        getSetting("forward_proto", "udp"),
			"min_severity": fwdMinSev,
			"sent":         fwdStats["sent"],
			"dropped":      fwdStats["dropped"],
			"queue":        fwdStats["queue"],
			"last_error":   fwdStats["last_error"],
		},
		"tz":          getSetting("tz", ""),
		"time_format": getSetting("time_format", "24"),
		"date_format": getSetting("date_format", "ymd"),
	})
}

func (s *APIServer) handleSettingsPost(w http.ResponseWriter, r *http.Request) {
	body := s.readBody(r)

	setSetting := func(key, val string) {
		if err := s.db.meta.SetSetting(key, val); err != nil {
			log.Printf("set setting %s: %v", key, err)
		}
	}

	clampInt := func(key string, lo, hi int) {
		if v, ok := body[key]; ok {
			n := int(v.(float64))
			if n < lo {
				n = lo
			} else if n > hi {
				n = hi
			}
			setSetting(key, strconv.Itoa(n))
		}
	}

	clampInt("retention_days", 1, 3650)
	clampInt("compress_after_days", 0, 3650)
	clampInt("forward_port", 1, 65535)
	clampInt("forward_min_severity", 0, 7)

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
	fwdHost := s.db.meta.GetSetting("forward_host", "")
	fwdPort := 514
	if v := s.db.meta.GetSetting("forward_port", "514"); v != "" {
		fwdPort, _ = strconv.Atoi(v)
	}
	fwdMinSev := 7
	if v := s.db.meta.GetSetting("forward_min_severity", "7"); v != "" {
		fwdMinSev, _ = strconv.Atoi(v)
	}
	s.forwarder.Configure(
		s.db.meta.GetSetting("forward_enabled", "0") == "1",
		fwdHost, fwdPort,
		s.db.meta.GetSetting("forward_proto", "udp"),
		fwdMinSev,
	)

	// apply retention_days at runtime
	if v := s.db.meta.GetSetting("retention_days", ""); v != "" {
		if d, err := strconv.Atoi(v); err == nil && d > 0 {
			s.db.cfg.RetentionDays = d
		}
	}

	// reload allow_cidrs at runtime
	s.db.loadAllowCIDRs()

	s.handleSettingsGet(w, r)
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
	body := s.readBody(r)
	host, _ := body["host"].(string)
	days, _ := body["days"].(float64)
	if host == "" || days == 0 {
		s.errResp(w, "host and days are required", 400)
		return
	}
	if err := s.db.meta.HostRetentionSet(host, int(days)); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleHostRetentionDelete(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if err := s.db.meta.HostRetentionDelete(host); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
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
	body := s.readBody(r)
	sev, _ := body["severity"].(float64)
	days, _ := body["days"].(float64)
	if days == 0 {
		s.errResp(w, "severity and days are required", 400)
		return
	}
	if err := s.db.meta.SevRetentionSet(int(sev), int(days)); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleSevRetentionDelete(w http.ResponseWriter, r *http.Request) {
	sev := r.URL.Query().Get("severity")
	sevInt, err := strconv.Atoi(sev)
	if err != nil {
		s.errResp(w, "invalid severity", 400)
		return
	}
	if err := s.db.meta.SevRetentionDelete(sevInt); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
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
	body := s.readBody(r)
	host, _ := body["host"].(string)
	if host == "" {
		s.jsonResp(w, map[string]interface{}{"ok": true, "deleted": 0})
		return
	}
	rawSevs, _ := body["severities"].([]interface{})
	sevs := []int{}
	for _, v := range rawSevs {
		if f, ok := v.(float64); ok {
			sevs = append(sevs, int(f))
		}
	}
	if err := s.db.meta.SevFilterSet(host, sevs); err != nil {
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
		CreatedAt   float64 `json:"created_at"`
	}
	result := make([]ruleJSON, 0, len(rules))
	for _, rr := range rules {
		result = append(result, ruleJSON{
			ID: rr.ID, Name: rr.Name, Enabled: rr.Enabled, Pattern: rr.Pattern,
			IsRegex: rr.IsRegex, MaxSeverity: rr.MaxSeverity, Host: rr.Host,
			App: rr.App, CreatedAt: rr.CreatedAt,
		})
	}
	s.jsonResp(w, result)
}

func (s *APIServer) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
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

	if _, err := s.db.meta.RulesAdd(rule{
		Name: name, Enabled: enabled, Pattern: pattern, IsRegex: isRegex,
		MaxSeverity: int(maxSev), Host: host, App: app,
		CreatedAt: float64(time.Now().Unix()),
	}); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.db.reloadRules(context.Background())
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleRuleDelete(w http.ResponseWriter, r *http.Request, path string) {
	rid := strings.TrimPrefix(path, "/api/rules/")
	if err := s.db.meta.RulesDelete(rid); err != nil {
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

func (s *APIServer) handleAlertAckOne(w http.ResponseWriter, r *http.Request, path string) {
	id := strings.TrimPrefix(path, "/api/alerts/ack/")
	if err := s.db.meta.AlertsAck(id); err != nil {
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
	if err := s.db.meta.ViewsAdd(name, hash); err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	s.handleViewsGet(w, r)
}

func (s *APIServer) handleViewDelete(w http.ResponseWriter, r *http.Request, path string) {
	vid := strings.TrimPrefix(path, "/api/views/")
	if err := s.db.meta.ViewsDelete(vid); err != nil {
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

// waitDeleteTask blocks until the delete task is consumed or the timeout.
func waitDeleteTask(ctx context.Context, db *Database, taskID string) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		active, err := db.storage.DeleteActiveTasks(ctx)
		if err != nil {
			return
		}
		found := false
		for _, at := range active {
			if at.TaskID == taskID {
				found = true
				break
			}
		}
		if !found {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (s *APIServer) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := context.Background()
	db := s.db

	// match-all filter: remove every stored row (legacy wiped the logs table)
	f, err := logstorage.ParseFilter(`*`)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	cutoff := time.Now().Add(time.Hour).UnixNano()
	taskID := "clear-logs-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := db.storage.DeleteRunTask(ctx, taskID, cutoff,
		[]logstorage.TenantID{db.tenant}, f); err != nil {
		log.Printf("clear logs: %v", err)
		s.errResp(w, err.Error(), 500)
		return
	}
	// legacy DELETEs were synchronous; wait so a follow-up list is empty
	waitDeleteTask(ctx, db, taskID)

	if err := db.meta.AlertsClear(); err != nil {
		log.Printf("clear alerts: %v", err)
	}
	db.invalidateTotal()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleDeleteHostLogs(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := context.Background()
	body := s.readBody(r)
	host, _ := body["host"].(string)
	if host == "" {
		s.jsonResp(w, map[string]interface{}{"ok": true, "deleted": 0})
		return
	}
	var since, until interface{}
	if v, ok := body["since"]; ok {
		since = v
	}
	if v, ok := body["until"]; ok {
		until = v
	}

	filter := `host:"` + lqlEscape(host) + `"`
	cutoff := time.Now().Add(time.Hour).UnixNano()
	if since != nil {
		if v, err := strconv.ParseFloat(fmt.Sprintf("%v", since), 64); err == nil {
			filter += " _time:>=" + lqlTime(v)
		}
	}
	if until != nil {
		if v, err := strconv.ParseFloat(fmt.Sprintf("%v", until), 64); err == nil {
			filter += " _time:<=" + lqlTime(v)
			cutoff = int64(v * 1e9)
		}
	}

	nDel := int(s.db.countQuery(ctx, filter))

	f, err := logstorage.ParseFilter(filter)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	taskID := "delete-host-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := s.db.storage.DeleteRunTask(ctx, taskID, cutoff,
		[]logstorage.TenantID{s.db.tenant}, f); err != nil {
		log.Printf("delete host logs: %v", err)
		s.errResp(w, err.Error(), 500)
		return
	}
	waitDeleteTask(ctx, s.db, taskID)
	s.db.invalidateTotal()

	s.jsonResp(w, map[string]interface{}{"ok": true, "deleted": nDel})
}

func (s *APIServer) handleRebuildStats(w http.ResponseWriter, r *http.Request) {
	db := s.db
	db.bgWG.Add(1)
	go func() {
		defer db.bgWG.Done()
		// totals are read live from storage now; a rebuild just forces a
		// fresh count (kept for API/UI compatibility)
		db.invalidateTotal()
		total := db.TotalLogs(context.Background())
		log.Printf("agg-rebuild: completed, total logs: %d", total)
	}()
	s.jsonResp(w, map[string]interface{}{"ok": true, "note": "rebuild running in background"})
}

// handleBackup runs an online backup (POST): quiesces intake briefly,
// snapshots storage, copies everything to <DataDir>/backups/<ts>/ while
// ingest and queries stay online, and returns the manifest. Slow copies can
// exceed the server-wide WriteTimeout, hence noWriteTimeout.
func (s *APIServer) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.errResp(w, "POST required", 405)
		return
	}
	noWriteTimeout(w)
	m, err := s.db.backup()
	if err != nil {
		if errors.Is(err, errBackupBusy) {
			s.errResp(w, err.Error(), 409)
			return
		}
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, m)
}

var sevNames = [8]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

func sevName(s int) string {
	if s >= 0 && s < 8 {
		return sevNames[s]
	}
	return "unknown"
}

// handleExport streams matching entries as a file download in the requested
// format (csv|json|txt, default csv). The query ends with `| sort by (id) asc`;
// that pipe buffers internally and then emits blocks from a single goroutine in
// global order, so rows are written as they arrive — the full result is never
// held in this process. Optional `limit` caps the row count. Filters are the
// standard buildLQL params (q/severity/facility/host/app/since/until).
func (s *APIServer) handleExport(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := r.Context() // stop scanning as soon as the client disconnects
	p := s.qs(r)
	format := p["format"]
	if format == "" {
		format = "csv"
	}

	sortClause := " | sort by (id) asc"
	if lim, err := strconv.Atoi(p["limit"]); err == nil && lim > 0 {
		sortClause += " limit " + strconv.Itoa(lim)
	}
	qStr := strings.TrimSpace(lqlStar(buildLQL(p)) + sortClause + " | fields " + logColumns)

	var (
		mu      sync.Mutex
		started bool
		buf     *bufio.Writer
		cw      *csv.Writer
		jsonN   int
	)

	// Headers are deferred until the query proves it can run, so failures
	// before the first row still return a proper 500.
	begin := func() {
		started = true
		w.Header().Set("Content-Disposition",
			`attachment; filename="`+exportFilename(p, format)+`"`)
		buf = bufio.NewWriterSize(w, 64*1024)
		switch format {
		case "csv":
			w.Header().Set("Content-Type", "text/csv")
			cw = csv.NewWriter(buf)
			cw.Write([]string{"id", "received_at", "ts", "host", "app", "procid",
				"facility", "severity", "proto", "src_ip", "message"})
		case "json":
			w.Header().Set("Content-Type", "application/json")
			buf.WriteString("[\n")
		default:
			w.Header().Set("Content-Type", "text/plain")
		}
	}
	finish := func() {
		if format == "csv" {
			cw.Flush()
		} else if format == "json" {
			buf.WriteString("\n]\n")
		}
		buf.Flush()
	}

	qErr := s.db.runQuery(ctx, qStr, func(blk *logstorage.DataBlock) {
		entries := blockEntries(blk)
		if len(entries) == 0 {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !started {
			begin()
		}
		for i := range entries {
			e := &entries[i]
			switch format {
			case "csv":
				tsStr := ""
				if e.Ts != nil {
					tsStr = *e.Ts
				}
				cw.Write([]string{strconv.FormatInt(e.ID, 10),
					strconv.FormatFloat(e.ReceivedAt, 'f', -1, 64), tsStr,
					e.Host, e.App, e.Procid, strconv.Itoa(e.Facility),
					strconv.Itoa(e.Severity), e.Proto, e.SrcIP, e.Message})
			case "json":
				if jsonN > 0 {
					buf.WriteString(",\n")
				}
				data, _ := json.Marshal(e)
				buf.Write(data)
				jsonN++
			default:
				ts := ""
				if e.Ts != nil {
					ts = *e.Ts
				} else {
					ts = time.UnixMicro(int64(e.ReceivedAt * 1e6)).UTC().Format("2006-01-02T15:04:05Z")
				}
				fmt.Fprintf(buf, "%s %s %s %s %s\n", ts, sevName(e.Severity), e.Host, e.App, e.Message)
			}
		}
		buf.Flush() // per block: keep the response memory flat
	})

	mu.Lock()
	defer mu.Unlock()
	if qErr == nil || started {
		if !started {
			begin() // zero matches: well-formed empty payload
		}
		finish()
	}
	if qErr != nil {
		if started {
			log.Printf("export: %v", qErr) // headers sent; stream truncated
		} else {
			s.errResp(w, qErr.Error(), 500)
		}
	}
}

// exportFilename builds download names like
// "loghall_web01_20260927-1500_20260927-1600.csv" or "loghall_all.csv".
func exportFilename(p map[string]string, format string) string {
	ext := "log"
	switch format {
	case "csv":
		ext = "csv"
	case "json":
		ext = "json"
	}
	parts := []string{"loghall"}
	if h := p["host"]; h != "" {
		parts = append(parts, fileNameSanitize(h))
	}
	sv, errS := strconv.ParseFloat(p["since"], 64)
	uv, errU := strconv.ParseFloat(p["until"], 64)
	if errS == nil && errU == nil && uv >= sv {
		const layout = "20060102-1504"
		parts = append(parts,
			time.Unix(int64(sv), 0).UTC().Format(layout)+"_"+
				time.Unix(int64(uv), 0).UTC().Format(layout))
	} else {
		parts = append(parts, "all")
	}
	return strings.Join(parts, "_") + "." + ext
}

// fileNameSanitize keeps download names filesystem-safe on any OS.
func fileNameSanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		}
		return '-'
	}, s)
}

// ── main ──

// waitTimeout runs wait and reports whether it returned within d.
func waitTimeout(wait func(), d time.Duration) bool {
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// waitUntil polls cond every 20ms and reports whether it held within d.
func waitUntil(cond func() bool, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}

// defaultCacheMemory caps logstorage caches. The library otherwise sizes
// them to 60% of *host* RAM (not the container's), e.g. 40 GB on a 64 GB
// NAS shared with other services. Override with CACHE_MEMORY (e.g. "1GiB")
// or the -memory.allowedBytes / -memory.allowedPercent flags.
const defaultCacheMemory = "512MiB"

func main() {
	// Cache cap: set the library's flag default before parsing, so an
	// explicit command-line flag still wins.
	if err := flag.Set("memory.allowedBytes", envStr("CACHE_MEMORY", defaultCacheMemory)); err != nil {
		log.Printf("CACHE_MEMORY: %v (using library default)", err)
	}
	// VictoriaMetrics libs (logstorage caches/sorting) call memory.Allowed(),
	// which panics unless flags were parsed first. go test parses flags
	// implicitly, so this only shows up in the real binary.
	flag.Parse()

	cfg := loadConfig()

	broadcaster := NewBroadcaster()
	db, err := NewDatabase(cfg, broadcaster)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()

	fwd := NewForwarder(func(s, m string) {})
	db.forwarder = fwd
	db.reloadRules(context.Background())

	// load forwarding config from the meta store so it works after restart
	{
		fwdHost := db.meta.GetSetting("forward_host", "")
		fwdPort := 514
		if v := db.meta.GetSetting("forward_port", "514"); v != "" {
			fwdPort, _ = strconv.Atoi(v)
		}
		fwdMinSev := 7
		if v := db.meta.GetSetting("forward_min_severity", "7"); v != "" {
			fwdMinSev, _ = strconv.Atoi(v)
		}
		fwd.Configure(
			db.meta.GetSetting("forward_enabled", "0") == "1",
			fwdHost, fwdPort,
			db.meta.GetSetting("forward_proto", "udp"),
			fwdMinSev,
		)
	}

	// Separate lifetimes: intake (listeners) stops first, writers last.
	listenCtx, stopListeners := context.WithCancel(context.Background())
	defer stopListeners()
	writerCtx, stopWriters := context.WithCancel(context.Background())
	defer stopWriters()

	// start writer workers (needs context for graceful shutdown)
	db.writerLoop(writerCtx)

	_ = db.meta.EventsAdd(eventRow{
		ts: float64(time.Now().UnixNano()) / 1e9, source: "server", level: "info",
		message: "loghall " + buildInfo() + " started",
	})

	// start listeners
	var listenWG sync.WaitGroup
	listenWG.Add(2)
	go func() {
		defer listenWG.Done()
		runUDP(listenCtx, fmt.Sprintf("%s:%d", cfg.Bind, cfg.UDPPort), db)
	}()
	go func() {
		defer listenWG.Done()
		runTCP(listenCtx, fmt.Sprintf("%s:%d", cfg.Bind, cfg.TCPPort), db)
	}()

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
		closing:     make(chan struct{}),
	}

	httpAddr := fmt.Sprintf("%s:%d", cfg.Bind, cfg.HTTPPort)
	httpServer := &http.Server{
		Addr:              httpAddr,
		Handler:           api,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	httpServer.RegisterOnShutdown(func() { close(api.closing) })
	go func() {
		log.Printf("HTTP listening on %s", httpAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("http: %v", err)
		}
	}()

	fmt.Printf("loghall %s\n", buildInfo())
	fmt.Printf("  syslog  udp://%s:%d  tcp://%s:%d\n", cfg.Bind, cfg.UDPPort, cfg.Bind, cfg.TCPPort)
	fmt.Printf("  web ui  http://%s:%d", cfg.Bind, cfg.HTTPPort)
	if cfg.UIPassword != "" {
		fmt.Print("  (basic auth enabled)")
	} else {
		fmt.Print("  (WARNING: UI_PASSWORD not set - UI is open to the network)")
	}
	fmt.Println()
	fmt.Printf("  data    %s  retention=%dd\n", cfg.DataDir, cfg.RetentionDays)

	// signal handling
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	fmt.Println("shutting down...")
	t0 := time.Now()

	// 1. Close intake first. Listeners read for intakeDrainGrace more so
	// data the kernel already received is accepted, then return. Only after
	// that can "queue empty" mean "everything accepted is persisted" —
	// draining while listeners still accept lost the tail on every restart.
	stopListeners()
	if !waitTimeout(listenWG.Wait, 5*time.Second) {
		log.Printf("shutdown: listeners did not stop within 5s")
	}

	// 2. Let the writers empty the queue while they are still running.
	if !waitUntil(func() bool {
		return len(db.queue) == 0 && atomic.LoadInt64(&db.writeInFlight) == 0
	}, 25*time.Second) {
		log.Printf("shutdown: write queue not drained (queue=%d inflight=%d)",
			len(db.queue), atomic.LoadInt64(&db.writeInFlight))
	}

	// 3. Stop the writers (they flush whatever is left) and wait for them:
	// alerts and forwarded messages are produced by writers.
	stopWriters()
	if !waitTimeout(db.writerWG.Wait, 10*time.Second) {
		log.Printf("shutdown: writers did not stop within 10s")
	}

	// 4. Downstream queues: alerts, events (flushed every 5s), forwarder.
	if !waitUntil(func() bool {
		return len(db.alertChan) == 0 && len(db.eventQueue) == 0 && len(db.forwarder.queue) == 0
	}, 8*time.Second) {
		log.Printf("shutdown: downstream queues not drained (alerts=%d events=%d fwd=%d)",
			len(db.alertChan), len(db.eventQueue), len(db.forwarder.queue))
	}
	log.Printf("shutdown: intake closed and queues drained in %s", time.Since(t0).Round(time.Millisecond))

	// 5. Bounded HTTP shutdown. SSE streams end via api.closing; anything
	// still stuck after 5s is force-closed so db.Close() always runs.
	shStart := time.Now()
	shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := httpServer.Shutdown(shCtx); err != nil {
		log.Printf("http shutdown: %v — force closing connections", err)
		_ = httpServer.Close()
	}
	shCancel()
	log.Printf("http stopped in %s", time.Since(shStart).Round(time.Millisecond))
}
