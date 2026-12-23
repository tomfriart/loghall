package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	syslog "github.com/leodido/go-syslog/v4"
	"github.com/leodido/go-syslog/v4/auto"
	"github.com/leodido/go-syslog/v4/ciscoios"
	"github.com/leodido/go-syslog/v4/rfc3164"
	"github.com/leodido/go-syslog/v4/rfc5424"
)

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
	Raw        string                 `json:"-"` // the received line; not sent to clients (doubles the payload)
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
			} else if loc := tagNoColonRe.FindStringSubmatchIndex(rest); loc != nil && loc[0] == 0 {
				// tag[pid] without colon
				e.App = rest[loc[2]:loc[3]]
				e.Procid = rest[loc[4]:loc[5]]
				e.Message = strings.TrimSpace(rest[loc[1]:])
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
		head := raw[:min(200, len(raw))]
		// tag[pid]: or tag: at the start, then tag[pid], then "tag: " anywhere
		loc := tagRe.FindStringSubmatchIndex(head)
		if loc != nil {
			loc[1] = loc[6] // up to where the message starts
		} else if loc = tagNoColonRe.FindStringSubmatchIndex(head); loc == nil {
			loc = tagColonRe.FindStringSubmatchIndex(head)
		}
		if loc != nil {
			e.App = raw[loc[2]:loc[3]]
			if len(loc) > 4 && loc[4] >= 0 {
				e.Procid = raw[loc[4]:loc[5]]
			}
			// Only the tag is searched for in the first 200 chars; the message
			// is the whole rest. With text in front of the tag, the tag is part
			// of the message, and e.Message (all but the <PRI>) stays as it is.
			if pri := len(raw) - len(e.Message); strings.TrimSpace(raw[pri:loc[0]]) == "" {
				e.Message = strings.TrimSpace(strings.TrimLeft(raw[loc[1]:], ": "))
			}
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

// deviceLoc is the time zone of BSD (RFC 3164) timestamps, which carry no
// zone or year: the "tz" setting, else the server's local zone (TZ).
var deviceLoc atomic.Pointer[time.Location]

func setDeviceLocation(loc *time.Location) {
	if loc == nil {
		loc = time.Local
	}
	deviceLoc.Store(loc)
}

func deviceLocation() *time.Location {
	if l := deviceLoc.Load(); l != nil {
		return l
	}
	return time.Local
}

// bsdTime places a BSD wall-clock time in the device zone, in the year
// that puts it closest to now.
func bsdTime(mon time.Month, day, hour, minute, sec, nsec int) time.Time {
	loc := deviceLocation()
	now := time.Now().In(loc)
	return fixBSDYear(time.Date(now.Year(), mon, day, hour, minute, sec, nsec, loc), now)
}

// fixBSDYear moves t (built with now's year) to the previous or next year
// when that is closer to now: "Dec 31 23:59:59" received just after New
// Year belongs to last year, "Jan 1 00:00:01" from a device whose clock
// runs ahead of ours on Dec 31 to next year.
func fixBSDYear(t, now time.Time) time.Time {
	best, bestD := t, absDur(t.Sub(now))
	for _, dy := range []int{-1, 1} {
		c := time.Date(t.Year()+dy, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
		if d := absDur(c.Sub(now)); d < bestD {
			best, bestD = c, d
		}
	}
	return best
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// formatTsZone renders a time as RFC 3339 with a numeric offset.
func formatTsZone(t time.Time) string {
	return t.Format("2006-01-02T15:04:05.999999999-07:00")
}

// formatBSDTs renders an RFC 3164 timestamp parsed by the strict parser:
// its wall clock is the device's, so it is placed in the device zone.
func formatBSDTs(t *time.Time) string {
	return formatTsZone(bsdTime(t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond()))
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
	clock, err := time.Parse("15:04:05", timeStr)
	if err != nil || day < 1 || day > 31 {
		year := time.Now().In(deviceLocation()).Year()
		return fmt.Sprintf("%04d-%02d-%02dT%s+00:00", year, mon, day, timeStr)
	}
	return formatTsZone(bsdTime(time.Month(mon), day, clock.Hour(), clock.Minute(), clock.Second(), clock.Nanosecond()))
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
