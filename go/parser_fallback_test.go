package main

import (
	"strings"
	"testing"
)

// Messages without a standard header went through a search limited to the
// first 200 characters, and only that part was stored.
func TestLongMessagesWithoutTimestampAreKeptWhole(t *testing.T) {
	tail := strings.Repeat("0123456789", 40) + " END"
	for _, c := range []struct{ raw, app, pid, msg string }{
		{"<13>myapp[42]: " + tail, "myapp", "42", tail},
		{"<13>myapp: " + tail, "myapp", "", tail},
		{"myapp: " + tail, "myapp", "", tail},
		{"<13>myapp[42] " + tail, "myapp", "42", tail},
	} {
		e := parseSyslog(c.raw, "10.0.0.1")
		if e.App != c.app || e.Procid != c.pid || e.Message != c.msg {
			t.Errorf("%.30q…: app=%q pid=%q message has %d chars, want app=%q pid=%q %d chars",
				c.raw, e.App, e.Procid, len(e.Message), c.app, c.pid, len(c.msg))
		}
	}
}

// Text in front of something that looks like an app name is part of the
// message.
func TestTextBeforeTheTagIsKept(t *testing.T) {
	for _, c := range []struct{ raw, app, msg string }{
		{"<13>Error talking to db01: connection refused", "db01", "Error talking to db01: connection refused"},
		{"some garbage before sshd[1234]: actual message", "sshd", "some garbage before sshd[1234]: actual message"},
	} {
		e := parseSyslog(c.raw, "10.0.0.1")
		if e.App != c.app || e.Message != c.msg {
			t.Errorf("%q: app=%q message=%q, want app=%q message=%q", c.raw, e.App, e.Message, c.app, c.msg)
		}
	}
}

func TestISOTimestampWithTagWithoutColon(t *testing.T) {
	e := safeParse("2026-12-23T10:00:00Z web01 cron[77] job started", "10.0.0.1")
	if e.Host != "web01" || e.App != "cron" || e.Procid != "77" || e.Message != "job started" || e.Ts == nil {
		t.Fatalf("host=%q app=%q pid=%q message=%q ts=%v", e.Host, e.App, e.Procid, e.Message, deref(e.Ts))
	}
	// the tag must start the text; otherwise nothing may be cut off
	e = safeParse("2026-12-23T10:00:00Z web01 restarted cron[77] twice", "10.0.0.1")
	if e.Host != "web01" || !strings.Contains(e.App+" "+e.Message, "restarted cron[77] twice") {
		t.Fatalf("host=%q app=%q message=%q", e.Host, e.App, e.Message)
	}
}
