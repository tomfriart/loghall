package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ── notifications ──
//
// New alerts (not repeats, see alertRow2) are POSTed to notify_url:
//   json   {"source":"loghall","alerts":[…]}
//   ntfy   plain-text body, Title/Priority/Tags headers (ntfy.sh topic URL)
//   gotify {"title","message","priority"} (URL with ?token=<app token>)

var notifyFormats = []string{"json", "ntfy", "gotify"}

type Notifier struct {
	settings func() (url, format string)
	client   *http.Client
	queue    chan []alertRow2
	sent     atomic.Int64
	failed   atomic.Int64
	lastErr  atomic.Pointer[string]
}

func NewNotifier(settings func() (string, string)) *Notifier {
	return &Notifier{settings: settings, client: &http.Client{Timeout: 10 * time.Second},
		queue: make(chan []alertRow2, 100)}
}

// Notify queues opened alerts for delivery (dropped when the queue is full
// or no URL is set).
func (n *Notifier) Notify(alerts []alertRow2) {
	if len(alerts) == 0 {
		return
	}
	if u, _ := n.settings(); u == "" {
		return
	}
	select {
	case n.queue <- alerts:
	default:
		n.fail(fmt.Errorf("notification queue full, %d alerts not sent", len(alerts)))
	}
}

// run delivers queued notifications until stop is closed.
func (n *Notifier) run(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case alerts := <-n.queue:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := n.Send(ctx, alerts); err != nil {
				log.Printf("notify: %v", err)
			}
			cancel()
		}
	}
}

func (n *Notifier) fail(err error) {
	n.failed.Add(1)
	msg := time.Now().UTC().Format(time.RFC3339) + " " + err.Error()
	n.lastErr.Store(&msg)
}

func (n *Notifier) Stats() map[string]interface{} {
	u, f := n.settings()
	last := ""
	if p := n.lastErr.Load(); p != nil {
		last = *p
	}
	return map[string]interface{}{"url": u, "format": f, "sent": n.sent.Load(),
		"failed": n.failed.Load(), "last_error": last}
}

// Send delivers one notification for alerts now.
func (n *Notifier) Send(ctx context.Context, alerts []alertRow2) error {
	u, format := n.settings()
	if u == "" {
		return fmt.Errorf("no notification URL set")
	}
	var resp *http.Response
	req, err := buildNotification(ctx, u, format, alerts)
	if err == nil {
		resp, err = n.client.Do(req)
	}
	if err != nil {
		// *url.Error repeats the whole address, secrets included
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		err = fmt.Errorf("notify %s: %w", redactURL(u), err)
		n.fail(err)
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode/100 != 2 {
		err := fmt.Errorf("notify %s: HTTP %d %s", redactURL(u), resp.StatusCode, strings.TrimSpace(string(body)))
		n.fail(err)
		return err
	}
	n.sent.Add(1)
	return nil
}

func notifyPriority(format string, sev int) string {
	switch format {
	case "ntfy": // 1..5
		switch {
		case sev <= 2:
			return "5"
		case sev == 3:
			return "4"
		case sev == 4:
			return "3"
		}
		return "2"
	default: // gotify 0..10
		switch {
		case sev <= 2:
			return "8"
		case sev == 3:
			return "6"
		case sev == 4:
			return "4"
		}
		return "2"
	}
}

func notifyText(alerts []alertRow2) (title, body string) {
	worst := 7
	for _, a := range alerts {
		worst = min(worst, a.Severity)
	}
	if len(alerts) == 1 {
		title = fmt.Sprintf("loghall: %s on %s", alerts[0].RuleName, alerts[0].Host)
	} else {
		title = fmt.Sprintf("loghall: %d new alerts", len(alerts))
	}
	var b strings.Builder
	for i, a := range alerts {
		if i == 10 {
			fmt.Fprintf(&b, "…and %d more\n", len(alerts)-10)
			break
		}
		src := a.Host
		if a.App != "" {
			src += "/" + a.App
		}
		fmt.Fprintf(&b, "[%s] %s: %s\n", sevName(a.Severity), src, a.Message)
	}
	return title, strings.TrimSpace(b.String())
}

func buildNotification(ctx context.Context, u, format string, alerts []alertRow2) (*http.Request, error) {
	worst := 7
	for _, a := range alerts {
		worst = min(worst, a.Severity)
	}
	title, text := notifyText(alerts)
	var body []byte
	ctype := "application/json"
	switch format {
	case "ntfy":
		body, ctype = []byte(text), "text/plain; charset=utf-8"
	case "gotify":
		prio, _ := strconv.Atoi(notifyPriority(format, worst))
		body, _ = json.Marshal(map[string]interface{}{"title": title, "message": text, "priority": prio})
	default: // json
		out := make([]map[string]interface{}, 0, len(alerts))
		for _, a := range alerts {
			out = append(out, map[string]interface{}{"id": a.ID, "rule": a.RuleName, "host": a.Host,
				"app": a.App, "severity": a.Severity, "message": a.Message, "log_id": a.LogID,
				"created_at": a.CreatedAt, "count": a.Count})
		}
		body, _ = json.Marshal(map[string]interface{}{"source": "loghall", "alerts": out})
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "loghall/"+VERSION)
	if format == "ntfy" {
		req.Header.Set("Title", title)
		req.Header.Set("Priority", notifyPriority(format, worst))
		if worst <= 3 {
			req.Header.Set("Tags", "rotating_light")
		} else {
			req.Header.Set("Tags", "warning")
		}
	}
	return req, nil
}

// validNotifyURL accepts an absolute http(s) URL ("" disables notifications).
func validNotifyURL(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(s) > 2048 {
		return fmt.Errorf("notify_url must be an http:// or https:// URL")
	}
	return nil
}

// redactURL keeps only the server's address for error messages: secrets can
// be in the user info, the query (Gotify) or the path (ntfy, Discord, Slack).
func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}
