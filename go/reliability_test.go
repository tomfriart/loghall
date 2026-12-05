package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// freePort returns a currently unused localhost port for the given network.
func freePort(t *testing.T, network string) string {
	t.Helper()
	switch network {
	case "udp":
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	default:
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
}

func waitRows(t *testing.T, db *Database, filter string, want int64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		n := db.countQuery(context.Background(), filter)
		if n == want {
			return
		}
		if n > want || time.Now().After(deadline) {
			t.Fatalf("%s: %d rows, want %d", filter, n, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestTCPShutdownKeepsBufferedMessages: a sender still connected when
// shutdown starts must have everything it already sent ingested, and
// runTCP must return promptly (not after the 10 min idle timeout).
func TestTCPShutdownKeepsBufferedMessages(t *testing.T) {
	db := testDB(t)
	addr := freePort(t, "tcp")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { runTCP(ctx, addr, db); close(done) }()

	var conn net.Conn
	var err error
	for i := 0; i < 100; i++ {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const n = 500
	for i := 0; i < n; i++ {
		fmt.Fprintf(conn, "<14>1 2026-12-05T10:00:00Z tcphost app - - - tcp msg %d\n", i)
	}
	// last frame without trailing newline: must still be ingested on close
	fmt.Fprintf(conn, "<14>1 2026-12-05T10:00:00Z tcphost app - - - tcp tail")
	time.Sleep(100 * time.Millisecond) // let the bytes reach the server socket

	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runTCP did not return after shutdown with an open session")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("runTCP took %s to stop", d)
	}
	waitRows(t, db, `host:"tcphost"`, n+1)

	// intake is closed: new connections are refused
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("listener still accepting after shutdown")
	}
}

// TestUDPShutdownDrainsKernelBuffer: datagrams already received by the
// kernel when shutdown starts are ingested, and runUDP returns.
func TestUDPShutdownDrainsKernelBuffer(t *testing.T) {
	db := testDB(t)
	addr := freePort(t, "udp")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { runUDP(ctx, addr, db); close(done) }()
	time.Sleep(100 * time.Millisecond) // listener up

	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const n = 300
	for i := 0; i < n; i++ {
		fmt.Fprintf(c, "<14>1 2026-12-05T10:00:00Z udphost app - - - udp msg %d", i)
	}
	cancel() // immediately: some datagrams are still in the kernel buffer
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runUDP did not return after shutdown")
	}
	waitRows(t, db, `host:"udphost"`, n)
}

// TestTotalLogsIsLive: the stored-row total comes from storage, follows
// deletes, and /api/stats reports it.
func TestTotalLogsIsLive(t *testing.T) {
	db := testDB(t)
	seedLogs(t, db,
		syslogLine(14, "2026-12-05T10:00:00Z", "keep", "app", "a"),
		syslogLine(14, "2026-12-05T10:00:01Z", "keep", "app", "b"),
		syslogLine(14, "2026-12-05T10:00:02Z", "gone", "app", "c"),
	)
	if got := db.TotalLogs(context.Background()); got != 3 {
		t.Fatalf("TotalLogs = %d, want 3", got)
	}
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/logs/delete",
		strings.NewReader(`{"host":"gone"}`)))
	if w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(10 * time.Second)
	for db.TotalLogs(context.Background()) != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("TotalLogs after delete = %d, want 2", db.TotalLogs(context.Background()))
		}
		db.invalidateTotal()
		time.Sleep(50 * time.Millisecond)
	}
	w = httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/stats", nil))
	if !strings.Contains(w.Body.String(), `"total":2`) {
		t.Fatalf("stats total: %s", w.Body.String())
	}
}

// TestAlertCarriesLogID: alerts reference the log row that triggered them.
func TestAlertCarriesLogID(t *testing.T) {
	db := testDB(t)
	if _, err := db.meta.RulesAdd(rule{Name: "boom", Enabled: 1, Pattern: "boom", MaxSeverity: 7}); err != nil {
		t.Fatal(err)
	}
	if err := db.reloadRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	seedLogs(t, db, syslogLine(11, "2026-12-05T10:00:00Z", "h", "app", "it went boom"))
	logs, err := db.queryLogs(context.Background(), map[string]string{"host": "h"}, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("logs: %v %v", logs, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		alerts, _ := db.meta.AlertsList(10)
		if len(alerts) == 1 {
			if alerts[0].LogID != logs[0].ID || alerts[0].LogID == 0 {
				t.Fatalf("alert log_id = %d, log id = %d", alerts[0].LogID, logs[0].ID)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("alerts: %v", alerts)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestStreamEndsOnShutdown: http.Server.Shutdown must not wait for open
// SSE streams to hit its timeout.
func TestStreamEndsOnShutdown(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, version: "test", broadcaster: db.broadcaster, closing: make(chan struct{})}
	srv := &http.Server{Handler: api}
	srv.RegisterOnShutdown(func() { close(api.closing) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/api/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	if _, err := resp.Body.Read(buf); err != nil { // ": connected"
		t.Fatal(err)
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v after %s", err, time.Since(start))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown took %s with an open stream", d)
	}
}
