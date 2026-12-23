package main

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func tcpForwarder(t *testing.T, ln net.Listener) *Forwarder {
	t.Helper()
	f := NewForwarder(nil)
	a := ln.Addr().(*net.TCPAddr)
	f.Configure(true, a.IP.String(), a.Port, "tcp", 7)
	t.Cleanup(func() { f.Configure(false, "", 0, "tcp", 7) })
	return f
}

// lineCollector gathers the lines received over any number of connections.
type lineCollector struct {
	mu    sync.Mutex
	lines map[string]int
}

func (c *lineCollector) read(conn net.Conn, max int) {
	sc := bufio.NewScanner(conn)
	sc.Buffer(nil, 1<<20)
	for n := 0; (max == 0 || n < max) && sc.Scan(); n++ {
		c.mu.Lock()
		c.lines[sc.Text()]++
		c.mu.Unlock()
	}
}

func (c *lineCollector) has(s string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lines[s] > 0
}

// A target that accepts the connection but stops reading used to block the
// forwarder forever: the queue filled, messages were dropped, and no error
// was shown.
func TestForwarderRecoversFromAStalledTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := &lineCollector{lines: map[string]int{}}
	go func() {
		stalled, err := ln.Accept()
		if err != nil {
			return
		}
		defer stalled.Close() // accepted, never read
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go c.read(conn, 0)
		}
	}()
	f := NewForwarder(nil)
	f.writeTimeout = 300 * time.Millisecond
	a := ln.Addr().(*net.TCPAddr)
	f.Configure(true, a.IP.String(), a.Port, "tcp", 7)
	t.Cleanup(func() { f.Configure(false, "", 0, "tcp", 7) })

	big := strings.Repeat("x", 60_000)
	for i := 0; i < 400; i++ { // more than the socket buffers hold
		f.Feed(&logEntry{Raw: big})
	}
	f.Feed(&logEntry{Raw: "last message"})
	if !waitUntil(func() bool { return f.Stats()["last_error"] != "" || c.has("last message") }, 10*time.Second) {
		t.Fatalf("stalled target not noticed: %v", f.Stats())
	}
	if !waitUntil(func() bool { return c.has("last message") }, 15*time.Second) {
		t.Fatalf("forwarding did not resume on a new connection: %v", f.Stats())
	}
}

// When the target closes the connection (a restart), the next message was
// written into the dead connection and lost without being counted.
func TestForwarderLosesNothingWhenTheTargetReconnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := &lineCollector{lines: map[string]int{}}
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		c.read(conn, 1)
		conn.Close()
		close(closed)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go c.read(conn, 0)
		}
	}()
	f := tcpForwarder(t, ln)
	f.Feed(&logEntry{Raw: "m0"})
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("first message not delivered")
	}
	time.Sleep(100 * time.Millisecond)
	for i := 1; i <= 5; i++ {
		f.Feed(&logEntry{Raw: fmt.Sprintf("m%d", i)})
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i <= 5; i++ {
		m := fmt.Sprintf("m%d", i)
		if !waitUntil(func() bool { return c.has(m) }, 5*time.Second) {
			t.Errorf("%s never arrived", m)
		}
	}
}
