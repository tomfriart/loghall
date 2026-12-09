package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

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
