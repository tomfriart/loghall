package main

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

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
