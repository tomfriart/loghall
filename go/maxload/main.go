// maxload floods a loghall instance to measure its maximum sustained
// ingest rate (messages/second and messages/minute).
//
// TCP: large pre-built chunks over N connections — the server applies
//
//	backpressure, so the send rate equals the rate it can parse.
//
// UDP: one message per datagram (server treats each datagram as one
//
//	message) over M sockets, unbounded flood; kernel drops the excess,
//	so the server-side stored counter is the truth.
//
// Live sampling uses cheap /api/health; /api/stats (which runs
// aggregations) is called once before and once after the run.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type healthResp struct {
	OK         bool  `json:"ok"`
	Queue      int64 `json:"queue"`
	Dropped    int64 `json:"dropped"`
	HeapMB     int64 `json:"heap_mb"`
	Goroutines int   `json:"goroutines"`
}

type statsResp struct {
	Total      int64 `json:"total"`
	Dropped    int64 `json:"dropped"`
	QueueDepth int64 `json:"queue_depth"`
}

var httpClient = &http.Client{Timeout: 3 * time.Second}

func fetchHealth(web string) (healthResp, error) {
	var h healthResp
	r, err := httpClient.Get("http://" + web + "/api/health")
	if err != nil {
		return h, err
	}
	defer r.Body.Close()
	return h, json.NewDecoder(r.Body).Decode(&h)
}

func fetchStats(web string) (statsResp, error) {
	var s statsResp
	r, err := httpClient.Get("http://" + web + "/api/stats")
	if err != nil {
		return s, err
	}
	defer r.Body.Close()
	return s, json.NewDecoder(r.Body).Decode(&s)
}

// buildLine returns a fixed-width line with a 10-digit zero-padded seq
// field starting at digitStart.
func buildLine(workerID int) (line []byte, digitStart int) {
	const width = 160
	base := fmt.Sprintf("<134>1 2026-09-30T22:00:00Z bench%02d loadgen 4321 ID99 - max ingest probe seq 0000000000", workerID)
	line = make([]byte, 0, width)
	line = append(line, base...)
	for len(line) < width-1 {
		line = append(line, '.')
	}
	line = append(line, '\n')
	digitStart = -1
	for i := 0; i+10 <= len(line); i++ {
		if string(line[i:i+10]) == "0000000000" {
			digitStart = i
			break
		}
	}
	if digitStart < 0 {
		panic("seq field not found")
	}
	return line, digitStart
}

func setSeq(line []byte, digitStart int, seq int64) {
	for i := digitStart + 9; i >= digitStart; i-- {
		line[i] = byte('0' + seq%10)
		seq /= 10
	}
}

func tcpWorker(id int, addr string, chunkKB int, rate int, start, deadline time.Time, sent *int64, errs *int64) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		atomic.AddInt64(errs, 1)
		fmt.Fprintf(os.Stderr, "tcp dial: %v\n", err)
		return
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}

	line, digitStart := buildLine(id)
	lineLen := len(line)
	nlines := chunkKB * 1024 / lineLen
	chunk := make([]byte, 0, nlines*lineLen)
	for i := 0; i < nlines; i++ {
		chunk = append(chunk, line...)
	}

	perWorkerRate := 0.0
	if rate > 0 {
		perWorkerRate = float64(rate)
	}

	seq := int64(id) * 1_000_000_000
	var mySent int64
	for time.Now().Before(deadline) {
		for i := 0; i < nlines; i++ {
			setSeq(chunk[digitStart+i*lineLen:], 0, seq)
			seq++
		}
		if _, err := conn.Write(chunk); err != nil {
			atomic.AddInt64(errs, 1)
			fmt.Fprintf(os.Stderr, "tcp write: %v\n", err)
			return
		}
		mySent += int64(nlines)
		atomic.AddInt64(sent, int64(nlines))
		if perWorkerRate > 0 {
			target := start.Add(time.Duration(float64(mySent) / perWorkerRate * float64(time.Second)))
			if d := time.Until(target); d > 0 {
				time.Sleep(d)
			}
		}
	}
}

func udpWorker(id int, addr string, rate int, start, deadline time.Time, sent *int64, errs *int64) {
	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err != nil {
		atomic.AddInt64(errs, 1)
		fmt.Fprintf(os.Stderr, "udp dial: %v\n", err)
		return
	}
	defer conn.Close()
	_ = conn.(*net.UDPConn).SetWriteBuffer(4 << 20)

	line, digitStart := buildLine(100 + id)
	perWorkerRate := float64(rate)
	seq := int64(id) * 1_000_000_000
	var mySent int64
	for {
		if mySent%64 == 0 {
			if !time.Now().Before(deadline) {
				return
			}
			if rate > 0 {
				target := start.Add(time.Duration(float64(mySent) / perWorkerRate * float64(time.Second)))
				if d := time.Until(target); d > 0 {
					time.Sleep(d)
				}
			}
		}
		setSeq(line, digitStart, seq)
		if _, err := conn.Write(line); err != nil {
			atomic.AddInt64(errs, 1)
			return
		}
		seq++
		mySent++
		atomic.AddInt64(sent, 1)
	}
}

func main() {
	mode := flag.String("mode", "tcp", "tcp | udp | both")
	addr := flag.String("addr", "127.0.0.1", "server address")
	tcpPort := flag.Int("tcp-port", 5514, "TCP syslog port")
	udpPort := flag.Int("udp-port", 5514, "UDP syslog port")
	web := flag.String("web", "8099", "host:port of HTTP API")
	conns := flag.Int("conns", 8, "TCP connections")
	socks := flag.Int("socks", 8, "UDP sockets")
	tcpRate := flag.Int("tcp-rate", 0, "TCP messages/sec total (0 = unlimited flood)")
	udpRate := flag.Int("udp-rate", 0, "UDP messages/sec total (0 = unlimited flood)")
	duration := flag.Int("duration", 60, "flood duration in seconds")
	chunkKB := flag.Int("chunk-kb", 256, "TCP write chunk size, KiB")
	flag.Parse()

	webAddr := *web
	if !containsColon(webAddr) {
		webAddr = "127.0.0.1:" + webAddr
	}

	base, err := fetchStats(webAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pre-stats: %v (is the server running on %s?)\n", err, webAddr)
		os.Exit(1)
	}
	if base.QueueDepth != 0 || base.Dropped != 0 {
		fmt.Fprintf(os.Stderr, "note: server not idle (queue=%d dropped=%d)\n", base.QueueDepth, base.Dropped)
	}

	var sent, errs int64
	deadline := time.Now().Add(time.Duration(*duration) * time.Second)
	start := time.Now()

	var wg sync.WaitGroup
	runTCP := *mode == "tcp" || *mode == "both"
	runUDP := *mode == "udp" || *mode == "both"
	tcpChunkKB := *chunkKB
	if *tcpRate > 0 && tcpChunkKB > 16 {
		tcpChunkKB = 16 // finer pacing granularity when rate-limited
	}
	if runTCP {
		tcpAddr := fmt.Sprintf("%s:%d", *addr, *tcpPort)
		perWorker := 0
		if *tcpRate > 0 {
			perWorker = *tcpRate / *conns
		}
		for i := 0; i < *conns; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				tcpWorker(id, tcpAddr, tcpChunkKB, perWorker, start, deadline, &sent, &errs)
			}(i)
		}
	}
	if runUDP {
		udpAddr := fmt.Sprintf("%s:%d", *addr, *udpPort)
		perWorker := 0
		if *udpRate > 0 {
			perWorker = *udpRate / *socks
		}
		for i := 0; i < *socks; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				udpWorker(id, udpAddr, perWorker, start, deadline, &sent, &errs)
			}(i)
		}
	}

	fmt.Printf("maxload mode=%s duration=%ds tcp_conns=%d udp_socks=%d chunk=%dKiB tcp_rate=%d udp_rate=%d\n",
		*mode, *duration, *conns, *socks, *chunkKB, *tcpRate, *udpRate)
	fmt.Printf("%4s  %14s  %10s  %7s  %9s  %6s  %5s\n",
		"t", "sent", "sent/s", "queue", "dropped", "heap", "gwr")

	floodEnd := deadline
	prevSent := int64(0)
	idle := 0
	var storedFinal statsResp
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		h, herr := fetchHealth(webAddr)
		now := time.Now()
		s := atomic.LoadInt64(&sent)
		if herr != nil {
			fmt.Fprintf(os.Stderr, "health: %v\n", herr)
		}
		fmt.Printf("%4.0f  %14d  %10d  %7d  %9d  %5d  %5d\n",
			now.Sub(start).Seconds(), s, s-prevSent, h.Queue, h.Dropped, h.HeapMB, h.Goroutines)
		prevSent = s

		if now.After(floodEnd) && h.Queue == 0 {
			idle++
		} else {
			idle = 0
		}
		if idle >= 3 { // queue empty for 3s after flood end: fully drained
			break
		}
		if now.Sub(floodEnd) > 120*time.Second {
			fmt.Fprintln(os.Stderr, "drain timeout (queue still non-empty)")
			break
		}
		<-ticker.C
	}
	drain := time.Since(floodEnd)
	ticker.Stop()

	wg.Wait()

	// settle: writers finish in-flight batches
	time.Sleep(2 * time.Second)
	storedFinal, err = fetchStats(webAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "final stats: %v\n", err)
		os.Exit(1)
	}

	floodSecs := deadline.Sub(start).Seconds()
	stored := storedFinal.Total - base.Total
	storedPerSec := float64(stored) / floodSecs
	storedPerMin := storedPerSec * 60

	fmt.Printf("---------------------------------------------------------------\n")
	fmt.Printf("RESULT mode=%s\n", *mode)
	fmt.Printf("  flood     = %.1fs (+%.1fs drain)\n", floodSecs, drain.Seconds())
	fmt.Printf("  sent      = %d (loadgen)  errors=%d\n", atomic.LoadInt64(&sent), atomic.LoadInt64(&errs))
	fmt.Printf("  stored    = %d (server, all protocols)  base=%d\n", stored, base.Total)
	fmt.Printf("  dropped   = %d (queue-full)  final_queue=%d\n", storedFinal.Dropped-base.Dropped, storedFinal.QueueDepth)
	fmt.Printf("  sustained = %.0f msg/s = %.0f msg/min\n", storedPerSec, storedPerMin)
	out, _ := json.Marshal(map[string]interface{}{
		"mode": *mode, "flood_s": floodSecs, "drain_s": drain.Seconds(),
		"sent": atomic.LoadInt64(&sent), "stored": stored,
		"dropped":     storedFinal.Dropped - base.Dropped,
		"msg_per_sec": int64(storedPerSec), "msg_per_min": int64(storedPerMin),
	})
	fmt.Printf("JSON %s\n", out)
}

func containsColon(s string) bool {
	for _, c := range s {
		if c == ':' {
			return true
		}
	}
	return false
}
