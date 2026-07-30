package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	runtime.GOMAXPROCS(runtime.NumCPU())
	target := flag.String("target", "127.0.0.1", "target host")
	udpPort := flag.Int("udp", 5514, "UDP port")
	webPort := flag.Int("web", 8080, "web port")
	hosts := flag.Int("hosts", 8, "number of simulated hosts")
	rate := flag.Int("rate", 40000, "total messages/sec")
	duration := flag.Int("duration", 30, "test duration in seconds")
	flag.Parse()

	totalRate := *rate
	perHost := totalRate / *hosts
	sec := time.Duration(*duration) * time.Second

	fmt.Printf("Multi-host burst test: %d hosts x %d msg/s = %d msg/s for %ds\n",
		*hosts, perHost, totalRate, *duration)

	var totalSent int64
	var wg sync.WaitGroup

	start := time.Now()
	deadline := start.Add(sec)

	// Use multiple goroutines per host for high rates
	socksPerHost := 1
	if perHost > 5000 {
		socksPerHost = 4
	}
	totalSocks := *hosts * socksPerHost

	for s := 0; s < totalSocks; s++ {
		wg.Add(1)
		go func(sockID int) {
			defer wg.Done()
			hostID := (sockID / socksPerHost) + 1
			hostName := fmt.Sprintf("host-%02d.example.com", hostID)
			msg := fmt.Sprintf("<134>1 2026-07-30T12:00:00Z %s app 1234 - - test message %d from %s\n",
				hostName, sockID, hostName)
			msgBytes := []byte(msg)

			addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", *target, *udpPort))
			if err != nil {
				fmt.Fprintf(os.Stderr, "resolve: %v\n", err)
				return
			}

			conn, err := net.DialUDP("udp", nil, addr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "dial: %v\n", err)
				return
			}
			defer conn.Close()

			// Increase send buffer
			conn.SetWriteBuffer(4 * 1024 * 1024)

			ratePerSock := perHost / socksPerHost
			interval := time.Second / time.Duration(ratePerSock)
			if ratePerSock <= 5000 {
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for time.Now().Before(deadline) {
					<-ticker.C
					conn.Write(msgBytes)
					atomic.AddInt64(&totalSent, 1)
				}
			} else {
				batchSize := ratePerSock / 10
				if batchSize > 2000 {
					batchSize = 2000
				}
				batchInterval := time.Duration(batchSize) * interval
				for time.Now().Before(deadline) {
					t0 := time.Now()
					for i := 0; i < batchSize; i++ {
						conn.Write(msgBytes)
						atomic.AddInt64(&totalSent, 1)
					}
					elapsed := time.Since(t0)
					if elapsed < batchInterval {
						time.Sleep(batchInterval - elapsed)
					}
				}
			}
		}(s)
	}

	// monitor goroutine
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		fmt.Println()
		fmt.Printf(" %4s  %10s  %10s  %7s  %10s  %10s\n", "sec", "sent", "stored", "queue", "stored/s", "queue_depth")
		fmt.Printf(" %s\n", "----------------------------------------------------------------------")

		var prevStored int64
		for i := 1; time.Now().Before(deadline.Add(time.Second)); i++ {
			<-ticker.C
			sent := atomic.LoadInt64(&totalSent)

			stored, qlen := queryStats(*target, *webPort)
			deltaStored := stored - prevStored
			prevStored = stored

			fmt.Printf(" %4d  %10d  %10d  %7d  %10d  %10d\n",
				i, sent, stored, qlen, deltaStored, qlen)
		}
	}()

	wg.Wait()
	time.Sleep(500 * time.Millisecond)
	stored, qlen := queryStats(*target, *webPort)
	elapsed := time.Since(start).Seconds()
	sent := atomic.LoadInt64(&totalSent)

	fmt.Printf("----------------------------------------------------------------------\n")
	fmt.Printf("RESULT: sent=%d  stored=%d  queue=%d  elapsed=%.1fs  send_rate=%d/s  store_rate=%d/s  efficiency=%.1f%%  hosts=%d\n",
		sent, stored, qlen, elapsed, int(float64(sent)/elapsed), int(float64(stored)/elapsed),
		float64(stored)/float64(sent)*100, *hosts)
}

func queryStats(host string, port int) (stored int64, queue int) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 1*time.Second)
	if err != nil {
		return 0, 0
	}
	defer conn.Close()

	fmt.Fprintf(conn, "GET /api/stats HTTP/1.0\r\nHost: %s:%d\r\n\r\n", host, port)

	buf := make([]byte, 65535)
	n, _ := conn.Read(buf)
	if n == 0 {
		return 0, 0
	}

	data := string(buf[:n])
	stored = extractJSONInt(data, `"total"`)
	queue = int(extractJSONInt(data, `"queue_depth"`))
	return
}

func extractJSONInt(json, key string) int64 {
	idx := findStr(json, key)
	if idx < 0 {
		return 0
	}
	start := idx
	for start < len(json) && json[start] != ':' {
		start++
	}
	start++
	for start < len(json) && json[start] == ' ' {
		start++
	}
	end := start
	for end < len(json) && json[end] >= '0' && json[end] <= '9' {
		end++
	}
	if end == start {
		return 0
	}
	var val int64
	for i := start; i < end; i++ {
		val = val*10 + int64(json[i]-'0')
	}
	return val
}

func findStr(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
