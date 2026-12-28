package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // time zones for the tz setting, also in a scratch image
)

// VERSION is the release version. To release: raise it here, push to main,
// then push the tag v<VERSION>, which publishes the image under that number.
// BUILD_NUM and BUILD_DATE are stamped at build time via -ldflags (see
// Dockerfile.go):
//
//	-X main.BUILD_NUM=<epoch-seconds> -X main.BUILD_DATE=<RFC3339 UTC>
//
// Untamped dev builds report "dev" with an empty date.
var (
	VERSION    = "4.1.0"
	BUILD_NUM  = "dev"
	BUILD_DATE = ""
	// processStart feeds /api/health uptime for 24/7 monitoring.
	processStart = time.Now()
)

// buildInfo renders "v4.1.0 (build 1790…, 2026-09-27T12:00:00Z)" for the
// banner, startup event, and logs. Short form when unstamped.
func buildInfo() string {
	s := "v" + VERSION + " (build " + BUILD_NUM
	if BUILD_DATE != "" {
		s += ", " + BUILD_DATE
	}
	return s + ")"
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
	// Started as root: hand the data folder to PUID:PGID and drop root
	// before anything is opened.
	if err := switchUser(cfg); err != nil {
		log.Fatalf("user: %v", err)
	}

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
		f := db.forwardSettings()
		fwd.Configure(f.enabled, f.host, f.port, f.proto, f.minSev)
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
	if cfg.UIPassword == defaultUIPassword {
		fmt.Print("  (WARNING: login uses the default password - set UI_PASSWORD)")
		db.LogEvent("server", "warning", "the web UI still uses the default password; set UI_PASSWORD")
	} else if cfg.UIPassword != "" {
		fmt.Print("  (basic auth enabled)")
	} else {
		fmt.Print("  (WARNING: login disabled - UI is open to the network)")
		db.LogEvent("server", "warning", "the web UI has no login (UI_LOGIN=off): anyone on the network can read and delete logs")
	}
	fmt.Println()
	fmt.Printf("  data    %s  retention=%dd\n", cfg.DataDir, db.RetentionDays())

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
	if !waitUntil(func() bool { return db.Pending() == 0 }, 25*time.Second) {
		log.Printf("shutdown: write queue not drained (%d messages pending)", db.Pending())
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
