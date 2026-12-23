package main

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// ── database ──

// logStreamFields are the indexed stream fields (host+app); every other
// column is stored as a regular field inside the same logstorage partition.
var logStreamFields = []string{"host", "app"}

type Database struct {
	storage *logstorage.Storage
	meta    *MetaStore
	tenant  logstorage.TenantID
	cfg     config

	// lastStamp is the last receive time handed out, in µs since the epoch.
	// Each accepted message gets a unique, increasing stamp (see stamp); it
	// is the row id and its _time, so id order is time order.
	lastStamp atomic.Int64

	// ingest queue: accepted, not yet parsed messages. Bounded by bytes
	// (queuedBytes <= maxQueueBytes), not by count: a count bound let 1M
	// queued 64 KiB TCP frames take gigabytes. pending counts messages
	// accepted but not yet written (queued + being written).
	queue         chan *rawMsg
	queuedBytes   atomic.Int64
	maxQueueBytes int64
	pending       atomic.Int64
	dropped       atomic.Int64

	// write health: writeErrors counts failed storage writes and rejected
	// rows, rowsLost the rows those failures discarded. writeFailing is set
	// by a failed batch and cleared by the next successful one.
	writeErrors  atomic.Int64
	rowsLost     atomic.Int64
	writeFailing atomic.Bool
	lastWriteErr atomic.Pointer[string]

	alertChan chan []alertRow2

	broadcast   func(string, interface{})
	broadcaster *Broadcaster

	rulesMu    sync.RWMutex
	rulesCache []rule

	forwarder *Forwarder
	notifier  *Notifier

	allow         atomic.Pointer[[]netip.Prefix] // sender allowlist, nil/empty = all
	rejected      atomic.Int64
	retentionDays atomic.Int64 // global retention in effect (settings may change it)

	sevFilterMu    sync.RWMutex
	sevFilterCache map[string]map[int]bool

	eventQueue chan eventRow

	backupRunning atomic.Bool // one backup at a time

	purgeMu  sync.Mutex    // one retention run at a time
	purgeNow chan struct{} // request a retention run (settings changed)

	// cached stored-row total (see TotalLogs)
	totalMu  sync.Mutex
	totalVal int64
	totalAt  time.Time

	// dataBytes caches the data directory size; walking thousands of part
	// files on every Settings request was the slowest call in the UI.
	// Refreshed by sizeLoop; -1 means not computed yet.
	dataBytes   atomic.Int64
	backupBytes atomic.Int64 // size of the backup dir, cached like dataBytes

	// addRows persists a batch (storage.MustAddRows); diskUsage reports the
	// data volume (total, free). Both are fields so tests can simulate a
	// failing disk; they are set once in NewDatabase. backupDiskUsage is
	// diskUsage for the volume the backups go to.
	addRows         func(*logstorage.LogRows)
	diskUsage       func() (total, free int64, err error)
	backupDiskUsage func() (total, free int64, err error)

	// minFreeDisk: below this much free space nothing is stored, see
	// diskHasRoom. storePaused is set while that is the case.
	minFreeDisk                  int64
	diskMu                       sync.Mutex
	diskCheckedAt                time.Time // guarded by diskMu, like the next two
	storedUnchecked, avgRowBytes int64     // see noteStored
	storePaused                  atomic.Bool

	// writeGate: writers hold it shared while adding rows; a backup holds
	// it exclusively while it snapshots (see quiesceWrites).
	writeGate sync.RWMutex

	// shutdown coordination: stopCh signals background loops, the wait groups
	// make Close wait for every goroutine that may still touch storage/meta.
	stopCh   chan struct{}
	stopOnce sync.Once
	loopsWG  sync.WaitGroup
	bgWG     sync.WaitGroup
	writerWG sync.WaitGroup
}

type eventRow struct {
	ts      float64
	source  string
	level   string
	message string
}

type rule struct {
	ID          int
	Name        string
	Enabled     int
	Pattern     string
	IsRegex     int
	MaxSeverity int
	Host        string
	App         string
	CreatedAt   float64
	CooldownS   *int // group repeats within this many seconds; nil = default
	compiledRe  *regexp.Regexp
}

// defaultCooldownS: repeats of a rule on a host within a minute of the
// previous one raise the open alert's count instead of a new alert.
const defaultCooldownS = 60

func (r rule) cooldown() int {
	if r.CooldownS == nil {
		return defaultCooldownS
	}
	return *r.CooldownS
}

// flushInterval is how often rows in memory are written to disk. Each flush
// creates and syncs a set of small files however few rows there are, so this
// decides how much a quiet server wears an SSD. Rows are searchable right
// away; a crash or power cut loses at most the last interval.
const flushInterval = 5 * time.Second

func NewDatabase(cfg config, bCast *Broadcaster) (*Database, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	meta, err := OpenMetaStore(filepath.Join(cfg.DataDir, "meta.db"))
	if err != nil {
		return nil, err
	}

	if v, err := strconv.Atoi(meta.GetSetting("retention_days", "")); err == nil && v > 0 {
		cfg.RetentionDays = v
	}

	stor, err := openStorage(filepath.Join(cfg.DataDir, "logstorage"), &logstorage.StorageConfig{
		// Retention is enforced by our own override-aware purge loop (delete
		// tasks), so the uniform storage-level retention is effectively off.
		Retention:     100 * 365 * 24 * time.Hour,
		FlushInterval: flushInterval,
	})
	if err != nil {
		meta.Close()
		return nil, err
	}

	// A backup cut short by a crash leaves its snapshots behind, and those
	// keep the disk space of logs that are deleted later.
	for _, p := range stor.PartitionSnapshotList() {
		log.Printf("removing leftover backup snapshot %s", p)
		if err := stor.PartitionSnapshotDelete(p); err != nil {
			log.Printf("leftover snapshot: %v", err)
		}
	}

	tid, err := logstorage.ParseTenantID("0:0")
	if err != nil {
		stor.MustClose()
		meta.Close()
		return nil, fmt.Errorf("tenant id: %w", err)
	}

	db := &Database{
		storage:     stor,
		meta:        meta,
		tenant:      tid,
		cfg:         cfg,
		queue:       make(chan *rawMsg, 1<<20),
		alertChan:   make(chan []alertRow2, 50_000),
		broadcast:   bCast.Publish,
		broadcaster: bCast,
		eventQueue:  make(chan eventRow, 5000),
		purgeNow:    make(chan struct{}, 1),
	}
	if db.cfg.BackupDir == "" {
		db.cfg.BackupDir = filepath.Join(cfg.DataDir, "backups")
	}
	db.maxQueueBytes = cfg.MaxQueueBytes
	if db.maxQueueBytes <= 0 {
		db.maxQueueBytes = defaultQueueBytes
	}
	db.addRows = stor.MustAddRows
	db.diskUsage = func() (int64, int64, error) { return getDiskUsage(db.cfg.DataDir) }
	db.backupDiskUsage = func() (int64, int64, error) { return getDiskUsage(db.cfg.BackupDir) }
	db.minFreeDisk = cfg.MinFreeDisk
	if db.minFreeDisk <= 0 {
		db.minFreeDisk = defaultMinFreeDisk
	}
	db.retentionDays.Store(int64(cfg.RetentionDays))
	db.applySettings()
	db.loadSevFilters()
	_ = db.reloadRules(context.Background())

	db.notifier = NewNotifier(func() (string, string) {
		return meta.GetSetting("notify_url", ""), meta.GetSetting("notify_format", "json")
	})
	db.stopCh = make(chan struct{})
	db.dataBytes.Store(-1)
	db.backupBytes.Store(-1)
	db.loopsWG.Add(5)
	go func() { defer db.loopsWG.Done(); db.notifier.run(db.stopCh) }()
	go func() { defer db.loopsWG.Done(); db.alertWorker() }()
	go func() { defer db.loopsWG.Done(); db.retentionLoop() }()
	go func() { defer db.loopsWG.Done(); db.eventDrainLoop() }()
	go func() { defer db.loopsWG.Done(); db.sizeLoop() }()

	return db, nil
}

// openStorage converts MustOpenStorage panics into errors.
func openStorage(path string, scfg *logstorage.StorageConfig) (s *logstorage.Storage, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("open storage: %v", r)
		}
	}()
	return logstorage.MustOpenStorage(path, scfg), nil
}

func (db *Database) Close() {
	// Stop background loops first, then wait for every goroutine that queries
	// storage (rebuild, purge, writers) before closing it: Storage.MustClose
	// races with in-flight RunQuery/PutLogRows.
	db.stopOnce.Do(func() { close(db.stopCh) })

	// Watchdog: if a phase stalls, say exactly where — a silent hang here
	// previously burned the entire docker stop grace period.
	var phase int32 // atomic: 1=loops 2=bg 3=writers 4=storage 5=meta
	watchdog := make(chan struct{})
	go func() {
		select {
		case <-watchdog:
		case <-time.After(8 * time.Second):
			log.Printf("shutdown watchdog: Close stuck at phase %d for 8s (1=loops 2=bg 3=writers 4=storage 5=meta)",
				atomic.LoadInt32(&phase))
		}
	}()

	t0 := time.Now()
	atomic.StoreInt32(&phase, 1)
	db.loopsWG.Wait()
	atomic.StoreInt32(&phase, 2)
	db.bgWG.Wait()
	atomic.StoreInt32(&phase, 3)
	db.writerWG.Wait()
	atomic.StoreInt32(&phase, 4)
	db.storage.MustClose()
	atomic.StoreInt32(&phase, 5)
	_ = db.meta.Close()
	close(watchdog)
	if d := time.Since(t0); d > time.Second {
		log.Printf("storage closed in %s", d.Round(time.Millisecond))
	}
}

// parseAllowList parses a comma-separated list of IPs and CIDR ranges. A
// bare IP is a single-host range. All invalid entries are reported at once.
func parseAllowList(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	var bad []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(part); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		} else {
			bad = append(bad, part)
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("invalid IP or CIDR range: %s", strings.Join(bad, ", "))
	}
	return out, nil
}

// loadAllowCIDRs publishes the stored allowlist. Readers see either the old
// or the new list as a whole (atomic pointer), so saving settings while
// messages arrive is race-free.
func (db *Database) loadAllowCIDRs() {
	nets, err := parseAllowList(db.meta.GetSetting("allow_cidrs", ""))
	if err != nil {
		log.Printf("allow_cidrs: %v (ignoring invalid entries)", err)
		nets = nil
		for _, part := range strings.Split(db.meta.GetSetting("allow_cidrs", ""), ",") {
			if p, err := parseAllowList(part); err == nil {
				nets = append(nets, p...)
			}
		}
	}
	db.allow.Store(&nets)
}

// ipAllowed reports whether a sender may deliver syslog. Checking a handful
// of prefixes costs nanoseconds, so there is no per-IP cache (which spoofed
// UDP sources could grow without bound).
func (db *Database) ipAllowed(ip string) bool {
	nets := db.allow.Load()
	if nets == nil || len(*nets) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	a = a.Unmap()
	for _, p := range *nets {
		if p.Contains(a) {
			return true
		}
	}
	db.rejected.Add(1)
	return false
}

// Rejected is the number of packets/connections refused by the allowlist.
func (db *Database) Rejected() int64 { return db.rejected.Load() }

// RetentionDays is the global retention currently in effect.
func (db *Database) RetentionDays() int { return int(db.retentionDays.Load()) }

// applySettings re-reads the runtime-tunable settings after a change.
func (db *Database) applySettings() {
	if v, err := strconv.Atoi(db.meta.GetSetting("retention_days", "")); err == nil && v > 0 {
		db.retentionDays.Store(int64(v))
	}
	db.loadAllowCIDRs()
	loc := time.Local
	if tz := db.meta.GetSetting("tz", ""); tz != "" {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		} else {
			log.Printf("tz %q: %v (using %s)", tz, err, loc)
		}
	}
	setDeviceLocation(loc)
}

type forwardConfig struct {
	enabled bool
	host    string
	port    int
	proto   string
	minSev  int
}

// forwardSettings reads the stored forwarding configuration with defaults.
func (db *Database) forwardSettings() forwardConfig {
	get := db.meta.GetSetting
	f := forwardConfig{enabled: get("forward_enabled", "0") == "1", host: get("forward_host", ""),
		port: 514, proto: get("forward_proto", "udp"), minSev: 7}
	if p, err := strconv.Atoi(get("forward_port", "")); err == nil && p > 0 && p <= 65535 {
		f.port = p
	}
	if s, err := strconv.Atoi(get("forward_min_severity", "")); err == nil && s >= 0 && s <= 7 {
		f.minSev = s
	}
	return f
}

func (db *Database) loadSevFilters() {
	db.sevFilterMu.Lock()
	db.sevFilterCache = db.meta.SevFilterAll()
	db.sevFilterMu.Unlock()
}

func (db *Database) shouldDrop(host string, severity int) bool {
	db.sevFilterMu.RLock()
	s, ok := db.sevFilterCache[host]
	db.sevFilterMu.RUnlock()
	if !ok {
		return false
	}
	return s[severity]
}

func (db *Database) LogEvent(source, level, message string) {
	ts := float64(time.Now().UnixNano()) / 1e9
	msg := message
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	select {
	case db.eventQueue <- eventRow{ts: ts, source: source, level: level, message: msg}:
	default:
	}
}

func (db *Database) eventDrainLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-db.stopCh:
			return
		case <-ticker.C:
		drain:
			for {
				select {
				case ev := <-db.eventQueue:
					if err := db.meta.EventsAdd(ev); err != nil {
						log.Printf("event drain: %v", err)
					}
				default:
					break drain
				}
			}
		}
	}
}

// stamp returns a unique receive time in µs: now, or one past the last
// stamp when several messages arrive in the same microsecond (or the clock
// steps back). Ids stay within float64's exact range for the UI.
func (db *Database) stamp(us int64) int64 {
	for {
		last := db.lastStamp.Load()
		id := max(us, last+1)
		if db.lastStamp.CompareAndSwap(last, id) {
			return id
		}
	}
}

// Ingest accepts one syslog message. It only checks the sender and the
// queue budget; parsing happens on the writers, so listeners keep up with
// bursts and a malformed message cannot stall or crash a listener.
func (db *Database) Ingest(raw []byte, proto, srcIP string) {
	if !db.ipAllowed(srcIP) {
		return
	}
	cost := msgCost(len(raw), len(srcIP))
	if db.queuedBytes.Add(cost) > db.maxQueueBytes {
		db.queuedBytes.Add(-cost)
		db.dropFull()
		return
	}
	m := &rawMsg{data: string(raw), proto: proto, srcIP: srcIP,
		id: db.stamp(time.Now().UnixMicro())}
	db.pending.Add(1)
	select {
	case db.queue <- m:
	default:
		db.queuedBytes.Add(-cost)
		db.pending.Add(-1)
		db.dropFull()
	}
}

// dropFull records a queue-full drop, rate-limited to one log/event per 1000.
func (db *Database) dropFull() {
	if n := db.dropped.Add(1); n%1000 == 0 {
		log.Printf("ingest queue full: %d messages dropped (budget %d MiB)", n, db.maxQueueBytes>>20)
		db.LogEvent("ingest", "warning", fmt.Sprintf("ingest queue full: %d messages dropped", n))
	}
}

func (db *Database) Dropped() int64    { return db.dropped.Load() }
func (db *Database) QueueLen() int     { return len(db.queue) }
func (db *Database) QueueBytes() int64 { return db.queuedBytes.Load() }

// Pending is the number of accepted messages not yet written to storage.
func (db *Database) Pending() int64 { return db.pending.Load() }

// noteWriteError records a failed write; failing marks the storage itself
// as failing (health reports 503 until a batch is written again).
func (db *Database) noteWriteError(err error, lost int, failing bool) {
	db.writeErrors.Add(1)
	db.rowsLost.Add(int64(lost))
	msg := err.Error()
	db.lastWriteErr.Store(&msg)
	if failing {
		db.writeFailing.Store(true)
	}
	if n := db.writeErrors.Load(); n <= 10 || n%1000 == 0 {
		log.Printf("write error #%d: %v (%d rows lost)", n, err, lost)
		db.LogEvent("storage", "error", fmt.Sprintf("write failed, %d rows lost: %v", lost, err))
	}
}

// diskCheckEvery bounds how often the free space is read, and how long it
// takes to notice that there is room again.
const diskCheckEvery = 250 * time.Millisecond

// noteStored keeps track of what was handed to the storage engine since the
// last look at the disk.
func (db *Database) noteStored(entries []logEntry) {
	n := int64(0)
	for i := range entries {
		n += int64(len(entries[i].Message)+100*len(entries[i].Structured)) + 200 // 200: the other fields
	}
	db.diskMu.Lock()
	db.storedUnchecked += n
	db.avgRowBytes = n / int64(len(entries))
	db.diskMu.Unlock()
}

// notOnDisk is about how much the storage engine holds in memory. It writes
// that out within flushInterval even if it doesn't fit. Rows it has not
// compressed yet count in full.
func (db *Database) notOnDisk() int64 {
	var ss logstorage.StorageStats
	db.storage.UpdateStats(&ss)
	return int64(ss.CompressedInmemorySize) + int64(ss.PendingRows)*db.avgRowBytes
}

// diskHasRoom reports whether rows may be stored. The storage engine ends
// the whole process when a write fails for lack of space, so storing stops
// while minFreeDisk is still left, after what is yet to be written out. It
// resumes a little above that, so it does not flap around the limit.
func (db *Database) diskHasRoom() bool {
	db.diskMu.Lock()
	defer db.diskMu.Unlock()
	paused := db.storePaused.Load()
	if time.Since(db.diskCheckedAt) < diskCheckEvery && db.storedUnchecked < db.minFreeDisk/16 {
		return !paused
	}
	db.diskCheckedAt, db.storedUnchecked = time.Now(), 0
	_, free, err := db.diskUsage()
	free -= db.notOnDisk()
	need := db.minFreeDisk
	if paused {
		need += need / 8
	}
	low := err == nil && free < need
	if low == paused {
		return !low
	}
	db.storePaused.Store(low)
	level, msg := "info", fmt.Sprintf("storing resumed: %d MiB free", free>>20)
	if low {
		level, msg = "error", fmt.Sprintf("disk almost full (%d MiB free, %d MiB is kept free): "+
			"new messages wait in memory until there is room", free>>20, db.minFreeDisk>>20)
	}
	log.Print(msg)
	db.LogEvent("storage", level, msg)
	return !low
}

// waitForDisk blocks while the disk is nearly full; false if ctx ended first.
func (db *Database) waitForDisk(ctx context.Context) bool {
	for !db.diskHasRoom() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(diskCheckEvery):
		}
	}
	return true
}

type healthStatus struct {
	OK             bool   `json:"ok"`
	Problem        string `json:"problem,omitempty"`
	WriteErrors    int64  `json:"write_errors"`
	LastWriteError string `json:"last_write_error,omitempty"`
	RowsLost       int64  `json:"rows_lost"`
	Queue          int    `json:"queue"`
	QueueBytes     int64  `json:"queue_bytes"`
	QueueMaxBytes  int64  `json:"queue_max_bytes"`
	Dropped        int64  `json:"dropped"`
	DiskFree       int64  `json:"disk_free"`
}

// Health reports whether the server can store logs: storage writes must
// succeed and the data volume must have room. A full queue is reported
// (queue, dropped) but is not by itself unhealthy: bursts recover.
func (db *Database) Health() healthStatus {
	h := healthStatus{
		OK:            true,
		WriteErrors:   db.writeErrors.Load(),
		RowsLost:      db.rowsLost.Load(),
		Queue:         db.QueueLen(),
		QueueBytes:    db.QueueBytes(),
		QueueMaxBytes: db.maxQueueBytes,
		Dropped:       db.Dropped(),
		DiskFree:      -1,
	}
	if p := db.lastWriteErr.Load(); p != nil {
		h.LastWriteError = *p
	}
	if total, free, err := db.diskUsage(); err == nil {
		h.DiskFree = free
		if free < db.minFreeDisk || free*100 < total || db.storePaused.Load() {
			h.OK, h.Problem = false, fmt.Sprintf("disk almost full: %d MiB free", free>>20)
		}
	}
	if db.writeFailing.Load() {
		h.OK, h.Problem = false, "storage writes failing: "+h.LastWriteError
	}
	return h
}
