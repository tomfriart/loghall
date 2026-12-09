package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// ── retention ──

// sizeLoop keeps dataBytes/backupBytes current: at startup, then every minute.
func (db *Database) sizeLoop() {
	db.refreshSizes()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-db.stopCh:
			return
		case <-ticker.C:
			db.refreshSizes()
		}
	}
}

// refreshSizes measures the data and backup directories. Backups kept
// inside the data dir (the default) are not counted as database size.
func (db *Database) refreshSizes() {
	backups := dirSize(db.cfg.BackupDir)
	data := dirSize(db.cfg.DataDir)
	if isWithin(db.cfg.BackupDir, db.cfg.DataDir) {
		data -= backups
	}
	db.backupBytes.Store(backups)
	db.dataBytes.Store(max(data, 0))
}

// isWithin reports whether path is dir or below it.
func isWithin(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// DataBytes is the database size (data dir without backups), cached.
func (db *Database) DataBytes() int64 {
	if db.dataBytes.Load() < 0 {
		db.refreshSizes()
	}
	return db.dataBytes.Load()
}

// BackupBytes is the size of the backup directory, cached.
func (db *Database) BackupBytes() int64 {
	if db.backupBytes.Load() < 0 {
		db.refreshSizes()
	}
	return db.backupBytes.Load()
}

// retentionEvery: dropping whole expired partitions is cheap; delete tasks
// (only for tiers shorter than the longest one) rewrite data, so they run
// rarely. Changing a retention setting triggers a run right away.
const retentionEvery = 6 * time.Hour

func (db *Database) retentionLoop() {
	first := time.NewTimer(time.Minute) // shortly after startup
	defer first.Stop()
	ticker := time.NewTicker(retentionEvery)
	defer ticker.Stop()
	for {
		select {
		case <-db.stopCh:
			return
		case <-first.C:
		case <-ticker.C:
		case <-db.purgeNow:
			// settle: several overrides are often saved in a row
			select {
			case <-db.stopCh:
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		db.purge()
	}
}

// requestPurge applies retention soon (after a settings change).
func (db *Database) requestPurge() {
	select {
	case db.purgeNow <- struct{}{}:
	default:
	}
}

// deleteTier is one retention tier enforced by a delete task: rows matching
// filter with _time <= cutoff (unix seconds) are deleted.
type deleteTier struct {
	name   string
	cutoff float64
	filter string
}

// retentionPlan is what one purge does: drop the daily partitions older
// than the longest tier, and run delete tasks for the shorter tiers.
type retentionPlan struct {
	maxDays int
	drop    []string // partition names (YYYYMMDD), oldest first
	tasks   []deleteTier
}

// planRetention works out a purge. Tiers: per-host overrides win over
// per-severity overrides, which win over the global retention. The longest
// tier is enforced by dropping whole days (so rows may outlive it by up to a
// day); every shorter tier needs a delete task, exact to the second.
func planRetention(now time.Time, globalDays int, hosts []hostRetention, sevs []sevRetention, partitions []string) retentionPlan {
	p := retentionPlan{maxDays: globalDays}
	for _, h := range hosts {
		p.maxDays = max(p.maxDays, h.Days)
	}
	for _, sv := range sevs {
		p.maxDays = max(p.maxDays, sv.Days)
	}
	cutoff := func(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }
	unix := func(days int) float64 { return float64(cutoff(days).Unix()) }

	maxCut := cutoff(p.maxDays)
	for _, name := range partitions {
		d, err := time.Parse("20060102", name)
		if err == nil && !d.AddDate(0, 0, 1).After(maxCut) {
			p.drop = append(p.drop, name)
		}
	}
	slices.Sort(p.drop)

	notHosts := func() []string {
		var f []string
		for _, h := range hosts {
			f = append(f, "NOT "+lqlExact("host", h.Host))
		}
		return f
	}
	if globalDays < p.maxDays {
		f := notHosts()
		for _, sv := range sevs {
			f = append(f, "NOT severity:="+strconv.Itoa(sv.Severity))
		}
		p.tasks = append(p.tasks, deleteTier{"default", unix(globalDays), strings.Join(f, " ")})
	}
	for _, sv := range sevs {
		if sv.Days < p.maxDays {
			f := append([]string{"severity:=" + strconv.Itoa(sv.Severity)}, notHosts()...)
			p.tasks = append(p.tasks, deleteTier{fmt.Sprintf("sev-%d", sv.Severity), unix(sv.Days), strings.Join(f, " ")})
		}
	}
	for _, h := range hosts {
		if h.Days < p.maxDays {
			p.tasks = append(p.tasks, deleteTier{"host-" + h.Host, unix(h.Days), lqlExact("host", h.Host)})
		}
	}
	return p
}

// purge applies retention (see planRetention) and prunes old alerts.
func (db *Database) purge() {
	db.purgeMu.Lock()
	defer db.purgeMu.Unlock()
	ctx := context.Background()
	now := time.Now()
	hosts, _ := db.meta.HostRetentionList()
	sevs, _ := db.meta.SevRetentionList()
	p := planRetention(now, db.RetentionDays(), hosts, sevs, db.storage.PartitionList())

	for _, name := range p.drop {
		db.dropPartition(name)
	}
	active := map[string]bool{}
	if tasks, err := db.storage.DeleteActiveTasks(ctx); err == nil {
		for _, t := range tasks {
			active[t.TaskID] = true
		}
	}
	for _, t := range p.tasks {
		db.deleteOlderThan(ctx, t, active)
	}
	if len(p.drop) > 0 {
		db.invalidateTotal()
		db.refreshSizes()
	}

	// prune alerts older than the global cutoff (legacy: created_at < cutoff)
	if err := db.meta.AlertsPrune(float64(now.Unix()) - float64(db.RetentionDays())*86400); err != nil {
		log.Printf("alerts prune: %v", err)
	}
}

// dropPartition removes one expired day: detach it from the storage, then
// delete its directory.
func (db *Database) dropPartition(name string) {
	if err := db.storage.PartitionDetach(name); err != nil {
		log.Printf("retention: detach partition %s: %v", name, err)
		return
	}
	path := filepath.Join(db.cfg.DataDir, "logstorage", "partitions", name)
	if err := os.RemoveAll(path); err != nil {
		log.Printf("retention: remove partition %s: %v", path, err)
		return
	}
	log.Printf("retention: dropped expired partition %s", name)
	db.LogEvent("retention", "info", "dropped expired day "+name)
}

var taskNameRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// deleteOlderThan schedules a delete task for tier t unless one for the
// same tier is still running (tasks queue and run one at a time; stacking
// a new one every run only made the queue longer).
func (db *Database) deleteOlderThan(ctx context.Context, t deleteTier, active map[string]bool) {
	prefix := "purge-" + taskNameRe.ReplaceAllString(t.name, "-") + "-"
	for id := range active {
		if strings.HasPrefix(id, prefix) {
			return
		}
	}
	filter := strings.TrimSpace(t.filter)
	if filter == "" {
		filter = "*"
	}
	f, err := logstorage.ParseFilter(filter)
	if err != nil {
		log.Printf("purge filter %s: %v", t.name, err)
		return
	}
	defer db.invalidateTotal()
	taskID := prefix + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := db.storage.DeleteRunTask(ctx, taskID, int64(t.cutoff*1e9),
		[]logstorage.TenantID{db.tenant}, f); err != nil {
		log.Printf("purge task %s: %v", t.name, err)
	}
}
