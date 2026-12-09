package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// waitDeleteTask blocks until the delete task is consumed or the timeout.
func waitDeleteTask(ctx context.Context, db *Database, taskID string) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		active, err := db.storage.DeleteActiveTasks(ctx)
		if err != nil {
			return
		}
		found := false
		for _, at := range active {
			if at.TaskID == taskID {
				found = true
				break
			}
		}
		if !found {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (s *APIServer) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := context.Background()
	db := s.db

	// match-all filter: remove every stored row (legacy wiped the logs table)
	f, err := logstorage.ParseFilter(`*`)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	cutoff := time.Now().Add(time.Hour).UnixNano()
	taskID := "clear-logs-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := db.storage.DeleteRunTask(ctx, taskID, cutoff,
		[]logstorage.TenantID{db.tenant}, f); err != nil {
		log.Printf("clear logs: %v", err)
		s.errResp(w, err.Error(), 500)
		return
	}
	// legacy DELETEs were synchronous; wait so a follow-up list is empty
	waitDeleteTask(ctx, db, taskID)

	if err := db.meta.AlertsClear(); err != nil {
		log.Printf("clear alerts: %v", err)
	}
	db.invalidateTotal()
	s.jsonResp(w, map[string]interface{}{"ok": true})
}

func (s *APIServer) handleDeleteHostLogs(w http.ResponseWriter, r *http.Request) {
	noWriteTimeout(w)
	ctx := context.Background()
	var body struct {
		Host  string     `json:"host"`
		Since *flexFloat `json:"since"`
		Until *flexFloat `json:"until"`
	}
	if err := decodeBody(r, &body); err != nil {
		s.errResp(w, err.Error(), 400)
		return
	}
	if body.Host == "" {
		s.jsonResp(w, map[string]interface{}{"ok": true, "deleted": 0})
		return
	}

	filter := lqlExact("host", body.Host)
	cutoff := time.Now().Add(time.Hour).UnixNano()
	if body.Since != nil {
		filter += " _time:>=" + lqlTime(body.Since.V)
	}
	if body.Until != nil {
		filter += " _time:<=" + lqlTime(body.Until.V)
		cutoff = int64(body.Until.V * 1e9)
	}

	nDel := int(s.db.countQuery(ctx, filter))

	f, err := logstorage.ParseFilter(filter)
	if err != nil {
		s.errResp(w, err.Error(), 500)
		return
	}
	taskID := "delete-host-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := s.db.storage.DeleteRunTask(ctx, taskID, cutoff,
		[]logstorage.TenantID{s.db.tenant}, f); err != nil {
		log.Printf("delete host logs: %v", err)
		s.errResp(w, err.Error(), 500)
		return
	}
	waitDeleteTask(ctx, s.db, taskID)
	s.db.invalidateTotal()

	s.jsonResp(w, map[string]interface{}{"ok": true, "deleted": nDel})
}

func (s *APIServer) handleRebuildStats(w http.ResponseWriter, r *http.Request) {
	db := s.db
	db.bgWG.Add(1)
	go func() {
		defer db.bgWG.Done()
		// totals are read live from storage now; a rebuild just forces a
		// fresh count (kept for API/UI compatibility)
		db.invalidateTotal()
		total := db.TotalLogs(context.Background())
		log.Printf("agg-rebuild: completed, total logs: %d", total)
	}()
	s.jsonResp(w, map[string]interface{}{"ok": true, "note": "rebuild running in background"})
}

// handleBackup runs an online backup (POST): quiesces intake briefly,
// snapshots storage, copies everything to <DataDir>/backups/<ts>/ while
// ingest and queries stay online, and returns the manifest. Slow copies can
// exceed the server-wide WriteTimeout, hence noWriteTimeout.
func (s *APIServer) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.errResp(w, "POST required", 405)
		return
	}
	noWriteTimeout(w)
	m, err := s.db.backup()
	if err != nil {
		if errors.Is(err, errBackupBusy) {
			s.errResp(w, err.Error(), 409)
			return
		}
		s.errResp(w, err.Error(), 500)
		return
	}
	s.jsonResp(w, m)
}
