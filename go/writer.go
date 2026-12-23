package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// ── writer ──

// BATCH_SIZE is the most rows written to storage in one call.
const BATCH_SIZE = 10000

// numWriters: writers parse as well as write, so use every core (at least 4).
func numWriters() int { return max(4, runtime.GOMAXPROCS(0)) }

// rawMsg is an accepted message waiting in the ingest queue.
type rawMsg struct {
	data  string
	proto string
	srcIP string
	id    int64 // receive time in µs, unique (Database.stamp)
}

// rawMsgOverhead approximates a queued message's memory beyond its text
// (struct, pointer, channel slot), so tiny messages are not under-counted.
const rawMsgOverhead = 96

func msgCost(dataLen, ipLen int) int64 { return int64(dataLen+ipLen) + rawMsgOverhead }

func (db *Database) writerLoop(ctx context.Context) {
	for i := 0; i < numWriters(); i++ {
		db.writerWG.Add(1)
		go func(id int) {
			defer db.writerWG.Done()
			db.writerWorker(id, ctx)
		}(i)
	}
}

// writerWorker takes everything queued (up to BATCH_SIZE), parses it and
// writes it as one batch. On shutdown it drains the queue first.
func (db *Database) writerWorker(id int, ctx context.Context) {
	for {
		if db.storePaused.Load() { // leave messages in the (bounded) queue
			db.waitForDisk(ctx)
		}
		select {
		case <-ctx.Done():
			db.drainQueue(ctx, id)
			return
		case m := <-db.queue:
			batch := make([]logEntry, 0, min(BATCH_SIZE, 1+len(db.queue)))
			batch = db.appendParsed(batch, m)
			n := 1
		fill:
			for n < BATCH_SIZE {
				select {
				case m := <-db.queue:
					batch = db.appendParsed(batch, m)
					n++
				default:
					break fill
				}
			}
			db.writeBatch(ctx, batch)
			db.pending.Add(int64(-n))
		}
	}
}

// drainQueue writes whatever is still queued when the writers stop. ctx has
// ended, so it does not wait for a full disk.
func (db *Database) drainQueue(ctx context.Context, id int) {
	deadline := time.Now().Add(10 * time.Second)
	total := 0
	for time.Now().Before(deadline) {
		var batch []logEntry
		n := 0
	fill:
		for n < BATCH_SIZE {
			select {
			case m := <-db.queue:
				batch = db.appendParsed(batch, m)
				n++
			default:
				break fill
			}
		}
		if n == 0 {
			break
		}
		db.writeBatch(ctx, batch)
		db.pending.Add(int64(-n))
		total += n
	}
	if total > 0 {
		log.Printf("writer[%d]: drained %d queued messages", id, total)
	}
}

// appendParsed parses a dequeued message and appends it to batch unless a
// severity filter drops it. A parser panic keeps the raw line as message.
func (db *Database) appendParsed(batch []logEntry, m *rawMsg) []logEntry {
	db.queuedBytes.Add(-msgCost(len(m.data), len(m.srcIP)))
	e := safeParse(m.data, m.srcIP)
	e.Proto, e.SrcIP = m.proto, m.srcIP
	e.ID = m.id
	e.ReceivedAt = float64(m.id) / 1e6
	if db.shouldDrop(e.Host, e.Severity) {
		return batch
	}
	detectJSON(&e)
	return append(batch, e)
}

func safeParse(raw, srcIP string) (e logEntry) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("parser panic on %q: %v", truncate(raw, 200), r)
			e = logEntry{Host: srcIP, Facility: 1, Severity: 6, Message: raw, Raw: raw}
		}
	}()
	return parseSyslog(raw, srcIP)
}

// writeBatch stores entries in one storage call, then fans them out once
// (live view, forwarder, alerts). It never retries: a storage call that
// fails part-way may already have stored rows, and a retry duplicated
// them. A failed batch is counted (health turns 503) and reported false.
// While the disk is nearly full it waits for room, until ctx ends.
//
// Entries normally carry their receive stamp as ID. Rows written without
// one (back-fill, tests) keep their own ReceivedAt as time.
func (db *Database) writeBatch(ctx context.Context, entries []logEntry) bool {
	if len(entries) == 0 {
		return true
	}
	lr := logstorage.GetLogRows(logStreamFields, nil, nil, nil, "")
	defer logstorage.PutLogRows(lr)

	kept := entries[:0]
	for i := range entries {
		e := entries[i]
		if e.ID == 0 {
			if e.ReceivedAt == 0 {
				e.ID = db.stamp(time.Now().UnixMicro())
			} else {
				e.ID = int64(math.Round(e.ReceivedAt * 1e6))
			}
		}
		e.ReceivedAt = float64(e.ID) / 1e6
		if err := db.addRow(lr, &e); err != nil {
			db.noteWriteError(err, 1, false)
			continue
		}
		kept = append(kept, e)
	}
	entries = kept
	if len(entries) == 0 {
		return true
	}

	if !db.waitForDisk(ctx) {
		db.noteWriteError(errors.New("disk almost full, stopped before there was room"), len(entries), false)
		return false
	}
	if err := db.storeRows(lr); err != nil {
		db.noteWriteError(err, len(entries), true)
		return false
	}
	db.noteStored(entries)
	db.writeFailing.Store(false)
	db.fanOut(entries)
	return true
}

// addRow adds one entry to lr; a row the storage rejects is skipped.
func (db *Database) addRow(lr *logstorage.LogRows, e *logEntry) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("row %d (host %q) rejected: %v", e.ID, e.Host, r)
		}
	}()
	fields := []logstorage.Field{
		{Name: "host", Value: e.Host},
		{Name: "app", Value: e.App},
		{Name: "_msg", Value: sanitizeTabNewline(e.Message)},
		{Name: "severity", Value: strconv.Itoa(e.Severity)},
		{Name: "facility", Value: strconv.Itoa(e.Facility)},
		{Name: "procid", Value: e.Procid},
		{Name: "msgid", Value: e.Msgid},
		{Name: "proto", Value: e.Proto},
		{Name: "src_ip", Value: e.SrcIP},
		{Name: "ts", Value: tsString(e.Ts)},
		{Name: "structured", Value: structuredString(e.Structured)},
		{Name: "id", Value: strconv.FormatInt(e.ID, 10)},
		{Name: "received_at", Value: strconv.FormatFloat(e.ReceivedAt, 'f', -1, 64)},
	}
	lr.MustAdd(db.tenant, e.ID*1000, fields, len(logStreamFields))
	return nil
}

// storeRows persists lr, turning a storage panic into an error.
func (db *Database) storeRows(lr *logstorage.LogRows) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("storage: %v", r)
		}
	}()
	db.writeGate.RLock()
	defer db.writeGate.RUnlock()
	db.addRows(lr)
	return nil
}

// fanOut delivers stored rows to the live view, the forwarder and alert
// rules. A failure here is logged only: the rows are already stored.
func (db *Database) fanOut(entries []logEntry) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("fan-out after write: %v", r)
		}
	}()
	if db.broadcaster != nil {
		db.broadcaster.PublishBatch("log", entries)
	}
	if db.forwarder != nil {
		for i := range entries {
			db.forwarder.Feed(&entries[i])
		}
	}
	db.computeAlerts(entries)
}

// tsString renders an optional timestamp field for storage.
func tsString(s *string) string {
	if s == nil {
		return ""
	}
	v := strings.ReplaceAll(*s, "\t", " ")
	return strings.ReplaceAll(v, "\n", " ")
}

// structuredString renders structured JSON for storage (empty when absent).
func structuredString(m map[string]interface{}) string {
	if m == nil {
		return ""
	}
	if b, err := json.Marshal(m); err == nil {
		return string(b)
	}
	return ""
}

func (db *Database) computeAlerts(entries []logEntry) {
	db.rulesMu.RLock()
	rules := db.rulesCache
	db.rulesMu.RUnlock()
	if len(rules) == 0 {
		return
	}

	var out []alertRow2
	for i := range entries {
		e := &entries[i]
		for _, r := range rules {
			if ruleMatches(r, e) {
				out = append(out, alertRow2{
					LogID:     e.ID, // assigned by writeBatch before alerts run
					RuleID:    r.ID,
					RuleName:  r.Name,
					Host:      e.Host,
					App:       e.App,
					Severity:  e.Severity,
					Message:   truncate(e.Message, 500),
					CreatedAt: e.ReceivedAt,
					cooldown:  float64(r.cooldown()),
				})
			}
		}
	}
	if len(out) == 0 {
		return
	}
	select {
	case db.alertChan <- out:
	default:
		log.Printf("alert channel full, dropping alert batch")
	}
}

// alertCoalesce: alerts arriving within this window are stored in one
// transaction and announced as one event.
const alertCoalesce = 200 * time.Millisecond

// alertWorker stores alert batches and announces each batch as one live
// "alerts" event whose data is an array of the alerts it opened (the UI
// adds its length to the badge and refreshes the alert list once; repeats
// only raise an open alert's count, so the array may be empty).
func (db *Database) alertWorker() {
	for {
		var batch []alertRow2
		select {
		case <-db.stopCh:
			return
		case batch = <-db.alertChan:
		}
		timer := time.NewTimer(alertCoalesce)
	collect:
		for len(batch) < 5000 {
			select {
			case more := <-db.alertChan:
				batch = append(batch, more...)
			case <-timer.C:
				break collect
			case <-db.stopCh:
				break collect
			}
		}
		timer.Stop()
		opened, err := db.meta.AlertsAdd(batch)
		if err != nil {
			log.Printf("alerts add: %v", err)
			continue
		}
		if db.notifier != nil {
			db.notifier.Notify(opened)
		}
		if db.broadcast != nil {
			out := make([]map[string]interface{}, 0, len(opened))
			for _, a := range opened {
				out = append(out, map[string]interface{}{
					"id": a.ID, "rule": a.RuleName, "log_id": a.LogID, "host": a.Host, "app": a.App,
					"severity": a.Severity, "message": a.Message, "created_at": a.CreatedAt, "count": a.Count,
				})
			}
			db.broadcast("alert", out)
		}
	}
}

func ruleMatches(r rule, e *logEntry) bool {
	if e.Severity > r.MaxSeverity {
		return false
	}
	if r.Host != "" && !strings.EqualFold(r.Host, e.Host) {
		return false
	}
	if r.App != "" && !strings.EqualFold(r.App, e.App) {
		return false
	}
	if r.Pattern != "" {
		if r.compiledRe != nil {
			return r.compiledRe.MatchString(e.Message)
		}
		return strings.Contains(strings.ToLower(e.Message), strings.ToLower(r.Pattern))
	}
	return true
}

func sanitizeTabNewline(s string) string {
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
