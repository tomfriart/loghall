package main

// MetaStore is the bbolt-backed replacement for PostgreSQL's non-log tables:
// settings, counters, rules, saved views, alerts, host/severity retention
// overrides, host severity filters and the bounded service-events ring.
//
// All mutations run in single bbolt update transactions; id allocation is
// monotonic per entity and survives restarts.

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bktSettings  = []byte("settings")
	bktRules     = []byte("rules")
	bktViews     = []byte("views")
	bktAlerts    = []byte("alerts")
	bktHostRet   = []byte("host_retention")
	bktSevRet    = []byte("severity_retention")
	bktSevFilter = []byte("sev_filter")
	bktEvents    = []byte("events")
	bktSeq       = []byte("seq")
	bktAlertOpen = []byte("alert_open") // rule+host → newest alert id (grouping)
)

type MetaStore struct {
	db *bolt.DB
}

// Entity keys are zero-padded to 20 digits so bbolt's lexicographic order
// matches numeric order for id DESC/ASC scans.
func entKey(id int64) []byte {
	return []byte(fmt.Sprintf("%020d", id))
}

// padKeyStr left-pads a user-supplied id (from an API path) for key lookup.
func padKeyStr(s string) []byte {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return []byte(s)
	}
	return entKey(n)
}

func OpenMetaStore(path string) (*MetaStore, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open meta store: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bktSettings, bktRules, bktViews,
			bktAlerts, bktHostRet, bktSevRet, bktSevFilter, bktEvents, bktSeq, bktAlertOpen} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		// alerts from versions without the unacked counter: count once
		if seq := tx.Bucket(bktSeq); seq.Get(keyAlertsUnacked) == nil {
			return seqPut(seq, keyAlertsUnacked, countUnacked(tx))
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("init meta store: %w", err)
	}
	return &MetaStore{db: db}, nil
}

func (m *MetaStore) Close() error { return m.db.Close() }

// nextID allocates the next monotonic id for an entity kind.
func (m *MetaStore) nextID(kind string) (int64, error) {
	var id int64
	err := m.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bktSeq)
		v := b.Get([]byte(kind))
		n := int64(0)
		if v != nil {
			n, _ = strconv.ParseInt(string(v), 10, 64)
		}
		n++
		if err := b.Put([]byte(kind), []byte(strconv.FormatInt(n, 10))); err != nil {
			return err
		}
		id = n
		return nil
	})
	return id, err
}

// ── settings ──

func (m *MetaStore) GetSetting(key, def string) string {
	var v string
	m.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bktSettings); b != nil {
			if raw := b.Get([]byte(key)); raw != nil {
				v = string(raw)
			}
		}
		return nil
	})
	if v == "" {
		return def
	}
	return v
}

// SetSettings stores several settings in one transaction.
func (m *MetaStore) SetSettings(kv map[string]string) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bktSettings)
		for k, v := range kv {
			if err := b.Put([]byte(k), []byte(v)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ── rules ──

func (m *MetaStore) putEntity(bucket []byte, key int64, v interface{}) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).Put(entKey(key), raw)
	})
}

func (m *MetaStore) RulesList() ([]rule, error) {
	var out []rule
	err := m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktRules).ForEach(func(k, v []byte) error {
			var r rule
			if err := json.Unmarshal(v, &r); err == nil {
				out = append(out, r)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if out == nil {
		out = []rule{}
	}
	return out, err
}

func (m *MetaStore) RulesEnabled() []rule {
	all, err := m.RulesList()
	if err != nil {
		return nil
	}
	var out []rule
	for _, r := range all {
		if r.Enabled == 1 {
			out = append(out, r)
		}
	}
	return out
}

func (m *MetaStore) RulesAdd(r rule) (int64, error) {
	id, err := m.nextID("rules")
	if err != nil {
		return 0, err
	}
	r.ID = int(id)
	return id, m.putEntity(bktRules, id, r)
}

func (m *MetaStore) RulesDelete(id string) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktRules).Delete(padKeyStr(id))
	})
}

// ── saved views ──

type savedView struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	Hash      string  `json:"hash"`
	CreatedAt float64 `json:"created_at,omitempty"`
}

func (m *MetaStore) ViewsList() ([]savedView, error) {
	var out []savedView
	err := m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktViews).ForEach(func(k, v []byte) error {
			var v2 savedView
			if err := json.Unmarshal(v, &v2); err == nil {
				out = append(out, v2)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if out == nil {
		out = []savedView{}
	}
	return out, err
}

func (m *MetaStore) ViewsAdd(name, hash string) error {
	id, err := m.nextID("views")
	if err != nil {
		return err
	}
	return m.putEntity(bktViews, id, savedView{
		ID: id, Name: name, Hash: hash, CreatedAt: float64(time.Now().Unix()),
	})
}

func (m *MetaStore) ViewsDelete(id string) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktViews).Delete(padKeyStr(id))
	})
}

// ── alerts ──

// alertRow2 is one alert: a rule matching on a host. Repeats while the
// alert is unacked and within the rule's cooldown raise Count and move
// LastAt/LogID/Message to the latest occurrence.
type alertRow2 struct {
	ID        int64   `json:"id"`
	RuleID    int     `json:"rule_id"`
	RuleName  string  `json:"rule_name"`
	LogID     int64   `json:"log_id"`
	Host      string  `json:"host"`
	App       string  `json:"app"`
	Severity  int     `json:"severity"` // worst (lowest) seen
	Message   string  `json:"message"`
	CreatedAt float64 `json:"created_at"`
	LastAt    float64 `json:"last_at"`
	Count     int     `json:"count"`
	Acked     int     `json:"acked"`

	cooldown float64 // seconds; from the rule, not stored
}

// alertsCap bounds the stored alerts; the oldest are removed beyond it.
const alertsCap = 10000

var (
	keyAlertsSeq     = []byte("alerts")
	keyAlertsUnacked = []byte("alerts_unacked")
)

func seqGet(b *bolt.Bucket, k []byte) int64 {
	n, _ := strconv.ParseInt(string(b.Get(k)), 10, 64)
	return n
}

func seqPut(b *bolt.Bucket, k []byte, n int64) error {
	return b.Put(k, []byte(strconv.FormatInt(n, 10)))
}

// openAlertKey indexes the newest alert of a rule on a host.
func openAlertKey(ruleID int, host string) []byte {
	return []byte(strconv.Itoa(ruleID) + "\x00" + host)
}

// normalize fills fields that alerts stored by older versions lack.
func (a *alertRow2) normalize() {
	if a.Count == 0 {
		a.Count = 1
	}
	if a.LastAt == 0 {
		a.LastAt = a.CreatedAt
	}
}

// AlertsAdd stores alerts, folding repeats into open alerts (see
// alertRow2), and returns the alerts it opened. It keeps the unacked count
// and the alertsCap bound in the same transaction.
func (m *MetaStore) AlertsAdd(batch []alertRow2) ([]alertRow2, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	var opened []alertRow2
	err := m.db.Update(func(tx *bolt.Tx) error {
		b, open, seq := tx.Bucket(bktAlerts), tx.Bucket(bktAlertOpen), tx.Bucket(bktSeq)
		last, unacked := seqGet(seq, keyAlertsSeq), seqGet(seq, keyAlertsUnacked)
		put := func(a alertRow2) error {
			raw, err := json.Marshal(a)
			if err != nil {
				return err
			}
			return b.Put(entKey(a.ID), raw)
		}
		for _, a := range batch {
			okey := openAlertKey(a.RuleID, a.Host)
			if a.cooldown > 0 {
				if raw := b.Get(open.Get(okey)); raw != nil {
					var g alertRow2
					if json.Unmarshal(raw, &g) == nil && g.Acked == 0 {
						g.normalize()
						if a.CreatedAt-g.LastAt <= a.cooldown {
							g.Count++
							g.LastAt, g.LogID, g.Message = a.CreatedAt, a.LogID, a.Message
							g.Severity = min(g.Severity, a.Severity)
							if err := put(g); err != nil {
								return err
							}
							continue
						}
					}
				}
			}
			last++
			a.ID, a.Count, a.LastAt, a.Acked = last, 1, a.CreatedAt, 0
			if err := put(a); err != nil {
				return err
			}
			if err := open.Put(okey, entKey(a.ID)); err != nil {
				return err
			}
			unacked++
			opened = append(opened, a)
		}
		// cap: ids are sequential, so everything at or below last-cap goes
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.First() {
			if id, _ := strconv.ParseInt(string(k), 10, 64); id > last-alertsCap {
				break
			}
			var a alertRow2
			if json.Unmarshal(v, &a) == nil && a.Acked == 0 {
				unacked--
			}
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		if err := seqPut(seq, keyAlertsSeq, last); err != nil {
			return err
		}
		return seqPut(seq, keyAlertsUnacked, max(unacked, 0))
	})
	if err != nil {
		return nil, err
	}
	return opened, nil
}

func (m *MetaStore) AlertsList(limit int) ([]alertRow2, error) {
	var out []alertRow2
	err := m.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bktAlerts).Cursor()
		// keys are zero-padded for numeric ordering; walk backwards for id DESC
		for k, v := c.Last(); k != nil && len(out) < limit; k, v = c.Prev() {
			var a alertRow2
			if err := json.Unmarshal(v, &a); err == nil {
				a.normalize()
				out = append(out, a)
			}
		}
		return nil
	})
	if out == nil {
		out = []alertRow2{}
	}
	return out, err
}

// AlertsUnackedCount is kept up to date by every alert change (no scan).
func (m *MetaStore) AlertsUnackedCount() int64 {
	var n int64
	m.db.View(func(tx *bolt.Tx) error {
		n = seqGet(tx.Bucket(bktSeq), keyAlertsUnacked)
		return nil
	})
	return n
}

// countUnacked recounts unacked alerts (once, for data from older versions).
func countUnacked(tx *bolt.Tx) int64 {
	var n int64
	tx.Bucket(bktAlerts).ForEach(func(k, v []byte) error {
		var a alertRow2
		if json.Unmarshal(v, &a) == nil && a.Acked == 0 {
			n++
		}
		return nil
	})
	return n
}

func (m *MetaStore) AlertsAckAll() error {
	return m.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bktAlerts)
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var a alertRow2
			if err := json.Unmarshal(v, &a); err != nil || a.Acked == 1 {
				continue
			}
			a.Acked = 1
			raw, err := json.Marshal(a)
			if err != nil {
				return err
			}
			if err := b.Put(k, raw); err != nil {
				return err
			}
		}
		return seqPut(tx.Bucket(bktSeq), keyAlertsUnacked, 0)
	})
}

func (m *MetaStore) AlertsAck(id string) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bktAlerts)
		raw := b.Get(padKeyStr(id))
		if raw == nil {
			return nil
		}
		var a alertRow2
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		if a.Acked == 1 {
			return nil
		}
		a.Acked = 1
		enc, err := json.Marshal(a)
		if err != nil {
			return err
		}
		if err := b.Put(padKeyStr(id), enc); err != nil {
			return err
		}
		seq := tx.Bucket(bktSeq)
		return seqPut(seq, keyAlertsUnacked, max(seqGet(seq, keyAlertsUnacked)-1, 0))
	})
}

// AlertsPrune removes alerts whose last occurrence is older than cutoff.
func (m *MetaStore) AlertsPrune(cutoff float64) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bktAlerts)
		c := b.Cursor()
		var del [][]byte
		var delUnacked int64
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var a alertRow2
			if err := json.Unmarshal(v, &a); err == nil {
				a.normalize()
				if a.LastAt < cutoff {
					del = append(del, append([]byte(nil), k...))
					if a.Acked == 0 {
						delUnacked++
					}
				}
			}
		}
		for _, k := range del {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		// the open-alert index: entries whose alert is gone (pruned here, or
		// dropped by the cap in AlertsAdd)
		open := tx.Bucket(bktAlertOpen)
		del = del[:0]
		oc := open.Cursor()
		for k, v := oc.First(); k != nil; k, v = oc.Next() {
			if b.Get(v) == nil {
				del = append(del, append([]byte(nil), k...))
			}
		}
		for _, k := range del {
			if err := open.Delete(k); err != nil {
				return err
			}
		}
		seq := tx.Bucket(bktSeq)
		return seqPut(seq, keyAlertsUnacked, max(seqGet(seq, keyAlertsUnacked)-delUnacked, 0))
	})
}

func (m *MetaStore) AlertsClear() error {
	return m.db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bktAlerts, bktAlertOpen} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return seqPut(tx.Bucket(bktSeq), keyAlertsUnacked, 0)
	})
}

// ── host retention overrides ──

type hostRetention struct {
	Host string `json:"host"`
	Days int    `json:"days"`
}

func (m *MetaStore) HostRetentionList() ([]hostRetention, error) {
	var out []hostRetention
	err := m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktHostRet).ForEach(func(k, v []byte) error {
			d, _ := strconv.Atoi(string(v))
			out = append(out, hostRetention{Host: string(k), Days: d})
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	if out == nil {
		out = []hostRetention{}
	}
	return out, err
}

func (m *MetaStore) HostRetentionSet(host string, days int) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktHostRet).Put([]byte(host), []byte(strconv.Itoa(days)))
	})
}

func (m *MetaStore) HostRetentionDelete(host string) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktHostRet).Delete([]byte(host))
	})
}

// ── severity retention overrides ──

type sevRetention struct {
	Severity int `json:"severity"`
	Days     int `json:"days"`
}

func (m *MetaStore) SevRetentionList() ([]sevRetention, error) {
	var out []sevRetention
	err := m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevRet).ForEach(func(k, v []byte) error {
			s, _ := strconv.Atoi(string(k))
			d, _ := strconv.Atoi(string(v))
			out = append(out, sevRetention{Severity: s, Days: d})
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Severity < out[j].Severity })
	if out == nil {
		out = []sevRetention{}
	}
	return out, err
}

func (m *MetaStore) SevRetentionSet(sev, days int) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevRet).Put([]byte(strconv.Itoa(sev)), []byte(strconv.Itoa(days)))
	})
}

func (m *MetaStore) SevRetentionDelete(sev int) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevRet).Delete([]byte(strconv.Itoa(sev)))
	})
}

// ── host severity filters ──

type sevFilter struct {
	Host       string `json:"host"`
	Severities []int  `json:"severities"`
}

func (m *MetaStore) SevFilterList() ([]sevFilter, error) {
	var out []sevFilter
	err := m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevFilter).ForEach(func(k, v []byte) error {
			var s []int
			_ = json.Unmarshal(v, &s)
			out = append(out, sevFilter{Host: string(k), Severities: s})
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	if out == nil {
		out = []sevFilter{}
	}
	return out, err
}

func (m *MetaStore) SevFilterSet(host string, severities []int) error {
	raw, err := json.Marshal(severities)
	if err != nil {
		return err
	}
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevFilter).Put([]byte(host), raw)
	})
}

func (m *MetaStore) SevFilterDelete(host string) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevFilter).Delete([]byte(host))
	})
}

// SevFilterAll returns host → set(severity) for the ingest drop cache.
func (m *MetaStore) SevFilterAll() map[string]map[int]bool {
	out := make(map[string]map[int]bool)
	m.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bktSevFilter).ForEach(func(k, v []byte) error {
			var s []int
			if err := json.Unmarshal(v, &s); err != nil || len(s) == 0 {
				return nil
			}
			set := make(map[int]bool, len(s))
			for _, sev := range s {
				set[sev] = true
			}
			out[string(k)] = set
			return nil
		})
	})
	return out
}

// ── service events (bounded ring, newest-first reads) ──

const eventsRingSize = 500

type eventJSON struct {
	CreatedAt float64 `json:"created_at"`
	Source    string  `json:"source"`
	Level     string  `json:"level"`
	Message   string  `json:"message"`
}

func (m *MetaStore) EventsAdd(ev eventRow) error {
	return m.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bktEvents)
		seq := tx.Bucket(bktSeq)
		v := seq.Get([]byte("events"))
		n := int64(0)
		if v != nil {
			n, _ = strconv.ParseInt(string(v), 10, 64)
		}
		n++
		raw, err := json.Marshal(eventJSON{
			CreatedAt: ev.ts, Source: ev.source, Level: ev.level, Message: ev.message,
		})
		if err != nil {
			return err
		}
		if err := b.Put(entKey(n), raw); err != nil {
			return err
		}
		if err := seq.Put([]byte("events"), []byte(strconv.FormatInt(n, 10))); err != nil {
			return err
		}
		// keep the ring bounded: keys are sequential ids, so
		// count = newest - oldest + 1; drop from the front while over cap.
		c := b.Cursor()
		for {
			fk, _ := c.First()
			if fk == nil {
				break
			}
			firstID, err := strconv.ParseInt(string(fk), 10, 64)
			if err != nil {
				break
			}
			if n-firstID+1 <= eventsRingSize {
				break
			}
			if err := b.Delete(fk); err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *MetaStore) EventsList(limit int) ([]eventJSON, error) {
	out := []eventJSON{}
	err := m.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bktEvents).Cursor()
		for k, v := c.Last(); k != nil && len(out) < limit; k, v = c.Prev() {
			var ev eventJSON
			if err := json.Unmarshal(v, &ev); err == nil {
				out = append(out, ev)
			}
		}
		return nil
	})
	return out, err
}

// CopyTo writes a consistent point-in-time copy of the store to w via
// bbolt's read-only transaction snapshot. Safe while the store is live —
// used by the online backup to snapshot meta.db without opening it twice
// (a second bolt.Open would block on the file lock).
func (m *MetaStore) CopyTo(w io.Writer) error {
	return m.db.View(func(tx *bolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
}
