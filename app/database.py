"""SQLite storage: batched writer thread, FTS5 search, retention, alert rules."""

import ipaddress
import json
import zlib
import queue
import re
import sqlite3
import threading
import time

from . import parser

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at REAL NOT NULL,
  ts TEXT,
  host TEXT, app TEXT, procid TEXT, msgid TEXT,
  facility INTEGER, severity INTEGER,
  proto TEXT, src_ip TEXT,
  message TEXT, raw TEXT, structured TEXT,
  compressed INTEGER DEFAULT 0,
  zraw BLOB
);
CREATE INDEX IF NOT EXISTS idx_logs_received ON logs(received_at);
CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(host);
CREATE INDEX IF NOT EXISTS idx_logs_sev ON logs(severity);
CREATE INDEX IF NOT EXISTS idx_logs_app ON logs(app);

CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  enabled INTEGER DEFAULT 1,
  pattern TEXT DEFAULT '',
  is_regex INTEGER DEFAULT 0,
  max_severity INTEGER DEFAULT 7,   -- match if severity <= this (0=emerg .. 7=debug)
  host TEXT DEFAULT '',
  app TEXT DEFAULT '',
  created_at REAL
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id INTEGER,
  rule_name TEXT,
  log_id INTEGER,
  host TEXT, severity INTEGER, message TEXT,
  created_at REAL,
  acked INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS host_retention (
  host TEXT PRIMARY KEY,
  days INTEGER NOT NULL
);

-- Minute-level aggregates maintained at ingest time. Dashboards, the hosts
-- view and long-range histograms read these instead of scanning raw logs,
-- keeping the UI fast at hundreds of millions of stored rows.
CREATE TABLE IF NOT EXISTS agg_minute (
  bucket INTEGER NOT NULL,          -- epoch minute * 60
  host TEXT NOT NULL,
  app TEXT NOT NULL,
  c0 INTEGER DEFAULT 0, c1 INTEGER DEFAULT 0, c2 INTEGER DEFAULT 0, c3 INTEGER DEFAULT 0,
  c4 INTEGER DEFAULT 0, c5 INTEGER DEFAULT 0, c6 INTEGER DEFAULT 0, c7 INTEGER DEFAULT 0,
  n INTEGER DEFAULT 0,
  PRIMARY KEY (bucket, host, app)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_agg_bucket ON agg_minute(bucket);

CREATE TABLE IF NOT EXISTS agg_host (
  host TEXT PRIMARY KEY,
  n INTEGER DEFAULT 0,
  last_seen REAL,
  worst INTEGER DEFAULT 7
);

CREATE TABLE IF NOT EXISTS counters (
  key TEXT PRIMARY KEY,
  value INTEGER
);

CREATE TABLE IF NOT EXISTS severity_retention (
  severity INTEGER PRIMARY KEY,
  days INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS service_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at REAL,
  source TEXT,
  level TEXT,
  message TEXT
);

CREATE TABLE IF NOT EXISTS saved_views (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  hash TEXT NOT NULL,
  created_at REAL
);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(
  message, content='logs', content_rowid='id'
);
"""

LOG_COLS = ("received_at", "ts", "host", "app", "procid", "msgid",
            "facility", "severity", "proto", "src_ip", "message", "raw", "structured")


class Database:
    def __init__(self, path, retention_days=30, broadcast=None, fts_enabled=False):
        self.path = path
        self.retention_days = retention_days
        self.broadcast = broadcast or (lambda kind, data: None)
        self.queue = queue.Queue(maxsize=200_000)
        self.dropped = 0
        self._stop = threading.Event()
        self._rules_cache = None
        self._rules_lock = threading.Lock()

        self.forwarder = None       # set by main after construction
        self.allow_networks = []    # empty = accept from anywhere
        self._allow_cache = {}
        self.rejected = 0
        self.compress_after_days = 0
        self._event_queue = queue.Queue(maxsize=5000)
        conn = self._connect()
        # migrate pre-compression databases: add columns + guarded trigger
        cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)")}
        if cols and "compressed" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN compressed INTEGER DEFAULT 0")
            conn.execute("ALTER TABLE logs ADD COLUMN zraw BLOB")
            conn.execute("DROP TRIGGER IF EXISTS logs_ad")
        conn.executescript(SCHEMA)
        if fts_enabled:
            try:
                conn.executescript(FTS_SCHEMA)
                self.fts = True
            except sqlite3.OperationalError:
                self.fts = False
        else:
            self.fts = False
        conn.commit()
        # persisted settings override the env-var defaults
        self.retention_days = int(self.get_setting(conn, "retention_days", retention_days))
        self.reload_runtime(conn)
        conn.close()

        threading.Thread(target=self._backfill_aggregates, daemon=True,
                         name="agg-backfill").start()
        threading.Thread(target=self._resync_counter, daemon=True,
                         name="counter-resync").start()
        threading.Thread(target=self._event_drain_loop, daemon=True,
                         name="event-drain").start()
        threading.Thread(target=self._wal_checkpoint_loop, daemon=True,
                         name="wal-checkpoint").start()
        self._writer = threading.Thread(target=self._writer_loop, daemon=True, name="db-writer")
        self._writer.start()
        self._retention = threading.Thread(target=self._retention_loop, daemon=True, name="retention")
        self._retention.start()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-8000")   # 8 MB page cache
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA mmap_size=268435456")  # 256 MB mmap
        return conn

    def _connect_writer(self):
        """Writer-specific connection with WAL autocheckpoint disabled to
        prevent implicit checkpoints from pausing the write pipeline."""
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-16000")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA mmap_size=268435456")
        conn.execute("PRAGMA wal_autocheckpoint=0")  # disable autocheckpoint
        return conn

    # ---------- service event log ----------

    def log_event(self, source, message, level="error"):
        """Record a background-service event (crash, recovery, lifecycle).
        Safe to call from any thread; failures here are swallowed."""
        try:
            self._event_queue.put_nowait((time.time(), source, level, str(message)[:2000]))
        except queue.Full:
            pass

    def _event_drain_loop(self):
        """Drain events from the queue and write them in batches, avoiding
        the lock contention that per-call sqlite3.connect() caused."""
        conn = self._connect()
        batch = []
        while not self._stop.wait(5):
            try:
                batch.append(self._event_queue.get_nowait())
            except queue.Empty:
                pass
            if not batch:
                continue
            try:
                conn.executemany(
                    "INSERT INTO service_events (created_at, source, level, message)"
                    " VALUES (?,?,?,?)", batch)
                conn.execute(
                    "DELETE FROM service_events WHERE id NOT IN"
                    " (SELECT id FROM service_events ORDER BY id DESC LIMIT 500)")
                conn.commit()
                batch.clear()
            except sqlite3.Error:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                batch.clear()
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = self._connect()

    def _wal_checkpoint_loop(self):
        """Periodically run WAL checkpoint in PASSIVE mode to prevent WAL
        file from growing unbounded. PASSIVE never blocks writers."""
        while not self._stop.wait(60):
            try:
                conn = self._connect()
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                conn.close()
            except sqlite3.Error:
                pass

    def service_events(self, conn, limit=100):
        return [dict(r) for r in conn.execute(
            "SELECT created_at, source, level, message FROM service_events"
            " ORDER BY id DESC LIMIT ?", (min(int(limit), 500),))]

    # ---------- ingest ----------

    def ingest_raw(self, raw_bytes, proto, src_ip):
        """Called from listener threads. Non-blocking; drops on overload.
        Parsing is deferred to the writer thread so receive loops stay fast."""
        try:
            self.queue.put_nowait((raw_bytes, proto, src_ip, time.time()))
        except queue.Full:
            self.dropped += 1

    def ingest(self, entry):
        """Enqueue an already-parsed entry (used by tests)."""
        try:
            self.queue.put_nowait(entry)
        except queue.Full:
            self.dropped += 1

    @staticmethod
    def _to_entry(item):
        if isinstance(item, dict):
            return item
        raw_bytes, proto, src_ip, ts = item
        raw = raw_bytes.decode("utf-8", errors="replace").strip()
        if not raw:
            return None
        e = parser.detect_json(parser.parse(raw, src_ip=src_ip))
        e["received_at"] = ts
        e["proto"] = proto
        e["src_ip"] = src_ip
        return e

    def _writer_loop(self):
        conn = self._connect_writer()
        _times = {"drain": 0, "write": 0, "n": 0}
        while not self._stop.is_set():
            try:
                batch = []
                t0 = time.time()
                try:
                    batch.append(self.queue.get(timeout=0.2))
                except queue.Empty:
                    continue
                while len(batch) < 20000:
                    try:
                        batch.append(self.queue.get_nowait())
                    except queue.Empty:
                        break
                _times["drain"] = time.time() - t0
                t0 = time.time()
                for attempt in range(1, 6):
                    if self._write_batch(conn, batch):
                        break
                    if attempt == 1:
                        self.log_event("writer",
                                       f"batch of {len(batch)} deferred, retrying: "
                                       f"{getattr(self, '_write_error', '')}",
                                       level="info")
                    time.sleep(min(0.1 * attempt, 1))
                else:
                    self.dropped += len(batch)
                _times["write"] = time.time() - t0
                _times["n"] += len(batch)
                if _times["n"] >= 50000:
                    d = _times["drain"]
                    w = _times["write"]
                    n = _times["n"]
                    print(f"WRITER: {n} msgs  drain={d:.3f}s write={w:.3f}s "
                          f"rate={n/(d+w):,.0f}/s", flush=True)
                    _times = {"drain": 0, "write": 0, "n": 0}
            except Exception as ex:  # noqa: BLE001 — writer must never die silently
                import traceback
                self.log_event("writer", f"{ex}\n{traceback.format_exc()[-800:]}")
                time.sleep(1)
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = self._connect_writer()
        conn.close()

    _INSERT_SQL = (f"INSERT INTO logs ({','.join(LOG_COLS)})"
                   f" VALUES ({','.join('?' * len(LOG_COLS))})")

    def _write_batch(self, conn, batch):
        """Returns True on success. On failure the transaction is rolled back
        and the caller retries — messages are never dropped by a lock.

        Two code paths optimised from benchmarks:
          FTS off  → executemany bulk INSERT   (~169K msg/s)
          FTS on   → per-row INSERT + FTS      (~105K msg/s)
        """
        parsed = [e for e in map(self._to_entry, batch) if e]
        if not parsed:
            return True
        rules = self._get_rules_compiled(conn)
        cur = conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")

            if self.fts:
                for e in parsed:
                    cur.execute(self._INSERT_SQL, tuple(e[c] for c in LOG_COLS))
                    e["id"] = cur.lastrowid
                    cur.execute("INSERT INTO logs_fts(rowid, message) VALUES (?, ?)",
                                (e["id"], e["message"]))
            else:
                rows_data = [tuple(e[c] for c in LOG_COLS) for e in parsed]
                cur.executemany(self._INSERT_SQL, rows_data)
                first_id = cur.lastrowid - len(parsed) + 1
                for i, e in enumerate(parsed):
                    e["id"] = first_id + i

            agg = {}
            hosts = {}
            alert_rows = []
            for e in parsed:
                k = (int(e["received_at"] // 60) * 60, e["host"], e["app"] or "")
                row = agg.setdefault(k, [0] * 9)
                row[max(0, min(7, e["severity"]))] += 1
                row[8] += 1
                h = hosts.setdefault(e["host"], [0, 0.0, 7])
                h[0] += 1
                h[1] = max(h[1], e["received_at"])
                h[2] = min(h[2], e["severity"])
                if rules:
                    for r in rules:
                        if self._rule_matches(r, e):
                            alert_rows.append((
                                r["id"], r["name"], e["id"], e["host"], e["severity"],
                                e["message"][:500], e["received_at"]))
                            e.setdefault("alerts", []).append(r["name"])

            if agg:
                cur.executemany(
                    "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(bucket,host,app) DO UPDATE SET"
                    " c0=c0+excluded.c0, c1=c1+excluded.c1, c2=c2+excluded.c2, c3=c3+excluded.c3,"
                    " c4=c4+excluded.c4, c5=c5+excluded.c5, c6=c6+excluded.c6, c7=c7+excluded.c7,"
                    " n=n+excluded.n",
                    [(b, h, a, *c) for (b, h, a), c in agg.items()])
            if hosts:
                cur.executemany(
                    "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (?,?,?,?)"
                    " ON CONFLICT(host) DO UPDATE SET n=n+excluded.n,"
                    " last_seen=MAX(last_seen,excluded.last_seen), worst=MIN(worst,excluded.worst)",
                    [(host, n, seen, worst) for host, (n, seen, worst) in hosts.items()])
            cur.execute("INSERT INTO counters (key,value) VALUES ('total_logs',?)"
                        " ON CONFLICT(key) DO UPDATE SET value=value+excluded.value",
                        (len(parsed),))
            if alert_rows:
                cur.executemany(
                    "INSERT INTO alerts (rule_id,rule_name,log_id,host,"
                    "severity,message,created_at) VALUES (?,?,?,?,?,?,?)",
                    alert_rows)
            conn.commit()
        except sqlite3.Error as ex:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            self._write_error = str(ex)
            return False

        if rules:
            for e in parsed:
                for name in e.get("alerts", ()):
                    self.broadcast("alert", {"rule": name, "log_id": e["id"],
                                             "host": e["host"],
                                             "severity": e["severity"],
                                             "message": e["message"][:200],
                                             "created_at": e["received_at"]})
        fwd = self.forwarder
        if fwd is not None and fwd.enabled:
            fwd_feed = fwd.feed
            for e in parsed:
                fwd_feed(e)
        if self.broadcast._subs:
            self.broadcast("log", parsed)
        return True

    @staticmethod
    def _rule_matches(r, e):
        if e["severity"] > r["max_severity"]:
            return False
        if r["host"] and r["host"].lower() != (e["host"] or "").lower():
            return False
        if r["app"] and r["app"].lower() != (e["app"] or "").lower():
            return False
        if r["pattern"]:
            if r["rx"] is not None:
                return r["rx"].search(e["message"]) is not None
            return r["pattern"].lower() in e["message"].lower()
        return True

    def _get_rules_compiled(self, conn):
        with self._rules_lock:
            if self._rules_cache is not None:
                return self._rules_cache
            rows = conn.execute("SELECT * FROM rules WHERE enabled=1").fetchall()
            rules = []
            for row in rows:
                r = dict(row)
                r["rx"] = None
                if r["is_regex"] and r["pattern"]:
                    try:
                        r["rx"] = re.compile(r["pattern"], re.IGNORECASE)
                    except re.error:
                        continue
                rules.append(r)
            self._rules_cache = rules
            return rules

    def invalidate_rules(self):
        with self._rules_lock:
            self._rules_cache = None

    def rebuild_aggregates(self):
        """Wipe and recompute all aggregates + the row counter from the raw
        logs table. Heals statistics damaged by old versions or external
        edits. Runs in a background thread; ingest continues throughout."""
        def job():
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute("BEGIN IMMEDIATE")
                # zero everything and snapshot the boundary in ONE transaction:
                # rows <= max_id are recounted below; rows > max_id keep their
                # live writer increments. No gap, no double count.
                cur.execute("DELETE FROM agg_minute")
                cur.execute("DELETE FROM agg_host")
                cur.execute("INSERT INTO counters (key,value) VALUES ('total_logs',0)"
                            " ON CONFLICT(key) DO UPDATE SET value=0")
                row = cur.execute("SELECT MAX(id) m FROM logs").fetchone()
                max_id = row["m"] or 0
                conn.commit()
                self._scan_into_aggregates(conn, max_id)
                self.log_event("agg-rebuild", "statistics rebuild completed",
                               level="info")
            except Exception as ex:  # noqa: BLE001
                self.log_event("agg-rebuild", str(ex))
            finally:
                conn.close()
        threading.Thread(target=job, daemon=True, name="agg-rebuild").start()

    def _backfill_aggregates(self):
        """Populate aggregate tables from existing logs on first upgrade.
        Runs once in the background, chunked so ingest is never blocked."""
        conn = self._connect()
        try:
            if conn.execute("SELECT 1 FROM counters WHERE key='agg_backfilled'").fetchone():
                return  # already initialised
            # Snapshot the boundary: rows after max_id are handled by the live
            # writer, so processing only id <= max_id avoids double counting.
            row = conn.execute("SELECT MAX(id) m FROM logs").fetchone()
            max_id = row["m"] or 0
            self._scan_into_aggregates(conn, max_id)
            conn.execute("INSERT OR IGNORE INTO counters (key,value)"
                         " VALUES ('agg_backfilled',1)")
            conn.commit()
        except Exception as ex:  # noqa: BLE001
            self.log_event("agg-backfill", str(ex))
        finally:
            conn.close()

    def _scan_into_aggregates(self, conn, max_id):
        """Chunked scan of logs id<=max_id into agg tables + total counter."""
        last_id = 0
        total = 0
        while last_id < max_id:
            rows = conn.execute(
                "SELECT id, received_at, host, app, severity FROM logs"
                " WHERE id > ? AND id <= ? ORDER BY id LIMIT 100000",
                (last_id, max_id)).fetchall()
            if not rows:
                break
            agg, hosts = {}, {}
            for r in rows:
                k = (int(r["received_at"] // 60) * 60, r["host"], r["app"] or "")
                a = agg.setdefault(k, [0] * 9)
                a[max(0, min(7, r["severity"]))] += 1
                a[8] += 1
                h = hosts.setdefault(r["host"], [0, 0.0, 7])
                h[0] += 1
                h[1] = max(h[1], r["received_at"])
                h[2] = min(h[2], r["severity"])
            cur = conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            for (bucket, host, app), c in agg.items():
                cur.execute(
                    "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(bucket,host,app) DO UPDATE SET"
                    " c0=c0+excluded.c0, c1=c1+excluded.c1, c2=c2+excluded.c2,"
                    " c3=c3+excluded.c3, c4=c4+excluded.c4, c5=c5+excluded.c5,"
                    " c6=c6+excluded.c6, c7=c7+excluded.c7, n=n+excluded.n",
                    (bucket, host, app, *c))
            for host, (n, seen, worst) in hosts.items():
                cur.execute(
                    "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (?,?,?,?)"
                    " ON CONFLICT(host) DO UPDATE SET n=n+excluded.n,"
                    " last_seen=MAX(last_seen,excluded.last_seen),"
                    " worst=MIN(worst,excluded.worst)", (host, n, seen, worst))
            conn.commit()
            total += len(rows)
            last_id = rows[-1]["id"]
        conn.execute("INSERT INTO counters (key,value) VALUES ('total_logs',?)"
                     " ON CONFLICT(key) DO UPDATE SET value=value+excluded.value",
                     (total,))
        conn.commit()

    def _resync_counter(self):
        """Recompute the exact stored-row count at every startup and overwrite
        the counter. Even though counter updates are transactional now, this
        guarantees any drift from older versions or external edits heals
        itself on restart."""
        time.sleep(2)  # let backfill's flag check win the first-run race
        conn = self._connect()
        try:
            # wait for backfill to finish so we count a settled table
            for _ in range(600):
                if conn.execute("SELECT 1 FROM counters WHERE"
                                " key='agg_backfilled'").fetchone():
                    break
                time.sleep(1)
            # Read counter and COUNT(*) inside one read transaction: WAL gives
            # both from the same snapshot, so their difference is the exact
            # historical drift — applying the delta is correct even while the
            # writer keeps inserting concurrently.
            conn.execute("BEGIN")
            row = conn.execute("SELECT value FROM counters WHERE"
                               " key='total_logs'").fetchone()
            snap_counter = row["value"] if row else 0
            exact = conn.execute("SELECT COUNT(*) c FROM logs").fetchone()["c"]
            conn.execute("COMMIT")
            drift = exact - snap_counter
            if drift:
                conn.execute("INSERT INTO counters (key,value) VALUES ('total_logs',?)"
                             " ON CONFLICT(key) DO UPDATE SET value=value+?",
                             (exact, drift))
                conn.commit()
                self.log_event("counter-resync",
                               f"healed drift of {drift:+d} rows", level="info")
        except Exception as ex:  # noqa: BLE001
            self.log_event("counter-resync", str(ex))
        finally:
            conn.close()

    # ---------- compression of old messages ----------

    @staticmethod
    def _unpack_row(r):
        if r.get("compressed") and r.get("zraw") is not None:
            try:
                msg, raw = json.loads(zlib.decompress(r["zraw"]).decode())
                r["message"], r["raw"] = msg, raw
            except (zlib.error, ValueError, UnicodeDecodeError):
                pass
        r.pop("zraw", None)
        return r

    def compress_old(self):
        """zlib-compress message+raw of rows older than compress_after_days and
        drop them from the FTS index. Chunked; runs from the retention loop."""
        if self.compress_after_days <= 0:
            return 0
        cutoff = time.time() - self.compress_after_days * 86400
        conn = self._connect()
        done = 0
        try:
            while True:
                rows = conn.execute(
                    "SELECT id, message, raw FROM logs WHERE compressed=0 AND"
                    " received_at < ? LIMIT 5000", (cutoff,)).fetchall()
                if not rows:
                    break
                cur = conn.cursor()
                cur.execute("BEGIN IMMEDIATE")
                for r in rows:
                    if self.fts:
                        cur.execute("INSERT INTO logs_fts(logs_fts, rowid, message)"
                                    " VALUES ('delete', ?, ?)", (r["id"], r["message"]))
                    blob = zlib.compress(json.dumps(
                        [r["message"], r["raw"]]).encode(), 6)
                    cur.execute("UPDATE logs SET zraw=?, message='', raw='',"
                                " compressed=1 WHERE id=?", (blob, r["id"]))
                conn.commit()
                done += len(rows)
            if done and self.fts:
                conn.execute("INSERT INTO logs_fts(logs_fts) VALUES ('optimize')")
                conn.commit()
        except sqlite3.Error:
            conn.rollback()
        finally:
            conn.close()
        return done

    # ---------- retention ----------

    def _retention_loop(self):
        while not self._stop.wait(600):
            try:
                self.purge()
                self.compress_old()
            except Exception as ex:  # noqa: BLE001
                import traceback
                self.log_event("retention", f"{ex}\n{traceback.format_exc()[-800:]}")

    CHUNK = 50_000  # rows deleted per transaction: keeps write locks short

    def _chunked_delete(self, conn, where, params):
        """Delete matching rows in chunks. Each chunk is ONE transaction that
        deletes the rows, decrements the minute/host aggregates for exactly
        those rows, and decrements the total counter — so a crash at any
        moment leaves counter and aggregates consistent with the data.
        Returns rows removed."""
        removed = 0
        while True:
            rows = conn.execute(
                f"SELECT id, CAST(received_at/60 AS INT)*60 b, host, app, severity"
                f" FROM logs WHERE {where} ORDER BY id LIMIT {self.CHUNK}",
                params).fetchall()
            if not rows:
                return removed
            agg, hosts = {}, {}
            for r in rows:
                a = agg.setdefault((r["b"], r["host"], r["app"] or ""), [0] * 9)
                a[max(0, min(7, r["severity"]))] += 1
                a[8] += 1
                hosts[r["host"]] = hosts.get(r["host"], 0) + 1
            lo, hi = rows[0]["id"], rows[-1]["id"]
            cur = conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                if self.fts:
                    fts_rows = conn.execute(
                        "SELECT id, message FROM logs WHERE id >= ? AND id <= ?"
                        " AND compressed = 0", (lo, hi)).fetchall()
                    for fr in fts_rows:
                        cur.execute("INSERT INTO logs_fts(logs_fts, rowid, message)"
                                    " VALUES ('delete', ?, ?)", (fr["id"], fr["message"]))
                # same predicate + id range selects exactly the rows above
                cur.execute(f"DELETE FROM logs WHERE id >= ? AND id <= ? AND ({where})",
                            (lo, hi, *params))
                n_del = cur.rowcount
                for (bucket, host, app), c in agg.items():
                    cur.execute(
                        "UPDATE agg_minute SET"
                        " c0=MAX(0,c0-?), c1=MAX(0,c1-?), c2=MAX(0,c2-?), c3=MAX(0,c3-?),"
                        " c4=MAX(0,c4-?), c5=MAX(0,c5-?), c6=MAX(0,c6-?), c7=MAX(0,c7-?),"
                        " n=MAX(0,n-?) WHERE bucket=? AND host=? AND app=?",
                        (*c, bucket, host, app))
                for host, n in hosts.items():
                    cur.execute("UPDATE agg_host SET n=MAX(0,n-?) WHERE host=?",
                                (n, host))
                cur.execute("UPDATE counters SET value = MAX(0, value - ?)"
                            " WHERE key='total_logs'", (n_del,))
                conn.commit()
            except sqlite3.Error:
                conn.rollback()
                return removed
            removed += n_del
            if len(rows) < self.CHUNK:
                return removed

    def delete_host_logs(self, host, since=None, until=None):
        """Manually delete a host's logs — everything, or a time range.
        Aggregates and counters stay consistent (see _chunked_delete)."""
        conn = self._connect()
        try:
            where, params = ["host = ?"], [host]
            if since is not None:
                where.append("received_at >= ?"); params.append(float(since))
            if until is not None:
                where.append("received_at <= ?"); params.append(float(until))
            removed = self._chunked_delete(conn, " AND ".join(where), tuple(params))
            if since is None and until is None:
                # full wipe: remove every trace of the host
                conn.execute("DELETE FROM agg_minute WHERE host = ?", (host,))
                conn.execute("DELETE FROM agg_host WHERE host = ?", (host,))
            else:
                conn.execute("DELETE FROM agg_minute WHERE host = ? AND n <= 0", (host,))
                conn.execute("DELETE FROM agg_host WHERE host = ? AND n <= 0", (host,))
            conn.commit()
            return removed
        finally:
            conn.close()

    def purge(self):
        conn = self._connect()
        try:
            now = time.time()
            cutoff = now - self.retention_days * 86400
            overrides = conn.execute("SELECT host, days FROM host_retention").fetchall()
            sev_rules = conn.execute(
                "SELECT severity, days FROM severity_retention").fetchall()
            removed = 0
            guards, gparams = [], []
            if overrides:
                guards.append(f"host NOT IN ({','.join('?' * len(overrides))})")
                gparams += [r["host"] for r in overrides]
            if sev_rules:
                guards.append(f"severity NOT IN ({','.join('?' * len(sev_rules))})")
                gparams += [r["severity"] for r in sev_rules]
            guard_sql = (" AND " + " AND ".join(guards)) if guards else ""
            removed += self._chunked_delete(
                conn, "received_at < ?" + guard_sql, (cutoff, *gparams))
            # severity tiers (skip hosts that have their own rule)
            host_guard = ""
            hparams = []
            if overrides:
                host_guard = f" AND host NOT IN ({','.join('?' * len(overrides))})"
                hparams = [r["host"] for r in overrides]
            for r in sev_rules:
                removed += self._chunked_delete(
                    conn, "severity = ? AND received_at < ?" + host_guard,
                    (r["severity"], now - r["days"] * 86400, *hparams))
            # host rules govern everything for that host
            for r in overrides:
                removed += self._chunked_delete(
                    conn, "host = ? AND received_at < ?",
                    (r["host"], now - r["days"] * 86400))
            # aggregates follow the same horizons (minute granularity)
            agg_cutoff = cutoff
            horizons = [now - r["days"] * 86400 for r in overrides] + \
                       [now - r["days"] * 86400 for r in sev_rules]
            if horizons:
                agg_cutoff = min(cutoff, *horizons)
            if sev_rules:
                # severity tiers are global: keep minute aggregates to the
                # longest horizon so long-lived severities remain charted
                conn.execute("DELETE FROM agg_minute WHERE bucket < ?", (agg_cutoff,))
            elif overrides:
                for r in overrides:
                    conn.execute("DELETE FROM agg_minute WHERE host = ? AND bucket < ?",
                                 (r["host"], now - r["days"] * 86400))
                conn.execute(
                    f"DELETE FROM agg_minute WHERE bucket < ? AND host NOT IN "
                    f"({','.join('?' * len(overrides))})",
                    (cutoff, *[r["host"] for r in overrides]))
            else:
                conn.execute("DELETE FROM agg_minute WHERE bucket < ?", (cutoff,))
            conn.execute("DELETE FROM agg_minute WHERE n <= 0")
            conn.execute("DELETE FROM agg_host WHERE n <= 0")
            conn.execute("DELETE FROM alerts WHERE created_at < ?", (cutoff,))
            conn.commit()
            if self.fts and removed:
                conn.execute("INSERT INTO logs_fts(logs_fts) VALUES ('optimize')")
                conn.commit()
        finally:
            conn.close()

    # ---------- queries (called from HTTP threads; each opens its own cursor) ----------

    def _build_where(self, q="", severity=None, facility=None, host="", app="",
                     since=None, until=None, before_id=None):
        where, params = [], []
        joins = ""
        if q:
            if self.fts:
                joins = "JOIN logs_fts f ON f.rowid = logs.id"
                where.append("logs_fts MATCH ?")
                # quote each token so user input can't break FTS syntax
                tokens = [t.replace('"', '""') for t in q.split()]
                params.append(" ".join(f'"{t}"' for t in tokens))
            else:
                where.append("logs.message LIKE ?")
                params.append(f"%{q}%")
        if severity is not None:
            sevs = [int(s) for s in str(severity).split(",") if s.strip().isdigit()]
            if sevs:
                where.append(f"logs.severity IN ({','.join('?' * len(sevs))})")
                params.extend(sevs)
        if facility is not None and str(facility).strip() != "":
            where.append("logs.facility = ?")
            params.append(int(facility))
        if host:
            where.append("logs.host = ?")
            params.append(host)
        if app:
            where.append("logs.app = ?")
            params.append(app)
        if since:
            where.append("logs.received_at >= ?")
            params.append(float(since))
        if until:
            where.append("logs.received_at <= ?")
            params.append(float(until))
        if before_id:
            where.append("logs.id < ?")
            params.append(int(before_id))
        return joins, where, params

    def query_logs(self, conn, limit=100, **filters):
        joins, where, params = self._build_where(**filters)
        sql = f"SELECT logs.* FROM logs {joins}"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY logs.id DESC LIMIT ?"
        params.append(min(int(limit), 1000))
        return [self._unpack_row(dict(r)) for r in conn.execute(sql, params).fetchall()]

    def iter_logs(self, conn, batch=5000, **filters):
        """Yield ALL matching rows oldest-first in batches — for exports."""
        joins, where, params = self._build_where(**filters)
        sql = f"SELECT logs.* FROM logs {joins}"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY logs.id ASC"
        cur = conn.execute(sql, params)
        while True:
            rows = cur.fetchmany(batch)
            if not rows:
                break
            yield [self._unpack_row(dict(r)) for r in rows]

    def pulse(self, conn):
        """Per-second counts for the last 60 seconds, by severity band."""
        now = int(time.time())
        rows = {r["s"]: (r["e"], r["w"], r["i"]) for r in conn.execute(
            "SELECT CAST(received_at AS INT) s, "
            "SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) e, "
            "SUM(CASE WHEN severity=4 THEN 1 ELSE 0 END) w, "
            "SUM(CASE WHEN severity>=5 THEN 1 ELSE 0 END) i "
            "FROM logs WHERE received_at >= ? GROUP BY s", (now - 59,))}
        return [list(rows.get(t, (0, 0, 0))) for t in range(now - 59, now + 1)]

    def histogram(self, conn, since, until, buckets=60, **filters):
        """Message counts per time bucket in [since, until], split by severity band.
        Uses minute aggregates when possible; falls back to raw logs for
        text-search or facility filters, or sub-minute buckets."""
        since, until = float(since), float(until)
        buckets = max(10, min(240, int(buckets)))
        if until <= since:
            until = since + 1
        width = (until - since) / buckets
        filters.pop("since", None), filters.pop("until", None)

        if not filters.get("q") and filters.get("facility") in (None, "") and width >= 60:
            where, params = ["bucket >= ?", "bucket <= ?"], [since - 60, until]
            if filters.get("host"):
                where.append("host = ?"); params.append(filters["host"])
            if filters.get("app"):
                where.append("app = ?"); params.append(filters["app"])
            sevs = [int(s) for s in str(filters.get("severity") or "").split(",")
                    if s.strip().isdigit()] or list(range(8))
            e_cols = "+".join(f"c{i}" for i in sevs if i <= 3) or "0"
            w_cols = "+".join(f"c{i}" for i in sevs if i == 4) or "0"
            i_cols = "+".join(f"c{i}" for i in sevs if i >= 5) or "0"
            sql = (f"SELECT CAST((bucket - ?) / ? AS INT) AS b, SUM({e_cols}) e,"
                   f" SUM({w_cols}) w, SUM({i_cols}) i FROM agg_minute WHERE "
                   + " AND ".join(where) + " GROUP BY b")
            rows = {r["b"]: (r["e"], r["w"], r["i"])
                    for r in conn.execute(sql, [since, width, *params])}
            out = []
            for n in range(buckets):
                e, w, i = rows.get(n, (0, 0, 0))
                out.append({"t": since + n * width, "err": e, "warn": w, "info": i})
            return {"since": since, "until": until, "width": width, "buckets": out,
                    "total": sum(b["err"] + b["warn"] + b["info"] for b in out)}
        joins, where, params = self._build_where(since=since, until=until, **filters)
        sql = (f"SELECT CAST((logs.received_at - ?) / ? AS INT) AS b, "
               "SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) e, "
               "SUM(CASE WHEN severity=4 THEN 1 ELSE 0 END) w, "
               "SUM(CASE WHEN severity>=5 THEN 1 ELSE 0 END) i "
               f"FROM logs {joins} WHERE " + " AND ".join(where) + " GROUP BY b")
        rows = {r["b"]: (r["e"], r["w"], r["i"])
                for r in conn.execute(sql, [since, width, *params])}
        out = []
        for n in range(buckets):
            e, w, i = rows.get(n, (0, 0, 0))
            out.append({"t": since + n * width, "err": e, "warn": w, "info": i})
        return {"since": since, "until": until, "width": width, "buckets": out,
                "total": sum(b["err"] + b["warn"] + b["info"] for b in out)}

    def stats(self, conn):
        now = time.time()
        row = conn.execute("SELECT value FROM counters WHERE key='total_logs'").fetchone()
        total = row["value"] if row else 0
        day = conn.execute(
            "SELECT SUM(n) n, SUM(c0) c0, SUM(c1) c1, SUM(c2) c2, SUM(c3) c3,"
            " SUM(c4) c4, SUM(c5) c5, SUM(c6) c6, SUM(c7) c7"
            " FROM agg_minute WHERE bucket > ?", (now - 86400,)).fetchone()
        by_sev = {i: day[f"c{i}"] or 0 for i in range(8)}
        last_hour = conn.execute(
            "SELECT COALESCE(SUM(n),0) n FROM agg_minute WHERE bucket > ?",
            (now - 3600,)).fetchone()["n"]
        top_hosts = [dict(r) for r in conn.execute(
            "SELECT host, SUM(n) c FROM agg_minute WHERE bucket > ? "
            "GROUP BY host ORDER BY c DESC LIMIT 10", (now - 86400,))]
        top_apps = [dict(r) for r in conn.execute(
            "SELECT app, SUM(n) c FROM agg_minute WHERE bucket > ? AND app != '' "
            "GROUP BY app ORDER BY c DESC LIMIT 10", (now - 86400,))]
        rows = conn.execute(
            "SELECT bucket b, SUM(c0+c1+c2+c3) e, SUM(c4) w, SUM(c5+c6+c7) i "
            "FROM agg_minute WHERE bucket > ? GROUP BY bucket ORDER BY bucket",
            (now - 3600,)).fetchall()
        timeline = {r["b"]: (r["e"], r["w"], r["i"]) for r in rows}
        start = int(now / 60) * 60 - 59 * 60
        buckets = []
        for t in range(start, start + 60 * 60, 60):
            e, w, i = timeline.get(t, (0, 0, 0))
            buckets.append({"t": t, "err": e, "warn": w, "info": i})
        unacked = conn.execute("SELECT COUNT(*) c FROM alerts WHERE acked=0").fetchone()["c"]
        return {"total": total, "last_hour": last_hour, "by_severity": by_sev,
                "top_hosts": top_hosts, "top_apps": top_apps, "timeline": buckets,
                "unacked_alerts": unacked, "dropped": self.dropped,
                "queue_depth": self.queue.qsize(), "fts": self.fts}

    def hosts(self, conn):
        return [dict(r) for r in conn.execute(
            "SELECT host, n c, last_seen, worst "
            "FROM agg_host ORDER BY last_seen DESC LIMIT 200")]

    def distinct_apps(self, conn):
        return [r["app"] for r in conn.execute(
            "SELECT DISTINCT app FROM logs WHERE app != '' ORDER BY app LIMIT 200")]

    @staticmethod
    def get_setting(conn, key, default=None):
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    SETTING_STRINGS = ("tz", "time_format", "date_format", "theme",
                       "allow_cidrs", "forward_host", "forward_proto",
                       "forward_enabled")

    def set_settings(self, conn, body):
        for key, lo, hi in (("retention_days", 1, 3650),
                            ("compress_after_days", 0, 3650),
                            ("forward_port", 1, 65535), ("forward_min_severity", 0, 7)):
            if body.get(key) is None:
                continue
            val = max(lo, min(hi, int(body[key])))
            conn.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(val)))
            setattr(self, key, val)
        for key in self.SETTING_STRINGS:
            if key in body:
                conn.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                             "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                             (key, str(body[key])[:64]))
        conn.commit()

    def display_settings(self, conn):
        return {
            "tz": self.get_setting(conn, "tz", ""),
            "time_format": self.get_setting(conn, "time_format", "24"),
            "date_format": self.get_setting(conn, "date_format", "ymd"),
        }

    def reload_runtime(self, conn):
        """(Re)apply settings that live threads consult: sender allowlist,
        forwarding target, compression horizon."""
        nets = []
        for part in (self.get_setting(conn, "allow_cidrs", "") or "").split(","):
            part = part.strip()
            if not part:
                continue
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue
        self.allow_networks = nets
        self._allow_cache = {}
        self.compress_after_days = int(self.get_setting(conn, "compress_after_days", 0) or 0)
        if self.forwarder is not None:
            self.forwarder.configure(
                enabled=self.get_setting(conn, "forward_enabled", "0") == "1",
                host=self.get_setting(conn, "forward_host", ""),
                port=int(self.get_setting(conn, "forward_port", 514) or 514),
                proto=self.get_setting(conn, "forward_proto", "udp"),
                min_severity=int(self.get_setting(conn, "forward_min_severity", 7) or 7))

    def ip_allowed(self, ip):
        if not self.allow_networks:
            return True
        hit = self._allow_cache.get(ip)
        if hit is not None:
            return hit
        try:
            addr = ipaddress.ip_address(ip)
            ok = any(addr in n for n in self.allow_networks)
        except ValueError:
            ok = False
        if len(self._allow_cache) > 10_000:
            self._allow_cache.clear()
        self._allow_cache[ip] = ok
        if not ok:
            self.rejected += 1
        return ok

    def severity_retention(self, conn):
        return [dict(r) for r in conn.execute(
            "SELECT severity, days FROM severity_retention ORDER BY severity")]

    def set_severity_retention(self, conn, severity, days):
        conn.execute("INSERT INTO severity_retention(severity,days) VALUES(?,?)"
                     " ON CONFLICT(severity) DO UPDATE SET days=excluded.days",
                     (max(0, min(7, int(severity))), max(1, min(3650, int(days)))))
        conn.commit()

    def delete_severity_retention(self, conn, severity):
        conn.execute("DELETE FROM severity_retention WHERE severity=?", (int(severity),))
        conn.commit()

    def saved_views(self, conn):
        return [dict(r) for r in conn.execute(
            "SELECT id, name, hash FROM saved_views ORDER BY name")]

    def add_saved_view(self, conn, name, hash_):
        conn.execute("INSERT INTO saved_views (name, hash, created_at) VALUES (?,?,?)",
                     (name[:80], hash_[:500], time.time()))
        conn.commit()

    def delete_saved_view(self, conn, vid):
        conn.execute("DELETE FROM saved_views WHERE id=?", (int(vid),))
        conn.commit()

    def host_retention(self, conn):
        return [dict(r) for r in conn.execute(
            "SELECT host, days FROM host_retention ORDER BY host")]

    def set_host_retention(self, conn, host, days):
        days = max(1, min(3650, int(days)))
        conn.execute("INSERT INTO host_retention(host,days) VALUES(?,?) "
                     "ON CONFLICT(host) DO UPDATE SET days=excluded.days", (host, days))
        conn.commit()

    def delete_host_retention(self, conn, host):
        conn.execute("DELETE FROM host_retention WHERE host=?", (host,))
        conn.commit()

    def storage(self):
        import os, shutil
        size = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                size += os.path.getsize(self.path + suffix)
            except OSError:
                pass
        try:
            du = shutil.disk_usage(os.path.dirname(self.path) or ".")
            disk = {"total": du.total, "free": du.free, "used": du.used}
        except OSError:
            disk = {"total": 0, "free": 0, "used": 0}
        return {"db_bytes": size, "disk": disk}

    def clear_logs(self, conn):
        if self.fts:
            conn.execute("INSERT INTO logs_fts(logs_fts) VALUES ('rebuild')")
        conn.execute("DELETE FROM logs")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM agg_minute")
        conn.execute("DELETE FROM agg_host")
        conn.execute("UPDATE counters SET value=0 WHERE key='total_logs'")
        conn.commit()

    def stop(self):
        self._stop.set()
