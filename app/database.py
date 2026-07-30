"""PostgreSQL storage: batched writer, full-text search, retention, alerts."""

import ipaddress
import io
import json
import queue
import re
import threading
import time

import psycopg2
import psycopg2.pool
import psycopg2.extras

from . import parser

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
  id BIGSERIAL PRIMARY KEY,
  received_at DOUBLE PRECISION NOT NULL,
  ts TEXT,
  host TEXT, app TEXT, procid TEXT, msgid TEXT,
  facility SMALLINT, severity SMALLINT,
  proto TEXT, src_ip TEXT,
  message TEXT, raw TEXT,
  structured JSONB
);
CREATE INDEX IF NOT EXISTS idx_logs_received ON logs(received_at);
CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(host);
CREATE INDEX IF NOT EXISTS idx_logs_sev ON logs(severity);
CREATE INDEX IF NOT EXISTS idx_logs_app ON logs(app);

CREATE TABLE IF NOT EXISTS rules (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER DEFAULT 1,
  pattern TEXT DEFAULT '',
  is_regex INTEGER DEFAULT 0,
  max_severity INTEGER DEFAULT 7,
  host TEXT DEFAULT '',
  app TEXT DEFAULT '',
  created_at DOUBLE PRECISION
);

CREATE TABLE IF NOT EXISTS alerts (
  id BIGSERIAL PRIMARY KEY,
  rule_id INTEGER,
  rule_name TEXT,
  log_id BIGINT,
  host TEXT, severity SMALLINT, message TEXT,
  created_at DOUBLE PRECISION,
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

CREATE TABLE IF NOT EXISTS agg_minute (
  bucket DOUBLE PRECISION NOT NULL,
  host TEXT NOT NULL,
  app TEXT NOT NULL,
  c0 INTEGER DEFAULT 0, c1 INTEGER DEFAULT 0, c2 INTEGER DEFAULT 0, c3 INTEGER DEFAULT 0,
  c4 INTEGER DEFAULT 0, c5 INTEGER DEFAULT 0, c6 INTEGER DEFAULT 0, c7 INTEGER DEFAULT 0,
  n INTEGER DEFAULT 0,
  PRIMARY KEY (bucket, host, app)
);
CREATE INDEX IF NOT EXISTS idx_agg_bucket ON agg_minute(bucket);

CREATE TABLE IF NOT EXISTS agg_host (
  host TEXT PRIMARY KEY,
  n BIGINT DEFAULT 0,
  last_seen DOUBLE PRECISION,
  worst INTEGER DEFAULT 7
);

CREATE TABLE IF NOT EXISTS counters (
  key TEXT PRIMARY KEY,
  value BIGINT
);

CREATE TABLE IF NOT EXISTS severity_retention (
  severity SMALLINT PRIMARY KEY,
  days INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS service_events (
  id SERIAL PRIMARY KEY,
  created_at DOUBLE PRECISION,
  source TEXT,
  level TEXT,
  message TEXT
);

CREATE TABLE IF NOT EXISTS saved_views (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  hash TEXT NOT NULL,
  created_at DOUBLE PRECISION
);
"""

LOG_COLS = ("received_at", "ts", "host", "app", "procid", "msgid",
            "facility", "severity", "proto", "src_ip", "message", "raw", "structured")

COPY_SQL = f"COPY logs ({','.join(LOG_COLS)}) FROM STDIN WITH (FORMAT text, NULL '\\N', DELIMITER E'\\t')"


def _row_to_dict(row, cursor):
    """Convert a psycopg2 Row/tuple to dict using cursor description."""
    if row is None:
        return None
    desc = cursor.description
    if desc:
        return {col[0]: row[i] for i, col in enumerate(desc)}
    return dict(row)


class Database:
    def __init__(self, host, port, dbname, user, password,
                 retention_days=30, broadcast=None):
        self.dsn = f"host={host} port={port} dbname={dbname} user={user} password={password}"
        self.retention_days = retention_days
        self.broadcast = broadcast or (lambda kind, data: None)
        self.queue = queue.Queue(maxsize=200_000)
        self.dropped = 0
        self._stop = threading.Event()
        self._rules_cache = None
        self._rules_lock = threading.Lock()

        self.forwarder = None
        self.allow_networks = []
        self._allow_cache = {}
        self.rejected = 0
        self.fts = False  # not used with PostgreSQL; kept for interface compat

        self._event_queue = queue.Queue(maxsize=5000)
        self._pool = psycopg2.pool.ThreadedConnectionPool(2, 20, self.dsn)
        conn = self._pool.getconn()
        try:
            cur = conn.cursor()
            cur.execute(SCHEMA)
            conn.commit()
            self.retention_days = int(self._get_setting(cur, "retention_days", retention_days))
            self._reload_runtime(cur)
            cur.close()
        finally:
            self._pool.putconn(conn)

        threading.Thread(target=self._event_drain_loop, daemon=True,
                         name="event-drain").start()
        self._writer = threading.Thread(target=self._writer_loop, daemon=True,
                                        name="db-writer")
        self._writer.start()
        threading.Thread(target=self._retention_loop, daemon=True,
                         name="retention").start()

    # ---------- connection helpers ----------

    def _getconn(self):
        return self._pool.getconn()

    def _putconn(self, conn):
        try:
            self._pool.putconn(conn)
        except Exception:
            pass

    def _get_cursor(self):
        conn = self._getconn()
        return conn, conn.cursor()

    # ---------- service event log ----------

    def log_event(self, source, message, level="error"):
        try:
            self._event_queue.put_nowait((time.time(), source, level, str(message)[:2000]))
        except queue.Full:
            pass

    def _event_drain_loop(self):
        batch = []
        while not self._stop.wait(5):
            try:
                batch.append(self._event_queue.get_nowait())
            except queue.Empty:
                pass
            if not batch:
                continue
            conn = self._getconn()
            try:
                cur = conn.cursor()
                psycopg2.extras.execute_batch(
                    cur,
                    "INSERT INTO service_events (created_at, source, level, message)"
                    " VALUES (%s,%s,%s,%s)", batch, page_size=500)
                cur.execute(
                    "DELETE FROM service_events WHERE id NOT IN"
                    " (SELECT id FROM service_events ORDER BY id DESC LIMIT 500)")
                conn.commit()
                batch.clear()
            except Exception:
                conn.rollback()
                batch.clear()
            finally:
                self._putconn(conn)

    def service_events(self, cur, limit=100):
        cur.execute(
            "SELECT created_at, source, level, message FROM service_events"
            " ORDER BY id DESC LIMIT %s", (min(int(limit), 500),))
        return [dict(r) for r in cur.fetchall()]

    # ---------- ingest ----------

    def ingest_raw(self, raw_bytes, proto, src_ip):
        try:
            self.queue.put_nowait((raw_bytes, proto, src_ip, time.time()))
        except queue.Full:
            self.dropped += 1

    def ingest(self, entry):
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

    # ---------- writer ----------

    def _writer_loop(self):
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
                    if self._write_batch(batch):
                        break
                    if attempt == 1:
                        self.log_event("writer",
                                       f"batch of {len(batch)} deferred, retrying",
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
            except Exception as ex:
                import traceback
                self.log_event("writer", f"{ex}\n{traceback.format_exc()[-800:]}")
                time.sleep(1)

    def _write_batch(self, batch):
        parsed = [e for e in map(self._to_entry, batch) if e]
        if not parsed:
            return True
        conn = self._getconn()
        try:
            cur = conn.cursor()

            # ---- COPY bulk insert (fastest path) ----
            buf = io.StringIO()
            for e in parsed:
                fields = [
                    str(e["received_at"]),
                    e.get("ts") or "\\N",
                    (e.get("host") or "").replace("\t", " ").replace("\n", " "),
                    (e.get("app") or "").replace("\t", " ").replace("\n", " "),
                    (e.get("procid") or "").replace("\t", " ").replace("\n", " "),
                    (e.get("msgid") or "").replace("\t", " ").replace("\n", " "),
                    str(e.get("facility", 0)),
                    str(e.get("severity", 6)),
                    (e.get("proto") or "").replace("\t", " ").replace("\n", " "),
                    (e.get("src_ip") or "").replace("\t", " ").replace("\n", " "),
                    (e.get("message") or "").replace("\t", " ").replace("\n", "\\n"),
                    (e.get("raw") or "").replace("\t", " ").replace("\n", "\\n"),
                    json.dumps(e["structured"]) if e.get("structured") else "\\N",
                ]
                buf.write("\t".join(fields) + "\n")

            buf.seek(0)
            cur.copy_expert(COPY_SQL, buf)

            cur.execute("SELECT currval(pg_get_serial_sequence('logs','id'))")
            last_id = cur.fetchone()[0]
            first_id = last_id - len(parsed) + 1
            for i, e in enumerate(parsed):
                e["id"] = first_id + i

            # ---- aggregates (in same transaction) ----
            agg = {}
            hosts = {}
            alert_rows = []
            rules = self._get_rules_compiled(cur)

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
                psycopg2.extras.execute_batch(
                    cur,
                    "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    " ON CONFLICT (bucket,host,app) DO UPDATE SET"
                    " c0=agg_minute.c0+excluded.c0, c1=agg_minute.c1+excluded.c1,"
                    " c2=agg_minute.c2+excluded.c2, c3=agg_minute.c3+excluded.c3,"
                    " c4=agg_minute.c4+excluded.c4, c5=agg_minute.c5+excluded.c5,"
                    " c6=agg_minute.c6+excluded.c6, c7=agg_minute.c7+excluded.c7,"
                    " n=agg_minute.n+excluded.n",
                    [(b, h, a, *c) for (b, h, a), c in agg.items()],
                    page_size=500)
            if hosts:
                psycopg2.extras.execute_batch(
                    cur,
                    "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (%s,%s,%s,%s)"
                    " ON CONFLICT (host) DO UPDATE SET"
                    " n=agg_host.n+excluded.n,"
                    " last_seen=GREATEST(agg_host.last_seen,excluded.last_seen),"
                    " worst=LEAST(agg_host.worst,excluded.worst)",
                    [(host, n, seen, worst)
                     for host, (n, seen, worst) in hosts.items()],
                    page_size=500)
            cur.execute(
                "INSERT INTO counters (key,value) VALUES ('total_logs',%s)"
                " ON CONFLICT (key) DO UPDATE SET value=counters.value+excluded.value",
                (len(parsed),))
            if alert_rows:
                psycopg2.extras.execute_batch(
                    cur,
                    "INSERT INTO alerts (rule_id,rule_name,log_id,host,"
                    "severity,message,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    alert_rows, page_size=500)
            conn.commit()
        except Exception as ex:
            try:
                conn.rollback()
            except Exception:
                pass
            print(f"WRITER BATCH FAILED: {ex}", flush=True)
            self.log_event("writer", f"batch write failed: {ex}")
            return False
        finally:
            self._putconn(conn)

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

    # ---------- rules ----------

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

    def _get_rules_compiled(self, cur):
        with self._rules_lock:
            if self._rules_cache is not None:
                return self._rules_cache
            cur.execute("SELECT * FROM rules WHERE enabled=1")
            rows = cur.fetchall()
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
        def job():
            conn = self._getconn()
            try:
                cur = conn.cursor()
                cur.execute("DELETE FROM agg_minute")
                cur.execute("DELETE FROM agg_host")
                cur.execute(
                    "INSERT INTO counters (key,value) VALUES ('total_logs',0)"
                    " ON CONFLICT (key) DO UPDATE SET value=0")
                cur.execute("SELECT COALESCE(MAX(id),0) FROM logs")
                max_id = cur.fetchone()[0]
                conn.commit()
                self._scan_into_aggregates(conn, max_id)
                self.log_event("agg-rebuild", "statistics rebuild completed",
                               level="info")
            except Exception as ex:
                self.log_event("agg-rebuild", str(ex))
            finally:
                self._putconn(conn)
        threading.Thread(target=job, daemon=True, name="agg-rebuild").start()

    def _scan_into_aggregates(self, conn, max_id):
        last_id = 0
        total = 0
        cur = conn.cursor()
        while last_id < max_id:
            cur.execute(
                "SELECT id, received_at, host, app, severity FROM logs"
                " WHERE id > %s AND id <= %s ORDER BY id LIMIT 100000",
                (last_id, max_id))
            rows = cur.fetchall()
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
            psycopg2.extras.execute_batch(
                cur,
                "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (bucket,host,app) DO UPDATE SET"
                " c0=agg_minute.c0+excluded.c0, c1=agg_minute.c1+excluded.c1,"
                " c2=agg_minute.c2+excluded.c2, c3=agg_minute.c3+excluded.c3,"
                " c4=agg_minute.c4+excluded.c4, c5=agg_minute.c5+excluded.c5,"
                " c6=agg_minute.c6+excluded.c6, c7=agg_minute.c7+excluded.c7,"
                " n=agg_minute.n+excluded.n",
                [(b, h, a, *c) for (b, h, a), c in agg.items()],
                page_size=500)
            psycopg2.extras.execute_batch(
                cur,
                "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (%s,%s,%s,%s)"
                " ON CONFLICT (host) DO UPDATE SET"
                " n=agg_host.n+excluded.n,"
                " last_seen=GREATEST(agg_host.last_seen,excluded.last_seen),"
                " worst=LEAST(agg_host.worst,excluded.worst)",
                [(host, n, seen, worst)
                 for host, (n, seen, worst) in hosts.items()],
                page_size=500)
            conn.commit()
            total += len(rows)
            last_id = rows[-1]["id"]
        cur.execute(
            "INSERT INTO counters (key,value) VALUES ('total_logs',%s)"
            " ON CONFLICT (key) DO UPDATE SET value=counters.value+excluded.value",
            (total,))
        conn.commit()

    # ---------- retention ----------

    def _retention_loop(self):
        while not self._stop.wait(600):
            try:
                self.purge()
            except Exception as ex:
                import traceback
                self.log_event("retention", f"{ex}\n{traceback.format_exc()[-800:]}")

    def purge(self):
        conn = self._getconn()
        try:
            cur = conn.cursor()
            now = time.time()
            cutoff = now - self.retention_days * 86400
            cur.execute("SELECT host, days FROM host_retention")
            overrides = cur.fetchall()
            cur.execute("SELECT severity, days FROM severity_retention")
            sev_rules = cur.fetchall()
            removed = 0

            # default retention
            guards, gparams = [], []
            if overrides:
                guards.append(f"host NOT IN ({','.join(['%s']*len(overrides))})")
                gparams += [r[0] for r in overrides]
            if sev_rules:
                guards.append(f"severity NOT IN ({','.join(['%s']*len(sev_rules))})")
                gparams += [r[0] for r in sev_rules]
            guard_sql = (" AND " + " AND ".join(guards)) if guards else ""
            removed += self._chunked_delete(
                cur, "received_at < %s" + guard_sql, (cutoff, *gparams))

            # severity tiers
            host_guard = ""
            hparams = []
            if overrides:
                host_guard = f" AND host NOT IN ({','.join(['%s']*len(overrides))})"
                hparams = [r[0] for r in overrides]
            for r in sev_rules:
                removed += self._chunked_delete(
                    cur, "severity = %s AND received_at < %s" + host_guard,
                    (r[0], now - r[1] * 86400, *hparams))
            for r in overrides:
                removed += self._chunked_delete(
                    cur, "host = %s AND received_at < %s",
                    (r[0], now - r[1] * 86400))

            # aggregates
            agg_cutoff = cutoff
            horizons = [now - r[1] * 86400 for r in overrides] + \
                       [now - r[1] * 86400 for r in sev_rules]
            if horizons:
                agg_cutoff = min(cutoff, *horizons)
            if sev_rules:
                cur.execute("DELETE FROM agg_minute WHERE bucket < %s", (agg_cutoff,))
            elif overrides:
                for r in overrides:
                    cur.execute("DELETE FROM agg_minute WHERE host = %s AND bucket < %s",
                                (r[0], now - r[1] * 86400))
                cur.execute(
                    f"DELETE FROM agg_minute WHERE bucket < %s AND host NOT IN "
                    f"({','.join(['%s']*len(overrides))})",
                    (cutoff, *[r[0] for r in overrides]))
            else:
                cur.execute("DELETE FROM agg_minute WHERE bucket < %s", (cutoff,))
            cur.execute("DELETE FROM agg_minute WHERE n <= 0")
            cur.execute("DELETE FROM agg_host WHERE n <= 0")
            cur.execute("DELETE FROM alerts WHERE created_at < %s", (cutoff,))
            conn.commit()
        finally:
            self._putconn(conn)

    CHUNK = 50_000

    def _chunked_delete(self, cur, where, params):
        removed = 0
        while True:
            cur.execute(
                f"SELECT id, FLOOR(received_at/60)*60 b, host, app, severity"
                f" FROM logs WHERE {where} ORDER BY id LIMIT {self.CHUNK}",
                params)
            rows = cur.fetchall()
            if not rows:
                return removed
            agg, hosts = {}, {}
            for r in rows:
                a = agg.setdefault((r[1], r[2], r[3] or ""), [0] * 9)
                a[max(0, min(7, r[4]))] += 1
                a[8] += 1
                hosts[r[2]] = hosts.get(r[2], 0) + 1
            lo, hi = rows[0][0], rows[-1][0]
            cur.execute(f"DELETE FROM logs WHERE id >= %s AND id <= %s AND ({where})",
                        (lo, hi, *params))
            n_del = cur.rowcount
            for (bucket, host, app), c in agg.items():
                cur.execute(
                    "UPDATE agg_minute SET"
                    " c0=GREATEST(0,c0-%s), c1=GREATEST(0,c1-%s), c2=GREATEST(0,c2-%s),"
                    " c3=GREATEST(0,c3-%s), c4=GREATEST(0,c4-%s), c5=GREATEST(0,c5-%s),"
                    " c6=GREATEST(0,c6-%s), c7=GREATEST(0,c7-%s),"
                    " n=GREATEST(0,n-%s) WHERE bucket=%s AND host=%s AND app=%s",
                    (*c, bucket, host, app))
            for host, n in hosts.items():
                cur.execute("UPDATE agg_host SET n=GREATEST(0,n-%s) WHERE host=%s",
                            (n, host))
            cur.execute("UPDATE counters SET value = GREATEST(0, value - %s)"
                        " WHERE key='total_logs'", (n_del,))
            removed += n_del
            if len(rows) < self.CHUNK:
                return removed

    def delete_host_logs(self, host, since=None, until=None):
        conn = self._getconn()
        try:
            cur = conn.cursor()
            where, params = ["host = %s"], [host]
            if since is not None:
                where.append("received_at >= %s"); params.append(float(since))
            if until is not None:
                where.append("received_at <= %s"); params.append(float(until))
            removed = self._chunked_delete(cur, " AND ".join(where), tuple(params))
            if since is None and until is None:
                cur.execute("DELETE FROM agg_minute WHERE host = %s", (host,))
                cur.execute("DELETE FROM agg_host WHERE host = %s", (host,))
            else:
                cur.execute("DELETE FROM agg_minute WHERE host = %s AND n <= 0", (host,))
                cur.execute("DELETE FROM agg_host WHERE host = %s AND n <= 0", (host,))
            conn.commit()
            return removed
        finally:
            self._putconn(conn)

    # ---------- settings ----------

    def _get_setting(self, cur, key, default=None):
        cur.execute("SELECT value FROM settings WHERE key=%s", (key,))
        row = cur.fetchone()
        if not row:
            return default
        try:
            return row["value"]
        except (KeyError, TypeError):
            return row[0]

    def _reload_runtime(self, cur):
        nets = []
        for part in (self._get_setting(cur, "allow_cidrs", "") or "").split(","):
            part = part.strip()
            if not part:
                continue
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue
        self.allow_networks = nets
        self._allow_cache = {}

    SETTING_STRINGS = ("tz", "time_format", "date_format", "theme",
                       "allow_cidrs", "forward_host", "forward_proto",
                       "forward_enabled")

    def set_settings(self, cur, body):
        for key, lo, hi in (("retention_days", 1, 3650),
                            ("compress_after_days", 0, 3650),
                            ("forward_port", 1, 65535), ("forward_min_severity", 0, 7)):
            if body.get(key) is None:
                continue
            val = max(lo, min(hi, int(body[key])))
            cur.execute(
                "INSERT INTO settings (key,value) VALUES (%s,%s)"
                " ON CONFLICT (key) DO UPDATE SET value=excluded.value", (key, str(val)))
            setattr(self, key, val)
        for key in self.SETTING_STRINGS:
            if key in body:
                cur.execute(
                    "INSERT INTO settings (key,value) VALUES (%s,%s)"
                    " ON CONFLICT (key) DO UPDATE SET value=excluded.value",
                    (key, str(body[key])[:64]))

    def display_settings(self, cur):
        return {
            "tz": self._get_setting(cur, "tz", ""),
            "time_format": self._get_setting(cur, "time_format", "24"),
            "date_format": self._get_setting(cur, "date_format", "ymd"),
        }

    def reload_runtime(self, conn):
        cur = conn.cursor()
        self._reload_runtime(cur)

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

    # ---------- queries ----------

    def _build_where(self, q="", severity=None, facility=None, host="", app="",
                     since=None, until=None, before_id=None):
        where, params = [], []
        if q:
            where.append("logs.message ILIKE %s")
            params.append(f"%{q}%")
        if severity is not None:
            sevs = [int(s) for s in str(severity).split(",") if s.strip().isdigit()]
            if sevs:
                where.append(f"logs.severity IN ({','.join(['%s']*len(sevs))})")
                params.extend(sevs)
        if facility is not None and str(facility).strip() != "":
            where.append("logs.facility = %s")
            params.append(int(facility))
        if host:
            where.append("logs.host = %s")
            params.append(host)
        if app:
            where.append("logs.app = %s")
            params.append(app)
        if since:
            where.append("logs.received_at >= %s")
            params.append(float(since))
        if until:
            where.append("logs.received_at <= %s")
            params.append(float(until))
        if before_id:
            where.append("logs.id < %s")
            params.append(int(before_id))
        return where, params

    def query_logs(self, cur, limit=100, **filters):
        where, params = self._build_where(**filters)
        sql = "SELECT logs.* FROM logs"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY logs.id DESC LIMIT %s"
        params.append(min(int(limit), 1000))
        cur.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    def iter_logs(self, cur, batch=5000, **filters):
        where, params = self._build_where(**filters)
        sql = "SELECT logs.* FROM logs"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY logs.id ASC"
        cur.execute(sql, params)
        while True:
            rows = cur.fetchmany(batch)
            if not rows:
                break
            yield [dict(r) for r in rows]

    def pulse(self, cur):
        now = int(time.time())
        cur.execute(
            "SELECT FLOOR(received_at)::int s, "
            "SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) e, "
            "SUM(CASE WHEN severity=4 THEN 1 ELSE 0 END) w, "
            "SUM(CASE WHEN severity>=5 THEN 1 ELSE 0 END) i "
            "FROM logs WHERE received_at >= %s GROUP BY s", (now - 59,))
        rows = {r["s"]: (r["e"], r["w"], r["i"]) for r in cur.fetchall()}
        return [list(rows.get(t, (0, 0, 0))) for t in range(now - 59, now + 1)]

    def histogram(self, cur, since, until, buckets=60, **filters):
        since, until = float(since), float(until)
        buckets = max(10, min(240, int(buckets)))
        if until <= since:
            until = since + 1
        width = (until - since) / buckets
        filters.pop("since", None), filters.pop("until", None)

        if not filters.get("q") and filters.get("facility") in (None, "") and width >= 60:
            where_p, params_p = ["bucket >= %s", "bucket <= %s"], [since - 60, until]
            if filters.get("host"):
                where_p.append("host = %s"); params_p.append(filters["host"])
            if filters.get("app"):
                where_p.append("app = %s"); params_p.append(filters["app"])
            sevs = [int(s) for s in str(filters.get("severity") or "").split(",")
                    if s.strip().isdigit()] or list(range(8))
            e_cols = "+".join(f"c{i}" for i in sevs if i <= 3) or "0"
            w_cols = "+".join(f"c{i}" for i in sevs if i == 4) or "0"
            i_cols = "+".join(f"c{i}" for i in sevs if i >= 5) or "0"
            sql = (f"SELECT FLOOR((bucket - %s) / %s)::int AS b, SUM({e_cols}) e,"
                   f" SUM({w_cols}) w, SUM({i_cols}) i FROM agg_minute WHERE "
                   + " AND ".join(where_p) + " GROUP BY b")
            cur.execute(sql, [since, width, *params_p])
            rows = {r["b"]: (r["e"], r["w"], r["i"]) for r in cur.fetchall()}
            out = []
            for n in range(buckets):
                e, w, i = rows.get(n, (0, 0, 0))
                out.append({"t": since + n * width, "err": e, "warn": w, "info": i})
            return {"since": since, "until": until, "width": width, "buckets": out,
                    "total": sum(b["err"] + b["warn"] + b["info"] for b in out)}

        where_q, params_q = self._build_where(since=since, until=until, **filters)
        sql = (f"SELECT FLOOR((logs.received_at - %s) / %s)::int AS b, "
               "SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) e, "
               "SUM(CASE WHEN severity=4 THEN 1 ELSE 0 END) w, "
               "SUM(CASE WHEN severity>=5 THEN 1 ELSE 0 END) i "
               "FROM logs WHERE " + " AND ".join(where_q) + " GROUP BY b")
        cur.execute(sql, [since, width, *params_q])
        rows = {r["b"]: (r["e"], r["w"], r["i"]) for r in cur.fetchall()}
        out = []
        for n in range(buckets):
            e, w, i = rows.get(n, (0, 0, 0))
            out.append({"t": since + n * width, "err": e, "warn": w, "info": i})
        return {"since": since, "until": until, "width": width, "buckets": out,
                "total": sum(b["err"] + b["warn"] + b["info"] for b in out)}

    def stats(self, cur):
        now = time.time()
        cur.execute("SELECT value FROM counters WHERE key='total_logs'")
        row = cur.fetchone()
        total = row["value"] if row else 0
        cur.execute(
            "SELECT COALESCE(SUM(n),0) n,"
            " SUM(c0) c0, SUM(c1) c1, SUM(c2) c2, SUM(c3) c3,"
            " SUM(c4) c4, SUM(c5) c5, SUM(c6) c6, SUM(c7) c7"
            " FROM agg_minute WHERE bucket > %s", (now - 86400,))
        day = cur.fetchone()
        by_sev = {i: (day.get(f"c{i}") or 0) for i in range(8)}
        cur.execute(
            "SELECT COALESCE(SUM(n),0) n FROM agg_minute WHERE bucket > %s",
            (now - 3600,))
        last_hour_row = cur.fetchone()
        last_hour = last_hour_row["n"] if last_hour_row else 0
        cur.execute(
            "SELECT host, SUM(n) c FROM agg_minute WHERE bucket > %s"
            " GROUP BY host ORDER BY c DESC LIMIT 10", (now - 86400,))
        top_hosts = [dict(r) for r in cur.fetchall()]
        cur.execute(
            "SELECT app, SUM(n) c FROM agg_minute WHERE bucket > %s AND app != ''"
            " GROUP BY app ORDER BY c DESC LIMIT 10", (now - 86400,))
        top_apps = [dict(r) for r in cur.fetchall()]
        cur.execute(
            "SELECT bucket b, SUM(c0+c1+c2+c3) e, SUM(c4) w, SUM(c5+c6+c7) i "
            "FROM agg_minute WHERE bucket > %s GROUP BY bucket ORDER BY bucket",
            (now - 3600,))
        timeline = {r["b"]: (r["e"], r["w"], r["i"]) for r in cur.fetchall()}
        start = int(now / 60) * 60 - 59 * 60
        buckets = []
        for t in range(start, start + 60 * 60, 60):
            e, w, i = timeline.get(t, (0, 0, 0))
            buckets.append({"t": t, "err": e, "warn": w, "info": i})
        cur.execute("SELECT COUNT(*) c FROM alerts WHERE acked=0")
        unacked_row = cur.fetchone()
        unacked = unacked_row["c"] if unacked_row else 0
        return {"total": total, "last_hour": last_hour, "by_severity": by_sev,
                "top_hosts": top_hosts, "top_apps": top_apps, "timeline": buckets,
                "unacked_alerts": unacked, "dropped": self.dropped,
                "queue_depth": self.queue.qsize(), "fts": self.fts}

    def hosts(self, cur):
        cur.execute("""
            SELECT h.host, h.n c, h.last_seen, h.worst,
                   COALESCE(SUM(a.n) / NULLIF(COUNT(DISTINCT a.bucket), 0), 0)::int avg_per_min
            FROM agg_host h
            LEFT JOIN agg_minute a ON a.host = h.host
            GROUP BY h.host, h.n, h.last_seen, h.worst
            ORDER BY h.last_seen DESC LIMIT 200""")
        return [dict(r) for r in cur.fetchall()]

    def distinct_apps(self, cur):
        cur.execute(
            "SELECT DISTINCT app FROM logs WHERE app != '' ORDER BY app LIMIT 200")
        return [r["app"] for r in cur.fetchall()]

    def severity_retention(self, cur):
        cur.execute("SELECT severity, days FROM severity_retention ORDER BY severity")
        return [dict(r) for r in cur.fetchall()]

    def set_severity_retention(self, cur, severity, days):
        cur.execute(
            "INSERT INTO severity_retention (severity,days) VALUES (%s,%s)"
            " ON CONFLICT (severity) DO UPDATE SET days=excluded.days",
            (max(0, min(7, int(severity))), max(1, min(3650, int(days)))))

    def delete_severity_retention(self, cur, severity):
        cur.execute("DELETE FROM severity_retention WHERE severity=%s", (int(severity),))

    def saved_views(self, cur):
        cur.execute("SELECT id, name, hash FROM saved_views ORDER BY name")
        return [dict(r) for r in cur.fetchall()]

    def add_saved_view(self, cur, name, hash_):
        cur.execute(
            "INSERT INTO saved_views (name, hash, created_at) VALUES (%s,%s,%s)",
            (name[:80], hash_[:500], time.time()))

    def delete_saved_view(self, cur, vid):
        cur.execute("DELETE FROM saved_views WHERE id=%s", (int(vid),))

    def host_retention(self, cur):
        cur.execute("SELECT host, days FROM host_retention ORDER BY host")
        return [dict(r) for r in cur.fetchall()]

    def set_host_retention(self, cur, host, days):
        days = max(1, min(3650, int(days)))
        cur.execute(
            "INSERT INTO host_retention (host,days) VALUES (%s,%s)"
            " ON CONFLICT (host) DO UPDATE SET days=excluded.days", (host, days))

    def delete_host_retention(self, cur, host):
        cur.execute("DELETE FROM host_retention WHERE host=%s", (host,))

    def storage(self):
        import os
        try:
            du_info = {"total": 0, "free": 0, "used": 0}
        except Exception:
            du_info = {"total": 0, "free": 0, "used": 0}
        return {"db_bytes": 0, "disk": du_info}

    def clear_logs(self, cur):
        cur.execute("DELETE FROM logs")
        cur.execute("DELETE FROM alerts")
        cur.execute("DELETE FROM agg_minute")
        cur.execute("DELETE FROM agg_host")
        cur.execute("UPDATE counters SET value=0 WHERE key='total_logs'")

    def stop(self):
        self._stop.set()
        self._pool.closeall()
