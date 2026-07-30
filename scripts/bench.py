#!/usr/bin/env python3
"""Profile the write pipeline to find exactly where time is spent."""
import os
import sqlite3
import time
import tempfile

DB = os.path.join(tempfile.gettempdir(), "bench2.db")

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
CREATE TABLE IF NOT EXISTS agg_minute (
  bucket INTEGER NOT NULL, host TEXT NOT NULL, app TEXT NOT NULL,
  c0 INTEGER DEFAULT 0, c1 INTEGER DEFAULT 0, c2 INTEGER DEFAULT 0, c3 INTEGER DEFAULT 0,
  c4 INTEGER DEFAULT 0, c5 INTEGER DEFAULT 0, c6 INTEGER DEFAULT 0, c7 INTEGER DEFAULT 0,
  n INTEGER DEFAULT 0,
  PRIMARY KEY (bucket, host, app)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_host (
  host TEXT PRIMARY KEY, n INTEGER DEFAULT 0, last_seen REAL, worst INTEGER DEFAULT 7
);
CREATE TABLE IF NOT EXISTS counters (key TEXT PRIMARY KEY, value INTEGER);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(
  message, content='logs', content_rowid='id'
);
"""

LOG_COLS = ("received_at", "ts", "host", "app", "procid", "msgid",
            "facility", "severity", "proto", "src_ip", "message", "raw", "structured")

def make_entry(i):
    return (time.time(), "2026-07-30T12:00:00Z", f"web{i%6:02d}", "sshd", "1234",
            "ID0", 1, 6, "udp", "10.0.0.1",
            f"Accepted publickey for deploy from 10.0.4.{i%255} port 51222 ssh2",
            f"<134>1 2026-07-30T12:00:00.000Z web{i%6:02d} sshd 1234 ID0 - Accepted",
            None)

def fresh_conn():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA cache_size=-8000")
    c.execute("PRAGMA temp_store=MEMORY")
    return c

# Setup
if os.path.exists(DB):
    os.remove(DB)
conn = fresh_conn()
conn.executescript(SCHEMA)
conn.close()

N = 20000
INSERT_SQL = f"INSERT INTO logs ({','.join(LOG_COLS)}) VALUES ({','.join('?' * len(LOG_COLS))})"

# ---------- Individual cur.execute per row ----------
for label, use_fts in [("per-row + FTS", True), ("per-row NO FTS", False)]:
    conn = fresh_conn()
    conn.executescript(SCHEMA)
    if use_fts:
        conn.executescript(FTS_SCHEMA)
    conn.commit()

    entries = [make_entry(i) for i in range(2000)]
    t0 = time.time()
    for _ in range(N // 2000):
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        for e in entries:
            cur.execute(INSERT_SQL, e)
            if use_fts:
                cur.execute("INSERT INTO logs_fts(rowid, message) VALUES (?, ?)",
                            (cur.lastrowid, e[10]))
        conn.commit()
    t1 = time.time()
    print(f"{label:25s}: {N/(t1-t0):>8,.0f} msg/s")
    conn.close()

# ---------- executemany for INSERT, bulk FTS ----------
for label, use_fts in [("executemany + FTS", True), ("executemany NO FTS", False)]:
    conn = fresh_conn()
    conn.executescript(SCHEMA)
    if use_fts:
        conn.executescript(FTS_SCHEMA)
    conn.commit()

    entries = [make_entry(i) for i in range(2000)]
    t0 = time.time()
    for _ in range(N // 2000):
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        cur.executemany(INSERT_SQL, entries)
        if use_fts:
            rowids = [r[0] for r in conn.execute(
                "SELECT id FROM logs ORDER BY id DESC LIMIT 2000")]
            cur.executemany("INSERT INTO logs_fts(rowid, message) VALUES (?, ?)",
                            [(rid, e[10]) for rid, e in zip(rowids, entries)])
        conn.commit()
    t1 = time.time()
    print(f"{label:25s}: {N/(t1-t0):>8,.0f} msg/s")
    conn.close()

# ---------- executemany INSERT + aggs + FTS (full pipeline) ----------
for label, use_fts in [("full pipeline + FTS", True), ("full pipeline NO FTS", False)]:
    conn = fresh_conn()
    conn.executescript(SCHEMA)
    if use_fts:
        conn.executescript(FTS_SCHEMA)
    conn.commit()

    bucket = int(time.time() // 60) * 60
    entries = [make_entry(i) for i in range(2000)]
    t0 = time.time()
    for _ in range(N // 2000):
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        cur.executemany(INSERT_SQL, entries)
        if use_fts:
            rowids = [r[0] for r in conn.execute(
                "SELECT id FROM logs ORDER BY id DESC LIMIT 2000")]
            cur.executemany("INSERT INTO logs_fts(rowid, message) VALUES (?, ?)",
                            [(rid, e[10]) for rid, e in zip(rowids, entries)])
        cur.execute(
            "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(bucket,host,app) DO UPDATE SET"
            " c0=c0+excluded.c0, c1=c1+excluded.c1, c2=c2+excluded.c2, c3=c3+excluded.c3,"
            " c4=c4+excluded.c4, c5=c5+excluded.c5, c6=c6+excluded.c6, c7=c7+excluded.c7,"
            " n=n+excluded.n",
            (bucket, "web01", "sshd", 0, 0, 0, 0, 0, 0, 0, 2000, 2000))
        cur.execute(
            "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (?,?,?,?)"
            " ON CONFLICT(host) DO UPDATE SET n=n+excluded.n,"
            " last_seen=MAX(last_seen,excluded.last_seen), worst=MIN(worst,excluded.worst)",
            ("web01", 2000, time.time(), 6))
        cur.execute("INSERT INTO counters (key,value) VALUES ('total_logs',?)"
                    " ON CONFLICT(key) DO UPDATE SET value=value+excluded.value", (2000,))
        conn.commit()
    t1 = time.time()
    print(f"{label:25s}: {N/(t1-t0):>8,.0f} msg/s")
    conn.close()

# ---------- Batch size sweep ----------
print("\n--- Batch size sweep (full pipeline, no FTS) ---")
for bs in [500, 1000, 2000, 5000, 10000]:
    conn = fresh_conn()
    conn.executescript(SCHEMA)
    conn.commit()
    bucket = int(time.time() // 60) * 60
    entries = [make_entry(i) for i in range(bs)]
    rounds = max(1, N // bs)
    t0 = time.time()
    for _ in range(rounds):
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        cur.executemany(INSERT_SQL, entries)
        cur.execute(
            "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(bucket,host,app) DO UPDATE SET"
            " c0=c0+excluded.c0, c1=c1+excluded.c1, c2=c2+excluded.c2, c3=c3+excluded.c3,"
            " c4=c4+excluded.c4, c5=c5+excluded.c5, c6=c6+excluded.c6, c7=c7+excluded.c7,"
            " n=n+excluded.n",
            (bucket, "web01", "sshd", 0, 0, 0, 0, 0, 0, 0, bs, bs))
        cur.execute(
            "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (?,?,?,?)"
            " ON CONFLICT(host) DO UPDATE SET n=n+excluded.n,"
            " last_seen=MAX(last_seen,excluded.last_seen), worst=MIN(worst,excluded.worst)",
            ("web01", bs, time.time(), 6))
        cur.execute("INSERT INTO counters (key,value) VALUES ('total_logs',?)"
                    " ON CONFLICT(key) DO UPDATE SET value=value+excluded.value", (bs,))
        conn.commit()
    t1 = time.time()
    total = bs * rounds
    print(f"  batch={bs:>5}: {total/(t1-t0):>8,.0f} msg/s")
    conn.close()

os.remove(DB)
