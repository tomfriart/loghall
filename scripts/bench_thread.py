#!/usr/bin/env python3
"""Test: write-only throughput with SQLite in a thread (simulates writer thread)."""
import os
import queue
import sqlite3
import tempfile
import threading
import time
DB = os.path.join(tempfile.gettempdir(), "bench_thread.db")

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA cache_size=-8000;
PRAGMA temp_store=MEMORY;
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at REAL NOT NULL, ts TEXT,
  host TEXT, app TEXT, procid TEXT, msgid TEXT,
  facility INTEGER, severity INTEGER,
  proto TEXT, src_ip TEXT,
  message TEXT, raw TEXT, structured TEXT,
  compressed INTEGER DEFAULT 0, zraw BLOB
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
  PRIMARY KEY (bucket, host, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_host (
  host TEXT PRIMARY KEY, n INTEGER DEFAULT 0, last_seen REAL, worst INTEGER DEFAULT 7
);
CREATE TABLE IF NOT EXISTS counters (key TEXT PRIMARY KEY, value INTEGER);
"""

import os
if os.path.exists(DB):
    os.remove(DB)
conn = sqlite3.connect(DB)
conn.executescript(SCHEMA)
conn.close()

LOG_COLS = ("received_at", "ts", "host", "app", "procid", "msgid",
            "facility", "severity", "proto", "src_ip", "message", "raw", "structured")

ENTRY = (time.time(), "2026-07-30T12:00:00Z", "web01", "sshd", "1234",
         "ID0", 1, 6, "udp", "10.0.0.1",
         "Accepted publickey for deploy from 10.0.4.1 port 51222 ssh2",
         "<134>1 ...", None)
INSERT_SQL = "INSERT INTO logs ({}) VALUES ({})".format(
    ",".join(LOG_COLS), ",".join("?" * len(LOG_COLS)))
BUCKET = int(time.time() // 60) * 60

def writer_worker(q, result):
    conn = sqlite3.connect(DB)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=-8000")
    conn.execute("PRAGMA temp_store=MEMORY")
    written = 0
    t0 = time.time()
    while time.time() - t0 < 15:
        batch = []
        try:
            batch.append(q.get(timeout=0.5))
        except queue.Empty:
            continue
        while len(batch) < 5000:
            try:
                batch.append(q.get_nowait())
            except queue.Empty:
                break
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        cur.executemany(INSERT_SQL, [ENTRY] * len(batch))
        cur.execute(
            "INSERT INTO agg_minute (bucket,host,app,c0,c1,c2,c3,c4,c5,c6,c7,n)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(bucket,host,app) DO UPDATE SET"
            " c0=c0+excluded.c0, c1=c1+excluded.c1, c2=c2+excluded.c2, c3=c3+excluded.c3,"
            " c4=c4+excluded.c4, c5=c5+excluded.c5, c6=c6+excluded.c6, c7=c7+excluded.c7,"
            " n=n+excluded.n",
            (BUCKET, "web01", "sshd", 0, 0, 0, 0, 0, 0, 0, len(batch), len(batch)))
        cur.execute(
            "INSERT INTO agg_host (host,n,last_seen,worst) VALUES (?,?,?,?)"
            " ON CONFLICT(host) DO UPDATE SET n=n+excluded.n,"
            " last_seen=MAX(last_seen,excluded.last_seen), worst=MIN(worst,excluded.worst)",
            ("web01", len(batch), time.time(), 6))
        cur.execute("INSERT INTO counters (key,value) VALUES ('total_logs',?)"
                    " ON CONFLICT(key) DO UPDATE SET value=value+excluded.value", (len(batch),))
        conn.commit()
        written += len(batch)
    result[0] = written

q = queue.Queue(maxsize=200000)
result = [0]

# Fill queue at 50K/s
def feeder():
    for i in range(750000):
        try:
            q.put_nowait(ENTRY)
        except queue.Full:
            break

ft = threading.Thread(target=feeder, daemon=True)
wt = threading.Thread(target=writer_worker, args=(q, result), daemon=True)
ft.start()
wt.start()
wt.join()
elapsed = 15
print("Writer throughput (pre-generated entries, no parsing): {:,.0f} msg/s".format(result[0] / elapsed))
print("Queue remaining: {:,}".format(q.qsize()))
