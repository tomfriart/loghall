#!/usr/bin/env python3
"""Compress all uncompressed log messages directly via PostgreSQL."""
import gzip
import time
import psycopg2

BATCH = 5000
import os
host = os.environ.get("DB_HOST", "localhost")
port = int(os.environ.get("DB_PORT", "5432"))
conn = psycopg2.connect(dbname="loghall", user="loghall", password="loghall",
                        host=host, port=port)
conn.autocommit = False
cur = conn.cursor()

cur.execute("SELECT count(*) FROM logs WHERE message_zlib IS NULL AND message != ''")
total = cur.fetchone()[0]
print(f"To compress: {total:,} rows")

done = 0
t0 = time.time()
while True:
    cur.execute("SELECT id, message FROM logs WHERE message_zlib IS NULL AND message != '' LIMIT %s", (BATCH,))
    rows = cur.fetchall()
    if not rows:
        break
    for rid, msg in rows:
        compressed = gzip.compress(msg.encode("utf-8"))
        cur.execute("UPDATE logs SET message_zlib = %s, message = '' WHERE id = %s", (compressed, rid))
    conn.commit()
    done += len(rows)
    elapsed = time.time() - t0
    rate = done / elapsed if elapsed > 0 else 0
    pct = done / total * 100 if total else 0
    print(f"  {done:>12,} / {total:,}  ({pct:5.1f}%)  {rate:,.0f} rows/s", flush=True)

elapsed = time.time() - t0
print(f"Done. {done:,} rows compressed in {elapsed:.1f}s ({done/elapsed:,.0f} rows/s)")
cur.close()
conn.close()
