#!/usr/bin/env python3
import time
import sys
sys.path.insert(0, '.')

from app.parser import parse, detect_json

RAW_MESSAGES = [
    "<134>1 2026-07-30T12:00:00.000Z web01 sshd 1234 ID0 - Accepted publickey for deploy from 10.0.4.1 port 51222 ssh2",
    "<134>1 2026-07-30T12:00:00.000Z web02 nginx 5678 ID1 - GET /api/v1/orders HTTP/1.1 200 543 0.05s",
    "<133>Jul 30 12:00:00 web03 kernel: [12345.678] CPU0: Package temperature above threshold",
    '<134>1 2026-07-30T12:00:00.000Z db01 postgres 9012 ID2 - checkpoint complete: wrote 42 buffers',
]
RAW_BYTES = [m.encode() for m in RAW_MESSAGES]

N = 50000

print("1. parse + detect_json:")
t0 = time.time()
for i in range(N):
    e = parse(RAW_MESSAGES[i % 4], src_ip="10.0.0.1")
    detect_json(e)
t1 = time.time()
print("   {:,.0f} msg/s  ({:.1f} us/msg)".format(N/(t1-t0), (t1-t0)*1e6/N))

print("2. decode + parse + detect_json:")
t0 = time.time()
for i in range(N):
    decoded = RAW_BYTES[i % 4].decode("utf-8", errors="replace").strip()
    e = parse(decoded, src_ip="10.0.0.1")
    detect_json(e)
t1 = time.time()
print("   {:,.0f} msg/s  ({:.1f} us/msg)".format(N/(t1-t0), (t1-t0)*1e6/N))

print("3. aggregate computation:")
entries = []
for i in range(N):
    decoded = RAW_BYTES[i % 4].decode("utf-8", errors="replace").strip()
    e = parse(decoded, src_ip="10.0.0.1")
    detect_json(e)
    e["received_at"] = time.time()
    entries.append(e)
t0 = time.time()
agg = {}
hosts = {}
for e in entries:
    k = (int(e["received_at"] // 60) * 60, e["host"], e["app"] or "")
    row = agg.setdefault(k, [0] * 9)
    row[max(0, min(7, e["severity"]))] += 1
    row[8] += 1
    h = hosts.setdefault(e["host"], [0, 0.0, 7])
    h[0] += 1
    h[1] = max(h[1], e["received_at"])
    h[2] = min(h[2], e["severity"])
t1 = time.time()
print("   {:,.0f} msg/s  ({:.1f} us/msg)".format(N/(t1-t0), (t1-t0)*1e6/N))

print("4. tuple build for executemany:")
t0 = time.time()
LOG_COLS = ("received_at", "ts", "host", "app", "procid", "msgid",
            "facility", "severity", "proto", "src_ip", "message", "raw", "structured")
for e in entries:
    tuple(e[c] for c in LOG_COLS)
t1 = time.time()
print("   {:,.0f} msg/s  ({:.1f} us/msg)".format(N/(t1-t0), (t1-t0)*1e6/N))

print("\nN={:,} messages".format(N))
