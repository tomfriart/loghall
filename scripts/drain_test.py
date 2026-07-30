#!/usr/bin/env python3
"""Measure queue depth over time to understand drain rate."""
import json
import socket
import sys
import time
import urllib.request

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 514
duration = int(sys.argv[3]) if len(sys.argv) > 3 else 30
rate = int(sys.argv[4]) if len(sys.argv) > 4 else 8333
http_port = 8069

LINE = (b"<134>1 2026-07-30T12:00:00.000Z web01 sshd 1234 ID0 - "
        b"Accepted publickey for deploy from 10.0.4.1 port 51222 ssh2\n")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
interval = 1.0 / rate

def get_stats():
    try:
        return json.loads(urllib.request.urlopen(f"http://{host}:{http_port}/api/stats", timeout=2).read())
    except:
        return None

s0 = get_stats()
print(f"Target: {rate:,} msg/s for {duration}s")
print(f"{'sec':>4s}  {'sent':>12s}  {'stored':>10s}  {'queue':>8s}  {'drained/s':>10s}  {'ingested/s':>10s}")
print("-" * 70)

sent = 0
start = time.time()
next_tick = start
last_stored = s0['total']
last_q = s0['queue_depth']

for sec in range(duration):
    sec_start = time.time()
    while time.time() - sec_start < 1.0 and time.time() - start < duration:
        now = time.time()
        if now >= next_tick:
            try:
                sock.sendto(LINE, (host, port))
                sent += 1
                next_tick += interval
            except OSError:
                pass
    s = get_stats()
    if s:
        stored = s['total'] - last_stored
        drained = last_q - s['queue_depth'] + stored
        print(f"{sec+1:4d}  {sent:>12,}  {s['total']:>10,}  {s['queue_depth']:>8,}  "
              f"{drained:>10,}  {stored:>10,}")
        last_stored = s['total']
        last_q = s['queue_depth']

elapsed = time.time() - start
s1 = get_stats()
print(f"\nSent: {sent:,} in {elapsed:.1f}s = {sent/elapsed:,.0f}/s")
print(f"Stored: {s1['total'] - s0['total']:,} = {(s1['total']-s0['total'])/elapsed:,.0f}/s")
print(f"Queue: {s1['queue_depth']:,}")
sock.close()
