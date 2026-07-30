#!/usr/bin/env python3
"""Send at target rate, check stats only at start and end (no polling overhead)."""
import json
import socket
import sys
import time
import urllib.request

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 514
duration = int(sys.argv[3]) if len(sys.argv) > 3 else 15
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
print(f"Target: {rate:,} msg/s for {duration}s (no mid-test polling)")
print(f"Before: total={s0['total']:,} dropped={s0['dropped']:,}")

sent = 0
start = time.time()
next_tick = start

while time.time() - start < duration:
    now = time.time()
    if now >= next_tick:
        try:
            sock.sendto(LINE, (host, port))
            sent += 1
            next_tick += interval
        except OSError:
            pass

elapsed = time.time() - start
s1 = get_stats()
stored_delta = s1['total'] - s0['total']
print(f"\nDone: sent {sent:,} in {elapsed:.2f}s = {sent/elapsed:,.0f} msg/s")
print(f"After: total={s1['total']:,} dropped={s1['dropped']:,}")
print(f"  Ingested: {stored_delta:,} msgs = {stored_delta/elapsed:,.0f} msg/s")
print(f"  Queue depth: {s1['queue_depth']:,}")
print(f"  Loss rate: {(1 - stored_delta/sent)*100:.1f}%")

sock.close()
