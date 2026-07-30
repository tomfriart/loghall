#!/usr/bin/env python3
"""Send exactly TARGET_RATE messages/sec via UDP for DURATION seconds, monitor drops."""
import json
import socket
import sys
import time
import urllib.request

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 514
duration = int(sys.argv[3]) if len(sys.argv) > 3 else 10
rate = int(sys.argv[4]) if len(sys.argv) > 4 else 200_000
http_port = 8069

LINE = (b"<134>1 2026-07-30T12:00:00.000Z web01 sshd 1234 ID0 - "
        b"Accepted publickey for deploy from 10.0.4.1 port 51222 ssh2\n")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)

interval = 1.0 / rate  # time between individual messages

def get_stats():
    try:
        return json.loads(urllib.request.urlopen(f"http://{host}:{http_port}/api/stats", timeout=2).read())
    except:
        return None

s0 = get_stats()
print(f"Target: {rate:,} msg/s for {duration}s via UDP")
print(f"Before: total={s0['total']:,} dropped={s0['dropped']:,}")

sent = 0
start = time.time()
next_tick = start
last_print = start
drops_before = s0['dropped']

while time.time() - start < duration:
    now = time.time()
    if now >= next_tick:
        try:
            sock.sendto(LINE, (host, port))
            sent += 1
            next_tick += interval
        except OSError:
            pass
    else:
        # busy-wait for precision
        pass

    if now - last_print >= 1.0:
        elapsed = now - start
        actual_rate = sent / elapsed
        s = get_stats()
        if s:
            print(f"  [{elapsed:5.1f}s] sent={sent:>10,}  actual={actual_rate:,.0f}/s  "
                  f"stored={s['total']:,}  dropped={s['dropped']:,}  "
                  f"delta_dropped={s['dropped'] - drops_before:>8,}  queue={s['queue_depth']}")
        last_print = now

elapsed = time.time() - start
s1 = get_stats()
print(f"\nDone: sent {sent:,} in {elapsed:.2f}s = {sent/elapsed:,.0f} msg/s")
print(f"After: total={s1['total']:,} dropped={s1['dropped']:,}")
print(f"  Messages lost from queue: {s1['dropped'] - drops_before:,}")
print(f"  Ingestion throughput: {(s1['total'] - s0['total']):,} msgs in {elapsed:.1f}s "
      f"= {(s1['total'] - s0['total']) / elapsed:,.0f} msg/s")

sock.close()
