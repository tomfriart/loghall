#!/usr/bin/env python3
"""Stress test: blast 200K+ messages/sec at loghall and monitor drops.

Usage: python3 scripts/stress_test.py [host] [port] [duration_s] [target_rate]
"""
import json
import socket
import sys
import threading
import time
import urllib.request

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
udp_port = int(sys.argv[2]) if len(sys.argv) > 2 else 514
duration = int(sys.argv[3]) if len(sys.argv) > 3 else 15
target_rate = int(sys.argv[4]) if len(sys.argv) > 4 else 200_000
http_port = 8069

LINE = (
    b"<134>1 2026-07-30T12:00:00.000Z web01 sshd 1234 ID0 - "
    b"Accepted publickey for deploy from 10.0.4.1 port 51222 ssh2"
)

# Pre-build N identical lines to avoid encoding in the hot loop
LINES = [LINE] * 1024  # batch of lines

stats = {"sent": 0, "errors": 0, "start": 0}
stop = threading.Event()


def udp_sender():
    """Blast UDP packets as fast as possible using batched sends."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    # Pack multiple messages into one datagram to reduce syscall overhead
    batch_payload = b"".join(LINES[:64])  # ~64 msgs per UDP packet
    deadline = stats["start"] + duration
    while time.time() < deadline and not stop.is_set():
        try:
            sock.sendto(batch_payload, (host, udp_port))
            stats["sent"] += 64
        except OSError:
            stats["errors"] += 1
    sock.close()


def tcp_sender():
    """Blast TCP streams as fast as possible."""
    # Use multiple TCP connections to saturate
    conns = []
    for _ in range(8):
        try:
            s = socket.create_connection((host, udp_port), timeout=5)
            conns.append(s)
        except OSError:
            pass

    # Pre-build a big batch of lines
    payload = b"".join(line + b"\n" for line in LINES[:128])

    deadline = stats["start"] + duration
    idx = 0
    while time.time() < deadline and not stop.is_set():
        try:
            conns[idx % len(conns)].sendall(payload)
            stats["sent"] += 128
            idx += 1
        except (OSError, BrokenPipeError):
            stats["errors"] += 1
            # reconnect
            try:
                conns[idx % len(conns)] = socket.create_connection((host, udp_port), timeout=5)
            except OSError:
                time.sleep(0.01)
    for c in conns:
        try:
            c.close()
        except OSError:
            pass


def get_stats():
    try:
        req = urllib.request.urlopen(f"http://{host}:{http_port}/api/stats", timeout=3)
        return json.loads(req.read())
    except Exception:
        return None


print(f"Stress test: target {target_rate:,} msg/s for {duration}s")
print(f"  UDP: {host}:{udp_port}  HTTP: {host}:{http_port}")

# Phase 1: Get baseline
baseline = get_stats()
if baseline:
    print(f"  Baseline: total={baseline['total']:,} dropped={baseline['dropped']:,} "
          f"queue={baseline['queue_depth']:,}")

# Phase 2: Fire
stats["start"] = time.time()

# Calculate how many sender threads we need
# Each UDP thread can do ~50-100K pps with batched sends
# Each TCP connection can do ~20-50K msg/s
threads = []

# UDP threads
udp_threads = max(1, target_rate // 80_000)
for _ in range(udp_threads):
    t = threading.Thread(target=udp_sender, daemon=True)
    t.start()
    threads.append(t)

# TCP threads (also fire TCP to test both paths)
tcp_thread = threading.Thread(target=tcp_sender, daemon=True)
tcp_thread.start()
threads.append(tcp_thread)

# Monitor loop
last_sent = stats["start"]
last_count = 0
while time.time() - stats["start"] < duration:
    time.sleep(1)
    now = time.time()
    elapsed = now - stats["start"]
    rate = stats["sent"] / elapsed if elapsed > 0 else 0
    api = get_stats()
    dropped = api["dropped"] if api else "?"
    total = api["total"] if api else "?"
    qsize = api["queue_depth"] if api else "?"
    print(f"  [{elapsed:5.0f}s] sent={stats['sent']:>12,}  rate={rate:,.0f}/s  "
          f"api_total={total}  dropped={dropped}  queue={qsize}  errors={stats['errors']}")

# Final
elapsed = time.time() - stats["start"]
rate = stats["sent"] / elapsed if elapsed > 0 else 0
final = get_stats()
print(f"\nDone: sent {stats['sent']:,} in {elapsed:.1f}s = {rate:,.0f} msg/s")
if final:
    print(f"  Final: total={final['total']:,} dropped={final['dropped']:,} "
          f"queue={final['queue_depth']:,}")
    loss_pct = (final['dropped'] / max(1, stats['sent'])) * 100
    print(f"  Effective loss: {final['dropped']:,} messages dropped ({loss_pct:.1f}%)")
