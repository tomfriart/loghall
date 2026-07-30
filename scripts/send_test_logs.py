#!/usr/bin/env python3
"""Send realistic test syslog traffic (UDP + TCP, RFC 3164 + RFC 5424).

Usage: python3 scripts/send_test_logs.py [host] [port] [count] [delay_s]
"""
import random
import socket
import sys
import time
from datetime import datetime, timezone

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 514
count = int(sys.argv[3]) if len(sys.argv) > 3 else 200
delay = float(sys.argv[4]) if len(sys.argv) > 4 else 0.05

HOSTS = ["web01", "web02", "db01", "fw-edge", "mail01", "k8s-node-3"]
APPS = ["sshd", "nginx", "postfix", "kernel", "cron", "systemd", "postgres"]
MSGS = [
    (6, "Accepted publickey for deploy from 10.0.4.{n} port 51{n}22 ssh2"),
    (4, "Possible break-in attempt! Reverse mapping failed for 203.0.113.{n}"),
    (3, "Failed password for invalid user admin from 198.51.100.{n} port 40{n}1"),
    (6, 'GET /api/v1/orders HTTP/1.1" 200 5{n}3 0.0{n}s'),
    (5, "Reloading configuration files"),
    (4, "disk usage on /var at {n}% — approaching threshold"),
    (2, "RAID array degraded: /dev/md0 lost /dev/sd{c}"),
    (7, "session opened for user root by (uid=0)"),
    (3, "connection to database failed: timeout after {n}00ms"),
    (6, "checkpoint complete: wrote 4{n}2 buffers"),
]

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
now3164 = lambda: datetime.now().strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1)
now5424 = lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

for i in range(count):
    h = random.choice(HOSTS)
    app = random.choice(APPS)
    sev, tmpl = random.choice(MSGS)
    msg = tmpl.format(n=random.randint(1, 9), c=random.choice("bcde"))
    fac = random.choice([1, 4, 10, 16])
    pri = fac * 8 + sev
    if random.random() < 0.5:
        line = f"<{pri}>{now3164()} {h} {app}[{random.randint(100, 9999)}]: {msg}"
    else:
        line = f"<{pri}>1 {now5424()} {h} {app} {random.randint(100, 9999)} ID{i % 50} - {msg}"
    if random.random() < 0.3:
        with socket.create_connection((host, port), timeout=3) as tcp:
            tcp.sendall(line.encode() + b"\n")
    else:
        udp.sendto(line.encode(), (host, port))
    if delay:
        time.sleep(delay)

print(f"sent {count} messages to {host}:{port}")
