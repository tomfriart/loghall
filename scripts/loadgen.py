#!/usr/bin/env python3
"""Syslog load generator for loghall soak testing.

Sends RFC5424-style lines to a TCP and UDP syslog port at a fixed rate,
rotating over N fake hosts. Retries TCP on connection refusal so it
survives server restarts during crash-cycle tests.

Usage:
  loadgen.py --addr 127.0.0.1 --port 5154 --rate 500 --hosts 20 \
             --duration 900 --out sent.txt
Prints the number of successfully written lines to --out (and stdout).
"""
import argparse
import errno
import random
import socket
import sys
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5154)
    ap.add_argument("--rate", type=float, default=500, help="messages per second")
    ap.add_argument("--hosts", type=int, default=20, help="rotating fake host count")
    ap.add_argument("--duration", type=float, default=0, help="seconds; 0 = forever")
    ap.add_argument("--tcp-ratio", type=float, default=0.7)
    ap.add_argument("--out", default="", help="write final sent count here")
    args = ap.parse_args()

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = None
    tcp_ok = False
    hosts = [f"soak-{i:02d}.example.internal" for i in range(args.hosts)]
    sevs = [6, 6, 6, 6, 6, 5, 4, 3]  # info-heavy, some warnings/errors
    apps = ["sshd", "nginx", "kernel", "cron", "appd"]
    seq = 0
    sent_tcp = sent_udp = 0
    fail_tcp = 0
    started = time.monotonic()
    next_t = started
    interval = 1.0 / args.rate if args.rate > 0 else 0
    report_at = started + 10

    def tcp_send(payload: bytes) -> bool:
        nonlocal tcp, tcp_ok, fail_tcp
        if tcp is None or not tcp_ok:
            try:
                s = socket.create_connection((args.addr, args.port), timeout=2)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                tcp = s
                tcp_ok = True
            except OSError:
                fail_tcp += 1
                return False
        try:
            tcp.sendall(payload)
            return True
        except OSError:
            tcp_ok = False
            try:
                tcp.close()
            except OSError:
                pass
            tcp = None
            fail_tcp += 1
            return False

    while True:
        now = time.monotonic()
        if args.duration > 0 and now - started >= args.duration:
            break
        seq += 1
        host = hosts[seq % len(hosts)]
        sev = sevs[seq % len(sevs)]
        app = apps[seq % len(apps)]
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
        line = f"<{8*8+sev}>1 {ts} {host} {app} {seq} - - soak msg seq={seq}\n"
        payload = line.encode()
        if random.random() < args.tcp_ratio:
            if tcp_send(payload):
                sent_tcp += 1
        else:
            udp.sendto(payload, (args.addr, args.port))
            sent_udp += 1

        if now >= report_at:
            print(
                f"[loadgen] t={now-started:.0f}s tcp={sent_tcp} udp={sent_udp} "
                f"tcp_fail={fail_tcp}",
                flush=True,
            )
            report_at = now + 10
        next_t += interval
        sleep = next_t - time.monotonic()
        if sleep > 0:
            time.sleep(sleep)
        else:
            next_t = time.monotonic()  # fell behind; reset schedule

    total = sent_tcp + sent_udp
    print(f"SENT {total} (tcp={sent_tcp} udp={sent_udp} tcp_fail={fail_tcp})", flush=True)
    if args.out:
        with open(args.out, "w") as f:
            f.write(str(total) + "\n")
    if tcp is not None:
        try:
            tcp.close()
        except OSError:
            pass
    udp.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
