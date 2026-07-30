"""Multi-host syslog burst test. Sends from N hosts at a combined rate,
measures queue depth and storage throughput in real time."""

import socket
import struct
import sys
import threading
import time
import urllib.request
import json


def make_msg(host, seq):
    """Generate an RFC 3164 syslog message."""
    return f"<134>Jul 30 12:00:00 {host} test[{seq % 10000}]: burst test message {seq} payload={'x' * 80}"


def sender(host, target_host, target_port, rate_per_host, duration, results, idx):
    """Send at a fixed rate from one simulated host."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    msg = make_msg(host, 0).encode()
    interval = 1.0 / rate_per_host if rate_per_host > 0 else 999
    sent = 0
    deadline = time.time() + duration
    # busy-loop for high rates
    if rate_per_host > 5000:
        while time.time() < deadline:
            batch_size = min(rate_per_host, 1000)
            for _ in range(batch_size):
                sock.sendto(msg, (target_host, target_port))
                sent += 1
            # brief sleep to avoid 100% CPU
            elapsed = time.time() - (deadline - duration)
            expected = sent * interval
            if expected > elapsed:
                time.sleep(min(expected - elapsed, 0.05))
    else:
        while time.time() < deadline:
            sock.sendto(msg, (target_host, target_port))
            sent += 1
            time.sleep(interval)
    sock.close()
    results[idx] = sent


def get_stats(host, port):
    try:
        url = f"http://{host}:{port}/api/stats"
        with urllib.request.urlopen(url, timeout=3) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def clear_logs(host, port):
    try:
        url = f"http://{host}:{port}/api/logs/clear"
        req = urllib.request.Request(url, data=b"{}", method="POST")
        req.add_header("Content-Type", "application/json")
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass


def main():
    import argparse
    p = argparse.ArgumentParser(description="Multi-host syslog burst test")
    p.add_argument("target_host", help="Log server IP")
    p.add_argument("--port", type=int, default=514, help="Syslog port (default 514)")
    p.add_argument("--web-port", type=int, default=8069, help="Web UI port (default 8069)")
    p.add_argument("--hosts", type=int, default=8, help="Number of simulated hosts (default 8)")
    p.add_argument("--rate", type=int, default=40000, help="Combined msg/s target (default 40000)")
    p.add_argument("--duration", type=int, default=30, help="Test duration in seconds (default 30)")
    args = p.parse_args()

    n_hosts = args.hosts
    total_rate = args.rate
    per_host = total_rate // n_hosts
    duration = args.duration

    print(f"Multi-host burst test: {n_hosts} hosts x {per_host} msg/s = {total_rate} msg/s for {duration}s", flush=True)

    clear_logs(args.target_host, args.web_port)
    time.sleep(1)

    results = [0] * n_hosts
    threads = []
    for i in range(n_hosts):
        host = f"host-{i+1:02d}.example.com"
        t = threading.Thread(target=sender,
                             args=(host, args.target_host, args.port,
                                   per_host, duration, results, i))
        t.start()
        threads.append(t)

    # monitor loop
    t0 = time.time()
    prev_stats = get_stats(args.target_host, args.web_port)
    prev_time = t0
    print(f"{'sec':>4} {'sent':>10} {'stored':>10} {'queue':>8} {'stored/s':>10} {'queue_depth':>12}")
    print("-" * 70)

    while any(t.is_alive() for t in threads):
        time.sleep(1)
        elapsed = time.time() - t0
        total_sent = sum(results)
        stats = get_stats(args.target_host, args.web_port)
        now = time.time()

        if stats and prev_stats:
            stored = stats.get("total", 0) - prev_stats.get("total", 0)
            q = stats.get("queue_depth", 0)
            dt = now - prev_time
            stored_per_sec = int(stored / dt) if dt > 0 else 0
            print(f"{int(elapsed):>4} {total_sent:>10} {stats.get('total',0):>10} "
                  f"{q:>8} {stored_per_sec:>10} {q:>12}", flush=True)
            prev_stats = stats
            prev_time = now
        elif stats:
            print(f"{int(elapsed):>4} {total_sent:>10} {stats.get('total',0):>10} "
                  f"{stats.get('queue_depth',0):>8}", flush=True)
            prev_stats = stats
            prev_time = now

    # final
    time.sleep(2)
    total_sent = sum(results)
    stats = get_stats(args.target_host, args.web_port)
    elapsed = time.time() - t0
    stored = stats.get("total", 0) if stats else 0
    q = stats.get("queue_depth", 0) if stats else -1
    print("-" * 70)
    print(f"RESULT: sent={total_sent:,}  stored={stored:,}  "
          f"queue={q}  "
          f"elapsed={elapsed:.1f}s  "
          f"send_rate={total_sent/elapsed:,.0f}/s  "
          f"store_rate={stored/elapsed:,.0f}/s  "
          f"efficiency={stored/total_sent*100:.1f}%  "
          f"hosts={n_hosts}", flush=True)


if __name__ == "__main__":
    main()
