"""Forward received syslog messages to another syslog destination (relay).

Non-blocking: ingest feeds a bounded queue; a worker thread sends over UDP or
TCP (newline-framed, auto-reconnect with backoff). Messages beyond the
configured severity threshold are skipped; overflow is dropped and counted.
"""

import queue
import socket
import threading
import time


class Forwarder(threading.Thread):
    def __init__(self, on_event=None):
        super().__init__(daemon=True, name="forwarder")
        self.on_event = on_event or (lambda *a, **k: None)
        self.queue = queue.Queue(maxsize=10_000)
        self.lock = threading.Lock()
        self.enabled = False
        self.host = ""
        self.port = 514
        self.proto = "udp"
        self.min_severity = 7          # forward severity <= this (7 = everything)
        self.dropped = 0
        self.sent = 0
        self.last_error = ""
        self._gen = 0                  # bumped on reconfigure to reset sockets
        self.start()

    def configure(self, enabled, host, port, proto, min_severity):
        with self.lock:
            self.enabled = bool(enabled) and bool(host)
            self.host = host or ""
            self.port = int(port)
            self.proto = proto if proto in ("udp", "tcp") else "udp"
            self.min_severity = max(0, min(7, int(min_severity)))
            self._gen += 1

    def feed(self, entry):
        """Called from the DB writer thread for every stored entry."""
        if not self.enabled or entry["severity"] > self.min_severity:
            return
        try:
            self.queue.put_nowait(entry["raw"])
        except queue.Full:
            self.dropped += 1

    def stats(self):
        return {"enabled": self.enabled, "sent": self.sent, "dropped": self.dropped,
                "queue": self.queue.qsize(), "last_error": self.last_error}

    def run(self):
        sock = None
        sock_gen = -1
        backoff = 1.0
        while True:
            try:
                raw = self.queue.get(timeout=5)
            except queue.Empty:
                continue
            with self.lock:
                enabled, host, port, proto, gen = (
                    self.enabled, self.host, self.port, self.proto, self._gen)
            if not enabled:
                continue
            if sock is not None and sock_gen != gen:
                try:
                    sock.close()
                except OSError:
                    pass
                sock = None
            for attempt in (1, 2):
                try:
                    if sock is None:
                        if proto == "tcp":
                            sock = socket.create_connection((host, port), timeout=5)
                        else:
                            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        sock_gen = gen
                        backoff = 1.0
                    data = raw.encode("utf-8", errors="replace")
                    if proto == "tcp":
                        sock.sendall(data + b"\n")
                    else:
                        sock.sendto(data[:60000], (host, port))
                    self.sent += 1
                    self.last_error = ""
                    break
                except OSError as ex:
                    if str(ex) != self.last_error:   # log transitions, not spam
                        self.on_event("forwarder", f"send to {host}:{port}/{proto} failed: {ex}")
                    self.last_error = str(ex)
                    try:
                        if sock is not None:
                            sock.close()
                    except OSError:
                        pass
                    sock = None
                    if attempt == 2:      # message lost; back off before next
                        self.dropped += 1
                        time.sleep(min(backoff, 10))
                        backoff *= 2
