"""UDP and TCP syslog listeners. TCP supports RFC 6587 octet-counting and newline framing."""

import socket
import socketserver
import threading

MAX_MSG = 64 * 1024


class UDPListener(threading.Thread):
    def __init__(self, host, port, db):
        super().__init__(daemon=True, name=f"udp-{port}")
        self.db = db
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:  # bump receive buffer to survive bursts
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        self.sock.bind((host, port))

    def run(self):
        # Keep this loop as tight as possible: just recv + enqueue.
        # Parsing happens in the DB writer thread so the kernel buffer
        # drains fast and bursts don't drop packets.
        recv = self.sock.recvfrom
        ingest = self.db.ingest_raw
        allowed = self.db.ip_allowed
        while True:
            try:
                data, addr = recv(MAX_MSG)
            except OSError:
                break
            if allowed(addr[0]):
                ingest(data, "udp", addr[0])
        self.db.log_event("udp-listener", "receive loop exited — no more UDP ingest")


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        src_ip = self.client_address[0]
        db = self.server.db
        if not db.ip_allowed(src_ip):
            return  # sender not in allowlist: close immediately
        buf = b""
        self.request.settimeout(300)
        while True:
            try:
                chunk = self.request.recv(8192)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            buf += chunk
            while True:
                frame, buf = self._extract_frame(buf)
                if frame is None:
                    break
                db.ingest_raw(frame, "tcp", src_ip)
            if len(buf) > MAX_MSG:  # oversized unframed line: flush it
                db.ingest_raw(buf, "tcp", src_ip)
                buf = b""
        if buf.strip():
            db.ingest_raw(buf, "tcp", src_ip)

    @staticmethod
    def _extract_frame(buf):
        """RFC 6587: octet counting ("123 <msg>") or non-transparent (newline)."""
        if not buf:
            return None, buf
        if buf[0:1].isdigit():
            sp = buf.find(b" ", 0, 10)
            if sp > 0 and buf[:sp].isdigit():
                n = int(buf[:sp])
                if 0 < n <= MAX_MSG:
                    if len(buf) >= sp + 1 + n:
                        return buf[sp + 1: sp + 1 + n], buf[sp + 1 + n:]
                    return None, buf  # wait for more data
        nl = buf.find(b"\n")
        if nl >= 0:
            return buf[:nl], buf[nl + 1:]
        return None, buf


class TCPListener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host, port, db):
        super().__init__((host, port), _TCPHandler)
        self.db = db

    def start(self):
        t = threading.Thread(target=self.serve_forever, daemon=True, name=f"tcp-{self.server_address[1]}")
        t.start()
