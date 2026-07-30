"""Entrypoint: wire config, database, syslog listeners and web UI together."""

import os
import signal
import sys
import time

from .database import Database
from .forwarder import Forwarder
from .listeners import UDPListener, TCPListener
from .webserver import Broadcaster, start_http

VERSION = "2.0.0"


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def wait_for_pg(host, port, timeout=30):
    """Block until PostgreSQL accepts connections."""
    import socket
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection((host, int(port)), timeout=2)
            s.close()
            return True
        except OSError:
            time.sleep(0.5)
    return False


def main():
    bind = os.environ.get("BIND_ADDRESS", "0.0.0.0")
    udp_port = env_int("SYSLOG_UDP_PORT", 5514)
    tcp_port = env_int("SYSLOG_TCP_PORT", 5514)
    http_port = env_int("HTTP_PORT", 8080)
    db_host = os.environ.get("DB_HOST", "localhost")
    db_port = env_int("DB_PORT", 5432)
    db_name = os.environ.get("DB_NAME", "loghall")
    db_user = os.environ.get("DB_USER", "loghall")
    db_password = os.environ.get("DB_PASSWORD", "loghall")
    retention_days = env_int("RETENTION_DAYS", 30)
    ui_user = os.environ.get("UI_USER", "admin")
    ui_password = os.environ.get("UI_PASSWORD", "")

    print(f"loghall v{VERSION} — waiting for PostgreSQL...", flush=True)
    if not wait_for_pg(db_host, db_port):
        print(f"FATAL: PostgreSQL not reachable at {db_host}:{db_port}", flush=True)
        sys.exit(1)

    broadcaster = Broadcaster()
    db = Database(db_host, db_port, db_name, db_user, db_password,
                  retention_days=retention_days, broadcast=broadcaster.publish)
    db.forwarder = Forwarder(on_event=db.log_event)
    conn = db._getconn()
    try:
        db.reload_runtime(conn)
    finally:
        db._putconn(conn)

    udp = UDPListener(bind, udp_port, db)
    udp.start()
    tcp = TCPListener(bind, tcp_port, db)
    tcp.start()
    start_http(bind, http_port, db, broadcaster, ui_user, ui_password, VERSION)

    db.log_event("server", f"loghall v{VERSION} started", level="info")
    print(f"loghall v{VERSION}", flush=True)
    print(f"  syslog  udp://{bind}:{udp_port}  tcp://{bind}:{tcp_port}", flush=True)
    print(f"  web ui  http://{bind}:{http_port}"
          f"{'  (basic auth enabled)' if ui_password else ''}", flush=True)
    print(f"  db      postgres://{db_host}:{db_port}/{db_name}"
          f"  retention={retention_days}d", flush=True)

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    while not stop:
        time.sleep(0.5)
    print("shutting down", flush=True)
    db.stop()
    sys.exit(0)


if __name__ == "__main__":
    main()
