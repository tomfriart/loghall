"""Entrypoint: wire config, database, syslog listeners and web UI together."""

import os
import signal
import sys
import time

from .database import Database
from .forwarder import Forwarder
from .listeners import UDPListener, TCPListener
from .webserver import Broadcaster, start_http

VERSION = "1.0.0"


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def main():
    bind = os.environ.get("BIND_ADDRESS", "0.0.0.0")
    udp_port = env_int("SYSLOG_UDP_PORT", 5514)
    tcp_port = env_int("SYSLOG_TCP_PORT", 5514)
    http_port = env_int("HTTP_PORT", 8080)
    db_path = os.environ.get("DB_PATH", "/data/syslog.db")
    retention_days = env_int("RETENTION_DAYS", 30)
    fts_enabled = os.environ.get("FTS_ENABLED", "0") == "1"
    ui_user = os.environ.get("UI_USER", "admin")
    ui_password = os.environ.get("UI_PASSWORD", "")

    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)

    broadcaster = Broadcaster()
    db = Database(db_path, retention_days=retention_days,
                  broadcast=broadcaster.publish, fts_enabled=fts_enabled)
    db.forwarder = Forwarder(on_event=db.log_event)
    conn = db._connect()
    db.reload_runtime(conn)   # apply persisted forwarding/allowlist settings
    conn.close()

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
    print(f"  db      {db_path}  retention={retention_days}d"
          f"  fts={'on' if db.fts else 'off'}", flush=True)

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
