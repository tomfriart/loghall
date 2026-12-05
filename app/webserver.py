"""Web UI + JSON API + SSE live stream, on Python stdlib http.server."""

import base64
import csv
import io
import json
import mimetypes
import os
import queue
import threading
import time
import psycopg2.extras
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class Broadcaster:
    """Fan-out of live events to SSE subscribers."""

    def __init__(self):
        self._subs = set()
        self._lock = threading.Lock()

    def subscribe(self):
        q = queue.Queue(maxsize=2000)
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            self._subs.discard(q)

    def publish(self, kind, data):
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait((kind, data))
            except queue.Full:
                pass

    def publish_batch(self, kind, items):
        if not items:
            return
        with self._lock:
            subs = list(self._subs)
        if not subs:
            return
        for q in subs:
            try:
                q.put_nowait((kind, items))
            except queue.Full:
                pass


def make_handler(db, broadcaster, auth_user, auth_password, version):
    auth_required = bool(auth_password)
    expected = base64.b64encode(f"{auth_user}:{auth_password}".encode()).decode() if auth_required else None

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "loghall"

        def log_message(self, fmt, *args):
            pass

        def _check_auth(self):
            if not auth_required:
                return True
            hdr = self.headers.get("Authorization", "")
            if hdr == f"Basic {expected}":
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="syslog"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def _json(self, obj, status=200):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n <= 0 or n > 1_000_000:
                return {}
            try:
                return json.loads(self.rfile.read(n))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}

        def _qs(self):
            return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

        def do_GET(self):
            if not self._check_auth():
                return
            path = urlparse(self.path).path
            try:
                if path == "/" or path == "/index.html":
                    return self._static("index.html")
                if path.startswith("/static/"):
                    return self._static(path[len("/static/"):])
                if path == "/api/health":
                    return self._json({"ok": True, "version": version, "time": time.time()})
                if path == "/api/logs":
                    return self._api_logs()
                if path == "/api/stats":
                    return self._with_cursor(lambda c: self._json(db.stats(c)))
                if path == "/api/hosts":
                    return self._with_cursor(lambda c: self._json(db.hosts(c)))
                if path == "/api/apps":
                    return self._with_cursor(lambda c: self._json(db.distinct_apps(c)))
                if path == "/api/export":
                    return self._api_export()
                if path == "/api/histogram":
                    return self._api_histogram()
                if path == "/api/pulse":
                    return self._with_cursor(lambda c: self._json(db.pulse(c)))
                if path == "/api/stream":
                    return self._api_stream()
                if path == "/api/settings":
                    return self._with_cursor(self._settings_get)
                if path == "/api/retention/hosts":
                    return self._with_cursor(lambda c: self._json(db.host_retention(c)))
                if path == "/api/retention/severities":
                    return self._with_cursor(lambda c: self._json(db.severity_retention(c)))
                if path == "/api/views":
                    return self._with_cursor(lambda c: self._json(db.saved_views(c)))
                if path == "/api/events":
                    return self._with_cursor(lambda c: self._json(db.service_events(c)))
                if path == "/api/rules":
                    return self._with_cursor(lambda c: (c.execute("SELECT * FROM rules ORDER BY id DESC"), self._json([dict(r) for r in c.fetchall()]))[-1])
                if path == "/api/alerts":
                    return self._with_cursor(lambda c: (c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 200"), self._json([dict(r) for r in c.fetchall()]))[-1])
                self._json({"error": "not found"}, 404)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as ex:
                try:
                    self._json({"error": str(ex)}, 500)
                except OSError:
                    pass

        def do_POST(self):
            if not self._check_auth():
                return
            path = urlparse(self.path).path
            body = self._read_body()
            try:
                if path == "/api/rules":
                    return self._rule_create(body)
                if path == "/api/alerts/ack":
                    return self._with_cursor(self._ack_alerts)
                if path == "/api/settings":
                    def op(c):
                        db.set_settings(c, body)
                        if db.forwarder:
                            db.forwarder.configure(
                                enabled=db._get_setting(c, "forward_enabled", "0") == "1",
                                host=db._get_setting(c, "forward_host", ""),
                                port=int(db._get_setting(c, "forward_port", "514") or 514),
                                proto=db._get_setting(c, "forward_proto", "udp"),
                                min_severity=int(db._get_setting(c, "forward_min_severity", "7") or 7),
                            )
                        self._settings_get(c)
                    return self._with_cursor(op)
                if path == "/api/retention/hosts":
                    host = str(body.get("host", "")).strip()
                    days = body.get("days")
                    if not host or days is None:
                        return self._json({"error": "host and days are required"}, 400)
                    def op2(c):
                        db.set_host_retention(c, host, days)
                        self._json({"ok": True})
                    return self._with_cursor(op2)
                if path == "/api/retention/severities":
                    if body.get("severity") is None or body.get("days") is None:
                        return self._json({"error": "severity and days are required"}, 400)
                    def op3(c):
                        db.set_severity_retention(c, body["severity"], body["days"])
                        self._json({"ok": True})
                    return self._with_cursor(op3)
                if path == "/api/views":
                    name = str(body.get("name", "")).strip()
                    hash_ = str(body.get("hash", "")).strip()
                    if not name or not hash_:
                        return self._json({"error": "name and hash are required"}, 400)
                    def op4(c):
                        db.add_saved_view(c, name, hash_)
                        self._json(db.saved_views(c))
                    return self._with_cursor(op4)
                if path == "/api/logs/delete":
                    host = str(body.get("host", "")).strip()
                    if not host:
                        return self._json({"error": "host is required"}, 400)
                    removed = db.delete_host_logs(
                        host,
                        since=body.get("since"),
                        until=body.get("until"))
                    return self._json({"ok": True, "removed": removed})
                if path == "/api/maintenance/rebuild-stats":
                    db.rebuild_aggregates()
                    return self._json({"ok": True, "note": "rebuild running in background"})
                if path == "/api/logs/clear":
                    return self._with_cursor(lambda c: (db.clear_logs(c), self._json({"ok": True}))[-1])
                self._json({"error": "not found"}, 404)
            except Exception as ex:
                self._json({"error": str(ex)}, 500)

        def do_DELETE(self):
            if not self._check_auth():
                return
            path = urlparse(self.path).path
            if path == "/api/retention/hosts":
                host = self._qs().get("host", "").strip()
                def op(c):
                    db.delete_host_retention(c, host)
                    self._json({"ok": True})
                return self._with_cursor(op)
            if path == "/api/retention/severities":
                sev = self._qs().get("severity", "")
                if sev.isdigit():
                    def opsev(c):
                        db.delete_severity_retention(c, int(sev))
                        self._json({"ok": True})
                    return self._with_cursor(opsev)
            if path.startswith("/api/views/"):
                vid = path.rsplit("/", 1)[-1]
                if vid.isdigit():
                    def opv(c):
                        db.delete_saved_view(c, int(vid))
                        self._json({"ok": True})
                    return self._with_cursor(opv)
            if path.startswith("/api/rules/"):
                rid = path.rsplit("/", 1)[-1]
                if rid.isdigit():
                    def op(c):
                        c.execute("DELETE FROM rules WHERE id=%s", (int(rid),))
                        db.invalidate_rules()
                        self._json({"ok": True})
                    return self._with_cursor(op)
            self._json({"error": "not found"}, 404)

        def _with_cursor(self, fn):
            conn = db._getconn()
            try:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                result = fn(cur)
                conn.commit()
                return result
            except Exception:
                conn.rollback()
                raise
            finally:
                db._putconn(conn)

        def _static(self, name):
            name = os.path.normpath(name).lstrip("./")
            full = os.path.join(STATIC_DIR, name)
            if not os.path.abspath(full).startswith(os.path.abspath(STATIC_DIR)) or not os.path.isfile(full):
                return self._json({"error": "not found"}, 404)
            ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
            with open(full, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _log_filters(self):
            p = self._qs()
            return dict(
                q=p.get("q", "").strip(),
                severity=p.get("severity") or None,
                facility=p.get("facility") or None,
                host=p.get("host", "").strip(),
                app=p.get("app", "").strip(),
                since=p.get("since") or None,
                until=p.get("until") or None,
            )

        def _api_logs(self):
            p = self._qs()
            f = self._log_filters()

            def op(c):
                rows = db.query_logs(c, limit=p.get("limit", 100),
                                     before_id=p.get("before_id") or None, **f)
                self._json({"logs": rows})
            return self._with_cursor(op)

        def _api_export(self):
            p = self._qs()
            fmt = p.get("format", "csv")
            f = self._log_filters()
            ctype, ext = {
                "json": ("application/json", "json"),
                "txt": ("text/plain; charset=utf-8", "log"),
            }.get(fmt, ("text/csv", "csv"))

            def chunk(b):
                if b:
                    self.wfile.write(f"{len(b):X}\r\n".encode() + b + b"\r\n")

            def op(c):
                from datetime import datetime
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition",
                                 f'attachment; filename="syslog-export.{ext}"')
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                cols = ["id", "received_at", "ts", "host", "app", "procid",
                        "facility", "severity", "proto", "src_ip", "message"]
                if fmt == "csv":
                    buf = io.StringIO()
                    csv.writer(buf).writerow(cols)
                    chunk(buf.getvalue().encode())
                first = True
                for rows in db.iter_logs(c, **f):
                    if fmt == "json":
                        parts = [("[\n" if first else ",\n") if i == 0 else ",\n"
                                 for i in range(len(rows))]
                        out = "".join(p + json.dumps(r) for p, r in zip(parts, rows))
                        chunk(out.encode())
                    elif fmt == "txt":
                        lines = []
                        for r in rows:
                            t = datetime.fromtimestamp(r["received_at"]).strftime("%Y-%m-%d %H:%M:%S")
                            tag = (r.get("app") or "-") + (f"[{r['procid']}]" if r.get("procid") else "")
                            lines.append(f"{t} {r.get('host','')} {tag}: {r.get('message','')}")
                        chunk(("\n".join(lines) + "\n").encode())
                    else:
                        buf = io.StringIO()
                        w = csv.writer(buf)
                        for r in rows:
                            w.writerow([r.get(k, "") for k in cols])
                        chunk(buf.getvalue().encode())
                    first = False
                if fmt == "json":
                    chunk(b"[]" if first else b"\n]\n")
                self.wfile.write(b"0\r\n\r\n")
            return self._with_cursor(op)

        def _api_histogram(self):
            import time as _t
            p = self._qs()
            f = self._log_filters()
            since = float(f.pop("since") or _t.time() - 3600)
            until = float(f.pop("until") or _t.time())

            def op(c):
                self._json(db.histogram(c, since, until,
                                        buckets=p.get("buckets", 60), **f))
            return self._with_cursor(op)

        def _api_stream(self):
            q = broadcaster.subscribe()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    try:
                        kind, data = q.get(timeout=15)
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        continue
                    logs, alerts = [], []
                    if isinstance(data, list):
                        (logs if kind == "log" else alerts).extend(data)
                    else:
                        (logs if kind == "log" else alerts).append(data)
                    for _ in range(2000):
                        try:
                            kind, data = q.get_nowait()
                        except queue.Empty:
                            break
                        if isinstance(data, list):
                            (logs if kind == "log" else alerts).extend(data)
                        else:
                            (logs if kind == "log" else alerts).append(data)
                    out = []
                    if logs:
                        out.append(f"event: logs\ndata: {json.dumps(logs)}\n\n")
                    if alerts:
                        out.append(f"event: alerts\ndata: {json.dumps(alerts)}\n\n")
                    self.wfile.write("".join(out).encode())
                    self.wfile.flush()
                    time.sleep(0.1)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                broadcaster.unsubscribe(q)

        def _rule_create(self, body):
            name = str(body.get("name", "")).strip()
            if not name:
                return self._json({"error": "name is required"}, 400)

            def op(c):
                c.execute(
                    "INSERT INTO rules (name, enabled, pattern, is_regex, max_severity, host, app, created_at)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (name, 1 if body.get("enabled", True) else 0,
                     str(body.get("pattern", "")), 1 if body.get("is_regex") else 0,
                     int(body.get("max_severity", 7)),
                     str(body.get("host", "")).strip(), str(body.get("app", "")).strip(),
                     time.time()))
                db.invalidate_rules()
                self._json({"ok": True})
            return self._with_cursor(op)

        def _settings_get(self, c):
            s = db.storage()
            fwd = db.forwarder.stats() if db.forwarder else {}
            self._json({
                "retention_days": db.retention_days,
                "compress_after_days": int(db._get_setting(c, "compress_after_days", 0) or 0),
                "db_bytes": s["db_bytes"],
                "disk": s["disk"],
                "fts": db.fts,
                "allow_cidrs": db._get_setting(c, "allow_cidrs", ""),
                "rejected": db.rejected,
                "theme": db._get_setting(c, "theme", "dark"),
                "forward": {
                    "enabled": db._get_setting(c, "forward_enabled", "0") == "1",
                    "host": db._get_setting(c, "forward_host", ""),
                    "port": int(db._get_setting(c, "forward_port", "514") or 514),
                    "proto": db._get_setting(c, "forward_proto", "udp"),
                    "min_severity": int(db._get_setting(c, "forward_min_severity", "7") or 7),
                    **fwd,
                },
                **db.display_settings(c),
            })

        def _ack_alerts(self, c):
            c.execute("UPDATE alerts SET acked=1 WHERE acked=0")
            self._json({"ok": True})

    return Handler


def start_http(host, port, db, broadcaster, auth_user, auth_password, version):
    handler = make_handler(db, broadcaster, auth_user, auth_password, version)
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, daemon=True, name="http")
    t.start()
    return server
