# loghall — a self-contained syslog server with a web UI

A full-featured syslog server and log viewer in a single Docker container.
Zero dependencies: pure Python standard library plus SQLite, so the image is
tiny (~55 MB) and there is nothing to patch or pin.

## Features

- **Syslog ingestion** over UDP and TCP on the standard port 514
  (RFC 6587 octet-counting and newline framing both supported on TCP)
- **RFC 5424 and RFC 3164 parsing** with automatic detection, structured-data
  extraction, and a safe fallback for malformed messages (nothing is dropped)
- **Web UI in the same container** — live tail over Server-Sent Events with
  pause and auto-scroll, severity color rails, and a per-second activity pulse
  in the header. The live view never freezes under load: the server coalesces
  messages into ~10 SSE frames/s and the browser renders in batched frames
  (max 250 rows per frame); beyond that it samples the newest rows and shows a
  "not rendered" counter while everything is still stored and searchable
- **History tab**: browse stored logs newest-first with infinite scroll, a
  clickable message-density chart to jump to any moment, time-range presets
  (defaulting to the last 15 minutes) and a custom from/to range; exports live
  here and always cover the **entire selected range** (streamed, no row cap)
- **Full-text search** (SQLite FTS5) plus filters for severity, facility,
  host, and application — the sidebar filters apply to both the Live view and
  History (including its density chart)
- **Dashboard**: messages-per-minute chart for the last hour split by severity
  band, 24 h severity breakdown, top hosts and top applications
- **Hosts view**: every sender with message count, worst severity and last-seen
- **Alert rules**: match on text or regex, minimum severity, host and/or app;
  matches show as a live badge and in the Alerts tab
- **Export** any filtered result set as CSV, JSON, or plain text (classic log-file format)
- **Data safety by construction**: every delete (retention, row cap, manual)
  runs as atomic chunks that update the row counter and minute aggregates in
  the same transaction, so crashes can never desynchronize them; the counter
  is additionally re-verified against the table at every startup; and the row
  cap computes its boundary from the table itself, never from the counter.
  Charts and totals always reflect exactly what is stored.
- **Manual deletion**: delete a host's entire history from the Hosts tab, or
  a specific time range of one host from the History toolbar
  (`POST /api/logs/delete {host, since?, until?}`)
- **Retention**: automatic purge by age and by row count, running every
  10 minutes — data is only ever removed by your retention rules or by
  manual deletion. Global retention is editable in the Settings tab (persisted in
  the database, surviving restarts; the `RETENTION_DAYS` env var is
  the initial default), and **per-host rules** can keep a host's logs shorter
  or longer than the global value
- **Log forwarding / relay**: re-send received messages (raw) to another
  syslog destination over UDP or TCP with a severity threshold — feed a SIEM
  while keeping the local searchable copy
- **Compression of old messages**: entries older than a configurable horizon
  are zlib-compressed and dropped from the search index (still browsable and
  exportable); typically halves storage for cold data
- **Per-severity retention tiers**: e.g. debug 3 days, errors 90 days —
  precedence is host rules > severity rules > global
- **Sender allowlist**: restrict syslog ingestion to configured IPs/CIDRs
- **JSON-aware ingestion**: messages that are JSON objects are parsed and
  shown as structured data in the detail drawer
- **Saved views** (server-side), **click-to-filter** on any host/app/severity
  in a log row, **context view** (±30 s around any entry from the same host),
  **live regex highlighting**, and a **dark/light theme** stored server-side
- **Optional login**: HTTP Basic auth for the UI and API via env vars
- **Date & time display settings** (time zone, 12/24 h clock, date order)
  saved server-side so every browser sees the same format
- Log detail drawer with parsed fields, structured data and the raw message
- **Storage indicator** in Settings: live database size next to remaining disk
  space, with a usage bar
- **Shareable URLs**: the current view and every filter (including custom time
  ranges) are reflected in the URL hash, so refreshing or bookmarking keeps
  your exact view
- **High throughput**: receive loops only enqueue; parsing and batched WAL
  writes happen off-thread. Benchmarked at ~9,000+ msg/s sustained pipeline
  throughput (>500,000 msg/min) with zero loss at 120,000 msg/min sustained
- **Scales to hundreds of millions of stored rows**: minute-level aggregates
  are maintained at ingest time, so the dashboard, hosts view, histograms and
  total counts never scan raw logs. Existing databases are upgraded by a
  one-time background backfill. Retention deletes run in 50k-row chunks so
  purging never blocks ingest
- Health endpoint and Docker `HEALTHCHECK`; runs as a non-root user

## Quick start

```bash
docker compose up -d --build
```

Then:

- Web UI: **http://localhost:8080**
- Point devices at your host on **UDP/TCP port 514**

Send a test message from any Linux box:

```bash
logger -n <server-ip> -P 514 -d "hello from $(hostname)"     # UDP
logger -n <server-ip> -P 514 -T "hello over TCP"             # TCP
```

Or generate demo traffic:

```bash
python3 scripts/send_test_logs.py <server-ip> 514 500
```

## Configuration (environment variables)

| Variable         | Default          | Meaning                                       |
| ---------------- | ---------------- | --------------------------------------------- |
| `SYSLOG_UDP_PORT`| `5514`           | UDP listen port inside the container          |
| `SYSLOG_TCP_PORT`| `5514`           | TCP listen port inside the container          |
| `HTTP_PORT`      | `8080`           | Web UI / API port                             |
| `DB_PATH`        | `/data/syslog.db`| SQLite database path (mount `/data` to persist) |
| `RETENTION_DAYS` | `30`             | Delete entries older than this               |
| `UI_USER`        | `admin`          | Basic-auth username (used when password set) |
| `UI_PASSWORD`    | *(empty)*        | Set to require login on the UI and API       |
| `BIND_ADDRESS`   | `0.0.0.0`        | Listen address                               |

The container listens on unprivileged port 5514 internally and runs as a
non-root user; `docker-compose.yml` maps host port 514 to it.

## Pointing devices at loghall

- **rsyslog** (`/etc/rsyslog.d/90-forward.conf`):
  `*.* @server-ip:514` (UDP) or `*.* @@server-ip:514` (TCP), then
  `systemctl restart rsyslog`
- **syslog-ng**: `destination d_loghall { network("server-ip" port(514) transport("udp")); };`
- **Routers / firewalls / NAS / hypervisors**: set the remote syslog server to
  your Docker host IP, port 514, UDP.

## API

All endpoints return JSON unless noted. With `UI_PASSWORD` set, use Basic auth.

| Endpoint | Description |
| -------- | ----------- |
| `GET /api/health` | Liveness + version |
| `GET /api/logs` | Query logs. Params: `q`, `severity` (CSV of 0–7), `facility`, `host`, `app`, `since`, `until` (epoch), `before_id` (pagination), `limit` (≤1000) |
| `GET /api/stream` | Server-Sent Events: `log` and `alert` events |
| `GET /api/stats` | Totals, severity breakdown, top hosts/apps, 60-min timeline |
| `GET /api/hosts` | Hosts with counts, worst severity, last seen |
| `GET /api/pulse` | Per-second severity counts for the last 60 s (header chart seed) |
| `GET /api/apps` | Distinct application names |
| `GET /api/export?format=csv\|json\|txt` | Download filtered logs (same filter params) |
| `GET/POST /api/settings` | Read / update global retention, storage + disk usage |
| `GET/POST /api/retention/hosts`, `DELETE /api/retention/hosts?host=` | Per-host retention rules |
| `GET/POST /api/retention/severities`, `DELETE ...?severity=` | Per-severity retention tiers |
| `GET/POST /api/views`, `DELETE /api/views/{id}` | Saved views |
| `GET/POST /api/rules`, `DELETE /api/rules/{id}` | Manage alert rules |
| `GET /api/alerts`, `POST /api/alerts/ack` | List / acknowledge alerts |
| `POST /api/logs/delete` | Delete one host's logs (optional `since`/`until` range) |
| `POST /api/logs/clear` | Delete all logs and alerts |

## Operational notes

- **Persistence**: all state lives in `/data` (named volume `loghall-data`).
  Back it up by copying the SQLite file.
- **Overload behavior**: ingest is queued (50 k messages) and written in
  batches; if the queue fills, messages are dropped and counted — see the
  "dropped" card on the dashboard.
- **Throughput**: benchmarked at ~9,000 msg/s end-to-end (parse + FTS index +
  commit) on modest hardware — hundreds of times the typical 10 k msg/min
  workload. UDP can still lose packets during extreme instantaneous bursts
  (>50 k msg/s) at the kernel level; use TCP for senders that must never lose
  a message, and consider raising `net.core.rmem_max` on the Docker host if
  you expect heavy UDP bursts.
- **Capacity planning**: storage is ~240 bytes/row including the search index.
  10 k msg/min for 30 days ≈ 432 M rows ≈ **~105 GB**; 20 k msg/min ≈ 864 M
  rows ≈ **~210 GB**. Size the `/data` volume accordingly.
  Dashboard/hosts/histogram queries read minute aggregates whose size depends
  on host×app cardinality and time, not message volume, so they stay fast at
  any ingest rate. Full-text search cost grows with database size — for
  common words at very large scale expect seconds; narrowing to a History time
  window keeps searches snappy.
- **Security**: syslog itself is unauthenticated by design — restrict port 514
  to trusted networks with your firewall. Set `UI_PASSWORD` if the UI port is
  reachable beyond localhost, and put a TLS reverse proxy (Caddy, Traefik,
  nginx) in front of port 8080 for HTTPS.

## Project layout

```
app/
  __main__.py    entrypoint and configuration
  parser.py      RFC 5424 / RFC 3164 parsing
  listeners.py   UDP and TCP (RFC 6587) listeners
  database.py    SQLite storage, FTS5, batching, retention, rules
  webserver.py   HTTP API, SSE stream, static files, basic auth
  static/        web UI (no build step, no frameworks)
scripts/
  send_test_logs.py   demo traffic generator
```
