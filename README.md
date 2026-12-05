# loghall — a self-contained syslog server with a web UI

A full-featured syslog server and log viewer, written in Go with **zero
external services**: logs live in an embedded VictoriaLogs storage engine
(`logstorage`) on local disk, and configuration/meta state in an embedded
bbolt database. High throughput, low resource usage, and a tiny Docker
image.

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
  (defaulting to the last 15 minutes) and a custom from/to range; the
  Export… dialog always covers the **entire selected range** (streamed, no
  row cap)
- **Full-text search** via embedded LogsQL (case-insensitive substring match
  over messages) plus filters for severity, facility, host, and application —
  the sidebar filters apply to both the Live view and History (including its
  density chart)
- **Dashboard**: messages-per-minute chart for the last hour split by severity
  band, 24 h severity breakdown, top hosts and top applications
- **Hosts view**: every sender with message count, worst severity and last-seen
- **Alert rules**: match on text or regex, minimum severity, host and/or app;
  matches show as a live badge and in the Alerts tab
- **Export**: download any selection as CSV, JSON, or plain text (classic
  log-file format). One click per host from the Hosts view extracts **all
  logs of that host**; the History Export… dialog exports the current view
  with its active filters, a chosen host, and a range (current window, 24 h,
  7 d, or all time). Files stream in id order with contextual names like
  `loghall_web01_20260927-1500_20260927-1600.csv`.
- **Data safety by construction**: deletions run as storage-level delete
  tasks that are crash-safe by design, and the total-count counter is
  re-verified from storage itself (`POST /api/maintenance/rebuild-stats`) whenever you suspect
  drift. Charts and totals always reflect exactly what is stored.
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
- **High throughput**: receive loops only enqueue; parsing and batched
  storage writes happen off-thread. Benchmarked with the built-in load
  generator: **600,000 msg/s sustained over TCP for 15 s (9 M messages,
  zero loss) while serving live dashboard queries**, up to ~700,000 msg/s
  in short bursts without queries; UDP sustains ~200,000 msg/s loss-free
  (the single kernel socket receive path is the limit). Overload beyond the
  queue is counted and surfaced on the dashboard, never silently discarded
- **Scales to very large datasets**: the embedded storage engine keeps
  columnar, time-partitioned blocks on disk, so dashboard, hosts, histogram
  and total-count queries stay fast as data grows; retention deletes run as
  background storage tasks that never block ingest
- Health endpoint and Docker `HEALTHCHECK`; runs as a non-root user

## Quick start

```bash
docker compose up -d --build
```

Then:

- Web UI: **http://localhost:8081** (host `8081` → container `8080`)
- Point devices at your host on **UDP/TCP port 514**

The container stores all data in the directory bound to `/data`
(`DATA_PATH`, default `./data` next to `docker-compose.yml`). On a NAS set it
in a `.env` file so data survives project updates, e.g.
`DATA_PATH=/mnt/user/unNAS/Software/LoghallDB`.

Send a test message from any Linux box:

```bash
logger -n <server-ip> -P 514 -d "hello from $(hostname)"     # UDP
logger -n <server-ip> -P 514 -T "hello over TCP"             # TCP
```

Or generate demo traffic:

```bash
python3 -c "
import socket, random, time
SEVS = ['<14>', '<16>', '<19>']
APPS = ['sshd', 'nginx', 'kernel', 'systemd']
HOSTS = ['web-01', 'db-02', 'api-03']
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(500):
    msg = f'{random.choice(SEVS)}{time.strftime(\"%%b %%d %%H:%%M:%%S\")} {random.choice(HOSTS)} {random.choice(APPS)}[{random.randint(1,9999)}]: test message {i}'
    sock.sendto(msg.encode(), ('localhost', 514))
print('Sent 500 messages')
"
```

## Configuration (environment variables)

| Variable         | Default          | Meaning                                       |
| ---------------- | ---------------- | --------------------------------------------- |
| `SYSLOG_UDP_PORT`| `5514`           | UDP listen port inside the container          |
| `SYSLOG_TCP_PORT`| `5514`           | TCP listen port inside the container          |
| `HTTP_PORT`      | `8080`           | Web UI / API port                             |
| `DATA_DIR`       | `./data`         | Directory for embedded storage (`logstorage/`, `meta.db`) |
| `RETENTION_DAYS` | `30`             | Delete entries older than this               |
| `DATA_PATH`      | `./data`         | Host directory bound to container `/data` (compose only) |
| `UI_USER`        | `admin`          | Basic-auth username (used when password set) |
| `UI_PASSWORD`    | *(empty)*        | Set to require login on the UI and API       |
| `BIND_ADDRESS`   | `0.0.0.0`        | Listen address                               |
| `STATIC_DIR`     | `static`         | Directory for web UI static files            |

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
| `GET /api/health` | Liveness + version, build number, build datetime, plus runtime stats for monitoring: `uptime_s`, `heap_mb`, `goroutines`, `queue`, `dropped` (always unauthenticated, so container healthchecks keep working when `UI_PASSWORD` is set) |
| `GET /api/logs` | Query logs. Params: `q`, `severity` (CSV of 0–7), `facility`, `host`, `app`, `since`, `until` (epoch), `before_id` (pagination), `limit` (≤1000) |
| `GET /api/stream` | Server-Sent Events: `log` and `alert` events |
| `GET /api/stats` | Totals, severity breakdown, top hosts/apps, 60-min timeline |
| `GET /api/hosts` | Hosts with counts, worst severity, last seen |
| `GET /api/pulse` | Per-second severity counts for the last 60 s (header chart seed) |
| `GET /api/apps` | Distinct application names |
| `GET /api/export?format=csv\|json\|txt` | Streamed download: same filter params, plus `host`, optional `limit` |
| `GET/POST /api/settings` | Read / update global retention, storage + disk usage |
| `GET/POST /api/retention/hosts`, `DELETE /api/retention/hosts?host=` | Per-host retention rules |
| `GET/POST /api/retention/severities`, `DELETE ...?severity=` | Per-severity retention tiers |
| `GET/POST /api/views`, `DELETE /api/views/{id}` | Saved views |
| `GET/POST /api/rules`, `DELETE /api/rules/{id}` | Manage alert rules |
| `GET /api/alerts`, `POST /api/alerts/ack` | List / acknowledge alerts |
| `POST /api/logs/delete` | Delete one host's logs (optional `since`/`until` range) |
| `POST /api/logs/clear` | Delete all logs and alerts |
| `POST /api/maintenance/backup` | Online backup to `DATA_DIR/backups/<unix-ts>/` (returns manifest; see below) |
| `POST /api/maintenance/rebuild-stats` | Re-count `total_logs` from storage after suspected counter drift |

## Operational notes

- **Persistence**: all state lives under `DATA_DIR` — the embedded storage
  engine (`logstorage/`) plus `meta.db` (settings, rules, views, alerts,
  events). PostgreSQL-era files from older installs are ignored on startup,
  so a legacy data directory can be reused in place.
- **Online backup**: `POST /api/maintenance/backup` takes a consistent,
  restorable snapshot **while the server keeps running**. It briefly gates
  intake (milliseconds plus queue drain), force-flushes storage, creates
  hardlinked partition snapshots (the same mechanism VictoriaLogs' own
  backup tooling uses), copies them to `DATA_DIR/backups/<unix-ts>/`,
  writes `meta.db` via a consistent bbolt transaction, and deletes the
  snapshots. `backup.json` is written **last** — only restore directories
  that contain it. The newest 7 backups are kept. Ingest is blocked only
  for the initial quiesce; queries and forwarding stay online for the whole
  copy.

  ```bash
  # trigger a backup (no auth, or -u admin:$UI_PASSWORD when set)
  curl -X POST http://localhost:8081/api/maintenance/backup
  ```

  **Restore** (server stopped): *replace* — don't merge — `logstorage/` and
  `meta.db` from a *complete* backup directory (one containing
  `backup.json`), then start the container:

  ```bash
  docker stop loghall-go
  B=data/backups/1790771923          # pick a backup that has backup.json
  rm -rf data/logstorage data/meta.db
  cp -a "$B/logstorage" data/logstorage
  cp -a "$B/meta.db" data/meta.db
  docker start loghall-go
  ```

  Merging `partitions/.` over a live directory is wrong: rows written after
  the backup live in extra part files that a merge would keep, silently
  mixing two points in time.

  The offline fallback (copy `DATA_DIR` while stopped) still works and is
  covered by the restore layout above.
- **Shutdown**: SIGTERM drains the ingest queue, forwarder and event log
  (up to ~30 s) before closing storage, so `docker stop` loses nothing;
  `docker-compose.yml` sets `stop_grace_period: 45s` accordingly. After a
  hard kill (`kill -9`, power loss) only the in-flight queue is lost —
  committed data and delete tasks are crash-safe by construction. Container
  logs are capped (`max-size: 10m`, 3 files) so 24/7 stdout logging never
  fills the disk.
- **Monitoring**: poll `GET /api/health` (no auth needed) — `ok`,
  `uptime_s`, `heap_mb`, `goroutines`, `queue`, `dropped`. Alert on
  `ok != true`, `dropped` increasing, or `heap_mb`/`goroutines` growing
  without bound. `/api/health` is also the Docker `HEALTHCHECK`.
- **Soak / release validation**: `scripts/soak.sh` runs a self-contained
  soak — sustained load (`scripts/loadgen.py`), health sampling to CSV,
  online backups mid-run, optional `kill -9` crash cycles — and asserts
  health, zero drops, bounded goroutines/heap, row delivery and graceful
  shutdown. Run it before go-live and after upgrades:

  ```bash
  scripts/soak.sh -d 60 -r 500 -c 2     # 1 hour, 500 msg/s, 2 crash cycles
  ```
- **Overload behavior**: ingest is queued (1M messages) and written in
  batches by 4 parallel workers; if the queue fills, messages are dropped and
  counted — see the "dropped" card on the dashboard.
- **Throughput**: 4 parallel writer goroutines batch rows into the embedded
  storage engine; queries are answered straight from columnar blocks. UDP can
  still lose packets during extreme instantaneous bursts at the kernel level;
  use TCP for senders that must never lose a message, and consider raising
  `net.core.rmem_max` on the Docker host if you expect heavy UDP bursts.
- **Capacity planning**: compressed columnar blocks typically land around
  100–300 bytes/row depending on message size and field cardinality. Size the
  `DATA_DIR` volume for your retention window; the dashboard reads columnar
  summaries, so it stays fast at any ingest rate.
- **Security**: syslog itself is unauthenticated by design — restrict port 514
  to trusted networks with your firewall. Set `UI_PASSWORD` if the UI port is
  reachable beyond localhost, and put a TLS reverse proxy (Caddy, Traefik,
  nginx) in front of port 8080 for HTTPS.

## Project layout

```
go/
  main.go          entire Go server (parser, listeners, writers, HTTP API)
  meta.go          embedded bbolt store (settings, rules, views, alerts, events)
scripts/
  soak.sh          soak test: load + health sampling + backups + crash cycles
  loadgen.py       syslog load generator used by soak.sh
Dockerfile.go      multi-stage Go build
Dockerfile.drain   optional log drain utility
static/            web UI (no build step, no frameworks)
```
