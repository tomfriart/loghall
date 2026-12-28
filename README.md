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
  in the header. The live view never freezes under load: the server applies
  the sidebar filters to the stream itself and, every 100 ms, sends per-band
  counts for the pulse plus at most the 500 newest matching rows; the browser
  renders in batched frames (max 250 rows per frame). Rows left out either
  way are counted in a "not rendered" note while everything is still stored
  and searchable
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
- **Hosts view**: every sender with message count, average rate (over the
  span between its first and last message), worst severity and last-seen
- **Alert rules**: match on text or regex, minimum severity, host and/or app;
  matches show as a live badge and in the Alerts tab. Repeats of a rule on
  the same host are **grouped** into the open alert (a ×N count) while they
  keep arriving within the rule's grouping window (`cooldown_s`, default
  60 s, 0 = every match is its own alert); acknowledging the alert starts a
  new one. At most 10,000 alerts are kept (oldest removed first)
- **Notifications**: new alerts (not grouped repeats) are pushed to a web
  hook — an **ntfy** topic, a **Gotify** server or any URL accepting a
  **JSON** POST — with a "Send test" button and sent/failed counters in
  Settings
- **Export**: download any selection as CSV, JSON, or plain text (classic
  log-file format). One click per host from the Hosts view extracts **all
  logs of that host**; the History Export… dialog exports the current view
  with its active filters, a chosen host, and a range (current window, 24 h,
  7 d, or all time). Files stream in id order with contextual names like
  `loghall_web01_20260927-1500_20260927-1600.csv`.
- **Data safety by construction**: deletions run as storage-level delete
  tasks (or whole-day partition drops) that are crash-safe by design. Charts,
  host counts and totals are computed from the stored logs when shown; only
  the total is cached for 5 s (`POST /api/maintenance/rebuild-stats`
  refreshes it at once). A storage write that fails is counted, logged and
  reported by `/api/health` instead of being lost silently.
- **Manual deletion**: delete a host's entire history from the Hosts tab, or
  a specific time range of one host from the History toolbar
  (`POST /api/logs/delete {host, since?, until?}`)
- **Retention**: automatic purge by age, one minute after start-up, every
  6 hours, and within seconds of any retention change — data is only ever
  removed by your retention rules or by manual deletion. Global retention
  is editable in the Settings tab (persisted in the database, surviving
  restarts; the `RETENTION_DAYS` env var is the initial default), and
  **per-host rules** can keep a host's logs shorter or longer than the
  global value. The longest retention in effect is applied by dropping
  whole expired days (so an entry may stay up to a day longer); shorter
  host/severity rules run as exact delete tasks
- **Log forwarding / relay**: re-send received messages (raw) to another
  syslog destination over UDP or TCP with a severity threshold — feed a SIEM
  while keeping the local searchable copy
- **Per-severity retention tiers**: e.g. debug 3 days, errors 90 days —
  precedence is host rules > severity rules > global
- **Sender allowlist**: restrict syslog ingestion to configured IPs/CIDRs
  (bare IPs accepted); a list with an invalid entry is refused rather than
  half-applied
- **JSON-aware ingestion**: messages that are JSON objects are parsed and
  shown as structured data in the detail drawer
- **Saved views** (server-side), **click-to-filter** on any host/app/severity
  in a log row, **context view** (±30 s around any entry from the same host),
  **live regex highlighting**, and a **dark/light theme** stored server-side
- **Login**: HTTP Basic auth for the UI and API, **on by default** (user
  `admin`, password `ChangeMe` — set your own `UI_PASSWORD`; the server
  warns at start-up while the default is in use), or off with `UI_LOGIN=off`.
  State-changing requests from other sites are refused (cross-origin
  protection)
- **Date & time display settings** (time zone, 12/24 h clock, date order)
  saved server-side so every browser sees the same format
- Log detail drawer with parsed fields, structured data and the raw message
- **Storage indicator** in Settings: live database and backup size next to
  remaining disk space, with a usage bar
- **Shareable URLs**: the current view and every filter (including custom time
  ranges) are reflected in the URL hash, so refreshing or bookmarking keeps
  your exact view
- **High throughput**: receive loops only enqueue; parsing and batched
  storage writes happen off-thread. Benchmarked with the built-in load
  generator: **600,000 msg/s sustained over TCP for 15 s (9 M messages,
  zero loss) while serving live dashboard queries**, up to ~700,000 msg/s
  in short bursts without queries; UDP sustains ~200,000 msg/s loss-free
  (the single kernel socket receive path is the limit). The ingest queue is
  bounded by memory (`QUEUE_MAX_BYTES`); overload beyond it is counted and
  surfaced on the dashboard and in `/api/health`, never silently discarded
- **Scales to very large datasets**: the embedded storage engine keeps
  columnar, time-partitioned blocks on disk, so dashboard, hosts, histogram
  and total-count queries stay fast as data grows; retention deletes run as
  background storage tasks that never block ingest
- Health endpoint (HTTP 503 with the reason when storage writes fail or the
  disk is nearly full) and Docker `HEALTHCHECK`; runs as a non-root user

## Quick start

### On Unraid

Until loghall is listed in Community Applications, add its template by
hand. In the Unraid terminal:

```bash
wget -O /boot/config/plugins/dockerMan/templates-user/my-loghall.xml \
  https://raw.githubusercontent.com/tomfriart/loghall/main/templates/loghall.xml
```

Then **Docker → Add Container**, pick **loghall** under *Template*, set a
**Web UI password** and the **Data** path, and apply. The Data path is empty
on purpose: enter a folder directly on one of your pools, such as
`/mnt/cache/appdata/loghall` if you have a pool named `cache` (or an
exclusive appdata share). The storage engine is slow and unstable on
Unraid's FUSE layer (`/mnt/user/...`).

### From the published image

Images for `linux/amd64` and `linux/arm64` are published to
`ghcr.io/tomfriart/loghall` (`latest` follows `main`; version tags such as
`4.1.0` follow releases). The container starts as root only to give the
data folder to `PUID:PGID` (default `99:100`), then drops to that user, so
a new data folder needs no preparation.

```bash
docker run -d --name loghall --restart unless-stopped \
  -p 514:5514/udp -p 514:5514/tcp -p 8081:8080 \
  -e UI_PASSWORD=some-long-secret \
  -v "$PWD/loghall-data:/data" \
  --stop-timeout 45 \
  ghcr.io/tomfriart/loghall:latest
```

Or in a compose file:

```yaml
services:
  loghall:
    image: ghcr.io/tomfriart/loghall:latest
    restart: unless-stopped
    stop_grace_period: 45s
    ports: ["514:5514/udp", "514:5514/tcp", "8081:8080"]
    environment:
      UI_PASSWORD: some-long-secret
    volumes:
      - ./loghall-data:/data
```

### From source

```bash
git clone https://github.com/tomfriart/loghall.git && cd loghall
echo 'UI_PASSWORD=some-long-secret' >> .env
docker compose up -d --build
```

Then:

- Web UI: **http://localhost:8081** (host `8081` → container `8080`),
  user `admin` and your `UI_PASSWORD` (default `ChangeMe`)
- Point devices at your host on **UDP/TCP port 514**

The container stores all data in the directory bound to `/data`
(`DATA_PATH`, default `./data` next to `docker-compose.yml`). On a NAS set it
in a `.env` file so data survives project updates. On Unraid use a direct
pool path, e.g. `DATA_PATH=/mnt/cache/appdata/loghall-data`, not a
`/mnt/user/...` share: the storage engine is slow and unstable on Unraid's
FUSE layer.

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
| `RETENTION_DAYS` | `30`             | Initial global retention; afterwards set in Settings |
| `DATA_PATH`      | `./data`         | Host directory bound to container `/data` (compose only) |
| `UI_USER`        | `admin`          | Basic-auth username                           |
| `UI_PASSWORD`    | `ChangeMe`       | Basic-auth password for the UI and API — **change it** |
| `UI_LOGIN`       | `on`             | `off`: no login at all, `UI_PASSWORD` is ignored — only for a network you trust |
| `QUEUE_MAX_BYTES`| `128MiB`         | Memory for accepted messages not yet written; beyond it new messages are dropped and counted (`KiB`/`MiB`/`GiB`, `KB`/`MB`/`GB` or bytes) |
| `MIN_FREE_DISK`  | `512MiB`         | Free space to keep on the data disk: storing pauses below it (at least `64MiB`) |
| `BACKUP_DIR`     | `DATA_DIR/backups` | Where online backups go                     |
| `CACHE_MEMORY`   | `512MiB`         | Cap for the storage engine's caches           |
| `BIND_ADDRESS`   | `0.0.0.0`        | Listen address                               |
| `STATIC_DIR`     | `static`         | Directory for web UI static files            |
| `PUID` / `PGID`  | `99` / `100`     | User and group the server runs as when started as root; the data and backup folders are given to them first. `PUID=0` keeps root |

The container listens on unprivileged port 5514 internally and runs as a
non-root user (by default Unraid's `nobody:users`, 99:100);
`docker-compose.yml` maps host port 514 to it. To never start as root, run
with `--user 99:100` (compose: `user: "99:100"`) and a data folder that user
can write. This is also what `cap_drop: ALL` needs, because the container may
then neither switch user nor change who owns the data folder.

`docker-compose.yml` passes `UI_PASSWORD` through from the environment or
a `.env` file next to it, falling back to `ChangeMe`:

```bash
echo 'UI_PASSWORD=some-long-secret' >> .env
docker compose up -d
```

### Changing or forgetting the password

The password is not stored anywhere: it is always the current value of
`UI_PASSWORD`. To set a new one, change the variable and recreate the
container:

- **Unraid**: Docker → loghall → *Edit*, change **Web UI password**, *Apply*.
  If you removed that field, choose *Add another Path, Port, Variable,
  Label or Device* → *Variable* with the key `UI_PASSWORD`.
- **Compose**: change `UI_PASSWORD` in `.env`, then `docker compose up -d`.
- **docker run**: remove the container and run it again with the new `-e`.

Restarting is not enough, because a container keeps the variables it was
created with. Removing `UI_PASSWORD` does not turn the login off: the password
is then `ChangeMe`. To use no password at all, set `UI_LOGIN=off` in the same
way.

## Pointing devices at loghall

- **rsyslog** (`/etc/rsyslog.d/90-forward.conf`):
  `*.* @server-ip:514` (UDP) or `*.* @@server-ip:514` (TCP), then
  `systemctl restart rsyslog`
- **syslog-ng**: `destination d_loghall { network("server-ip" port(514) transport("udp")); };`
- **Routers / firewalls / NAS / hypervisors**: set the remote syslog server to
  your Docker host IP, port 514, UDP.

## API

All endpoints return JSON unless noted and, except `/api/health`, need
Basic auth (`UI_USER` / `UI_PASSWORD`) unless `UI_LOGIN=off`. Each route
accepts only the method shown (others get 405); invalid input gets 400 with
`{"error": "..."}`. State-changing requests from another site are refused
with 403.

| Endpoint | Description |
| -------- | ----------- |
| `GET /api/health` | Version, build, `uptime_s`, `heap_mb`, `goroutines`, plus `ok`, `problem`, `write_errors`, `last_write_error`, `rows_lost`, `queue`, `queue_bytes`, `queue_max_bytes`, `dropped`, `disk_free`. **503** when not ok (storage writes failing, storing paused, or disk free below `MIN_FREE_DISK` / 1 %). No login needed, so container healthchecks work |
| `GET /api/logs` | Query logs, newest first. Params: `q`, `severity` (CSV of 0–7), `facility`, `host`, `app`, `since`, `until` (epoch), `before_id` + `before_ts` (pagination: the last row's `id` and `received_at`), `limit` (≤1000) |
| `GET /api/stream` | Server-Sent Events, filtered by the same `q`/`severity`/`facility`/`host`/`app` params. Every 100 ms: `counts` (all new rows as `[err, warn, info]`), `logs` (array of the newest ≤500 matching rows), `skip` (matching rows left out); plus `alerts` (array of newly opened alerts) |
| `GET /api/stats` | Totals, severity breakdown, top hosts/apps, 60-min timeline |
| `GET /api/histogram` | Message density for the History chart (same filter params) |
| `GET /api/hosts` | Hosts with count `c`, `avg_per_min`, `worst` severity, `last_seen` |
| `GET /api/pulse` | Per-second severity counts for the last 60 s (header chart seed) |
| `GET /api/apps` | Distinct application names |
| `GET /api/events` | Service log (newest 100 of 500 kept) |
| `GET /api/export?format=csv\|json\|txt` | Streamed download, oldest first: same filter params, optional `limit`. If it fails half-way the connection is broken off, so an incomplete file shows up as a failed download |
| `GET/POST /api/settings` | Read / update settings (retention, display, forwarding, allowlist, notifications), storage, backup and disk usage, forwarder and notification counters. Values are validated; one invalid value refuses the whole update |
| `GET/POST/DELETE /api/retention/hosts` (`DELETE ?host=`) | Per-host retention rules |
| `GET/POST/DELETE /api/retention/severities` (`DELETE ?severity=`) | Per-severity retention tiers |
| `GET/POST/DELETE /api/filters/hosts` (`DELETE ?host=`) | Per-host severity filters (severities not recorded) |
| `GET/POST /api/views`, `DELETE /api/views/{id}` | Saved views |
| `GET/POST /api/rules`, `DELETE /api/rules/{id}` | Alert rules: `name` (required), `pattern`, `is_regex`, `max_severity`, `host`, `app`, `cooldown_s` (grouping window, 0–86400, default 60) |
| `GET /api/alerts` | Alerts with `app`, `count` (grouped repeats) and `last_at` |
| `POST /api/alerts/ack`, `POST /api/alerts/ack/{id}` | Acknowledge all / one alert |
| `POST /api/notify/test` | Send a test notification to the configured URL (502 with the error if it fails) |
| `POST /api/logs/delete` | Delete one host's logs (optional `since`/`until` range) |
| `POST /api/logs/clear` | Delete all logs and alerts |
| `POST /api/maintenance/backup` | Online backup to `BACKUP_DIR/<unix-ts>/` (returns manifest; see below) |
| `POST /api/maintenance/rebuild-stats` | Recount the cached total from storage now |

## Operational notes

- **Persistence**: all state lives under `DATA_DIR` — the embedded storage
  engine (`logstorage/`) plus `meta.db` (settings, rules, views, alerts,
  events). PostgreSQL-era files from older installs are ignored on startup,
  so a legacy data directory can be reused in place.
- **Online backup**: `POST /api/maintenance/backup` takes a consistent,
  restorable snapshot **while the server keeps running**. Receiving and
  queries never stop. For a few seconds at the start, new messages wait
  in the ingest queue while every stored row is written to disk; then it
  creates hardlinked partition snapshots (the same mechanism VictoriaLogs'
  own backup tooling uses), lets the queued messages through, copies the
  snapshots to `BACKUP_DIR/<unix-ts>/` (default `DATA_DIR/backups`) with
  every file synced to disk, writes `meta.db` via a consistent bbolt
  transaction, and deletes the snapshots. The backup holds every message
  stored before it started. `backup.json` is written
  **last** — only restore directories that contain it. The newest 7
  complete backups are kept; directories left incomplete by an interrupted
  backup are removed. Only folders named by a 10-digit unix time are ever
  touched, so `BACKUP_DIR` may hold other files too. A backup is refused if
  it would leave less than `MIN_FREE_DISK` free, and it is given up when the
  server stops. Backups inside `DATA_DIR` share its disk: set
  `BACKUP_DIR` to a mounted path on another disk to survive a disk loss.

  ```bash
  curl -u "admin:$UI_PASSWORD" -X POST http://localhost:8081/api/maintenance/backup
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
- **Shutdown**: SIGTERM stops the listeners, then waits until every
  accepted message is written (up to 25 s), flushes the forwarder and
  event log, and closes storage, so `docker stop` loses nothing;
  `docker-compose.yml` sets `stop_grace_period: 45s` accordingly. After a
  hard kill (`kill -9`, power loss) the queue and about the last 5 seconds of
  messages are lost: new rows are collected in memory and written every 5 s,
  which spares SSDs a lot of small writes. Everything older and delete tasks
  are crash-safe by construction. Container
  logs are capped (`max-size: 10m`, 3 files) so 24/7 stdout logging never
  fills the disk.
- **Monitoring**: poll `GET /api/health` (no auth needed). It answers 503
  with `ok: false` and a `problem` while storage writes fail (`write_errors`,
  `rows_lost`, `last_write_error`) or the disk is nearly full (`disk_free`).
  Also alert on `dropped` increasing or `heap_mb`/`goroutines` growing
  without bound. `/api/health` is also the Docker `HEALTHCHECK`, which
  marks the container unhealthy on anything but 200.
- **Soak / release validation**: `scripts/soak.sh` runs a self-contained
  soak — sustained load (`scripts/loadgen.py`), health sampling to CSV,
  online backups mid-run, optional `kill -9` crash cycles — and asserts
  health, zero drops, bounded goroutines/heap, row delivery and graceful
  shutdown. Run it before go-live and after upgrades:

  ```bash
  scripts/soak.sh -d 60 -r 500 -c 2     # 1 hour, 500 msg/s, 2 crash cycles
  ```
- **Nearly full disk**: the storage engine cannot survive a failed write, so
  below `MIN_FREE_DISK` (default 512 MiB) storing pauses. New messages wait in
  the queue, `/api/health` answers 503, and storing goes on by itself once
  there is room. If the queue fills up meanwhile, further messages are dropped
  and counted. This cannot help when another program uses up the reserve too.
- **Overload behavior**: ingest is queued (up to `QUEUE_MAX_BYTES` of
  messages, default 128 MiB) and written in batches by parallel workers; if
  the queue fills, messages are dropped and counted — see the "dropped"
  card on the dashboard, the service log and `/api/health`.
- **Throughput**: one writer goroutine per CPU (at least 4) batches rows
  into the embedded storage engine; queries are answered straight from
  columnar blocks. UDP can
  still lose packets during extreme instantaneous bursts at the kernel level;
  use TCP for senders that must never lose a message, and consider raising
  `net.core.rmem_max` on the Docker host if you expect heavy UDP bursts.
- **Capacity planning**: compressed columnar blocks typically land around
  100–300 bytes/row depending on message size and field cardinality. Size the
  `DATA_DIR` volume for your retention window; the dashboard reads columnar
  summaries, so it stays fast at any ingest rate.
- **Security**: syslog itself is unauthenticated by design — restrict port 514
  to trusted networks with your firewall, or use the sender allowlist. The
  UI and API require a login by default; replace the default `ChangeMe`
  password with your own `UI_PASSWORD`, and put a TLS reverse proxy (Caddy,
  Traefik, nginx) in front of port 8080 for HTTPS — Basic auth sends the
  password with every request. With `UI_LOGIN=off` anyone who can reach the
  port can read and delete all logs and change the settings.
- **Time zones**: RFC 3164 timestamps carry no zone or year. They are read
  in the time zone chosen in Settings (default: the server's `TZ`, UTC in
  the container), and the year is the
  one that puts the timestamp closest to the time of receipt, so December
  messages received in January keep the right year.

## Project layout

```
go/
  main.go          start-up and graceful shutdown
  config.go        environment variables
  privileges*.go   start as root: own the data folder, drop to PUID:PGID
  listeners.go     UDP/TCP syslog receivers
  parser.go        RFC 5424 / RFC 3164 parsing
  database.go      ingest queue, allowlist, health
  writer.go        batched storage writes, alert matching
  query.go         LogsQL query building and paging
  retention.go     retention planning, partition drops, delete tasks
  backup.go        online backups
  broadcast.go     live stream hub (filtered SSE)
  alerts.go        alert rules
  notifier.go      ntfy / Gotify / JSON notifications
  forwarder.go     syslog relay
  meta.go          embedded bbolt store (settings, rules, views, alerts, events)
  api.go, handlers_*.go, export.go   HTTP API
cmd/healthcheck/   container HEALTHCHECK probe
scripts/
  soak.sh          soak test: load + health sampling + backups + crash cycles
  loadgen.py       syslog load generator used by soak.sh
  ui_test.js       browser tests for the web UI (how to run: see its header)
Dockerfile.go      multi-stage Go build (cross-compiles amd64/arm64)
.github/workflows/docker.yml   CI: vet + race tests, then publish the image to ghcr.io
templates/loghall.xml          Unraid template (ca_profile.xml: Community Applications profile)
Dockerfile.drain   optional log drain utility
static/            web UI (no build step, no frameworks)
```

## License

MIT — see [LICENSE](LICENSE).
