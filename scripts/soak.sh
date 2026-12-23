#!/usr/bin/env bash
# loghall soak test: sustained ingest + health polling + online backups +
# optional kill -9 crash cycles, ending with hard assertions on memory,
# goroutines, drops and row counts.
#
# Usage:
#   scripts/soak.sh [-d minutes] [-r rate] [-c crashes] [-p http_port] [-s syslog_port] [-k]
#
#   -d  duration in minutes          (default 15)
#   -r  messages per second          (default 500)
#   -c  kill -9 crash cycles to run  (default 0; each cycle: kill, wait 2s, restart, wait healthy)
#   -p  HTTP port                    (default 18080)
#   -s  syslog TCP/UDP port          (default 5154)
#   -k  keep the work dir (logs, CSV) even on success
#
# Exit code 0 = all assertions passed.
set -euo pipefail

DUR_MIN=15
RATE=500
CRASHES=0
HTTP_PORT=18080
SYS_PORT=5154
KEEP=0
while getopts "d:r:c:p:s:k" opt; do
  case "$opt" in
    d) DUR_MIN="$OPTARG" ;;
    r) RATE="$OPTARG" ;;
    c) CRASHES="$OPTARG" ;;
    p) HTTP_PORT="$OPTARG" ;;
    s) SYS_PORT="$OPTARG" ;;
    k) KEEP=1 ;;
    *) echo "usage: $0 [-d min] [-r rate] [-c crashes] [-p http] [-s syslog] [-k]" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/loghall-soak.XXXXXX")"
BIN="$WORK/loghall"
DATA="$WORK/data"
CSV="$WORK/health.csv"
SENT="$WORK/sent.txt"
SLOG="$WORK/server.log"
LLOG="$WORK/loadgen.log"
BASE_URL="http://127.0.0.1:$HTTP_PORT"
SERVER_PID=""
LOADGEN_PID=""

cleanup() {
  [ -n "$LOADGEN_PID" ] && kill "$LOADGEN_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  if [ "$KEEP" = 1 ] || [ "${SOAK_FAILED:-0}" = 1 ]; then
    echo "work dir kept: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT
SOAK_FAILED=0

echo "[soak] building…"
(cd "$ROOT/go" && go build -o "$BIN" .)

# the UI/API needs a login; use a throwaway password for this run
SOAK_PASS="soak-$$-$RANDOM"
AUTH=(-u "admin:$SOAK_PASS")

start_server() {
  # PUID/PGID: run as root, the server would otherwise switch to 99:100 and
  # could not read the binary's folder and static files
  PUID=$(id -u) PGID=$(id -g) \
  BIND_ADDRESS=127.0.0.1 \
  UI_PASSWORD="$SOAK_PASS" \
  SYSLOG_UDP_PORT=$SYS_PORT SYSLOG_TCP_PORT=$SYS_PORT \
  HTTP_PORT=$HTTP_PORT DATA_DIR="$DATA" RETENTION_DAYS=90 \
  STATIC_DIR="$ROOT/static" \
    "$BIN" >>"$SLOG" 2>&1 &
  SERVER_PID=$!
}

health() { # prints health JSON, empty on failure
  curl -fsS -m 2 "$BASE_URL/api/health" 2>/dev/null || true
}

wait_healthy() { # timeout seconds
  local deadline=$(( $(date +%s) + $1 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if health | grep -q '"ok": *true'; then return 0; fi
    sleep 0.5
  done
  echo "[soak] server not healthy within ${1}s" >&2
  tail -20 "$SLOG" >&2 || true
  return 1
}

sample() { # tag → append CSV row: tag,uptime_s,heap_mb,goroutines,queue,dropped,ok
  local h; h=$(health)
  python3 - "$CSV" "$1" "$h" <<'PY' || echo "$1,,,,,,0" >>"$CSV"
import json, sys
tag = sys.argv[2]
try:
    h = json.loads(sys.argv[3])
    ok = 1 if h.get("ok") else 0
except Exception:
    h, ok = {}, 0
open(sys.argv[1], "a").write(
    f'{tag},{h.get("uptime_s","")},{h.get("heap_mb","")},{h.get("goroutines","")},'
    f'{h.get("queue","")},{h.get("dropped","")},{ok}\n')
PY
}

do_backup() { # tag
  local resp
  resp=$(curl -fsS -m 300 "${AUTH[@]}" -X POST "$BASE_URL/api/maintenance/backup" || echo '{"ok":false}')
  echo "$resp" | grep -q '"ok": *true' || { echo "[soak] backup failed: $resp" >&2; return 1; }
  local path
  path=$(echo "$resp" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("path",""))')
  [ -f "$path/backup.json" ] || { echo "[soak] manifest missing at $path" >&2; return 1; }
  echo "[soak] backup ok: $path"
}

echo "tag,uptime_s,heap_mb,goroutines,queue,dropped,ok" >"$CSV"
echo "[soak] start: ${DUR_MIN}min @ ${RATE} msg/s, crash cycles: $CRASHES, work: $WORK"

start_server
wait_healthy 30

DUR_S=$((DUR_MIN * 60))
python3 "$ROOT/scripts/loadgen.py" \
  --addr 127.0.0.1 --port "$SYS_PORT" --rate "$RATE" \
  --duration "$DUR_S" --out "$SENT" >"$LLOG" 2>&1 &
LOADGEN_PID=$!

sleep 30 # warmup → baseline
sample baseline

# completed crash cycles recorded here (for uptime-reset accounting)
CRASH_AT=()
if [ "$CRASHES" -gt 0 ]; then
  CRASH_AT_T=$(( DUR_S / 3 ))
else
  CRASH_AT_T=0
fi

DEADLINE=$(( $(date +%s) + DUR_S ))
BACKUP1_DONE=0
BACKUP2_DONE=0
i=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  sleep 15
  now=$(date +%s)
  elapsed=$(( DUR_S - (DEADLINE - now) ))

  # crash cycles clustered at 1/3 of the run
  if [ "$CRASHES" -gt 0 ] && [ "$elapsed" -ge "$CRASH_AT_T" ] && [ "$i" -lt "$CRASHES" ]; then
    i=$((i + 1))
    echo "[soak] crash cycle $i/$CRASHES (kill -9)"
    kill -9 "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    sleep 2
    sample "crash${i}_down"
    start_server
    wait_healthy 60
    sample "crash${i}_up"
    CRASH_AT+=( "$(date +%s)" )
    continue
  fi

  # backups at 45% and 85% of the run
  pct=$(( elapsed * 100 / DUR_S ))
  if [ "$BACKUP1_DONE" = 0 ] && [ "$pct" -ge 45 ]; then
    do_backup mid || { echo "[soak] mid backup failed" >&2; SOAK_FAILED=1; KEEP=1; exit 1; }
    BACKUP1_DONE=1
  fi
  if [ "$BACKUP2_DONE" = 0 ] && [ "$pct" -ge 85 ]; then
    do_backup late || { echo "[soak] late backup failed" >&2; SOAK_FAILED=1; KEEP=1; exit 1; }
    BACKUP2_DONE=1
  fi

  sample live
done

echo "[soak] load finished, draining…"
wait "$LOADGEN_PID" 2>/dev/null || true
LOADGEN_PID=""
sleep 10 # let writers drain
sample final
STATS_TOTAL=$(curl -fsS -m 15 "${AUTH[@]}" "$BASE_URL/api/stats" 2>/dev/null \
  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("total", 0))' 2>/dev/null || echo 0)

# graceful stop → clean shutdown must complete
kill "$SERVER_PID" 2>/dev/null || true
if wait "$SERVER_PID" 2>/dev/null; then
  echo "[soak] graceful shutdown ok"
else
  echo "[soak] server exited non-zero after SIGTERM" >&2
  SOAK_FAILED=1
fi
SERVER_PID=""

# ── assertions ─────────────────────────────────────────────────────
if python3 - "$CSV" "$SENT" "${#CRASH_AT[@]}" "$DUR_S" "$STATS_TOTAL" <<'PY'
import csv, sys, json, urllib.request

rows = list(csv.DictReader(open(sys.argv[1])))
sent = int(open(sys.argv[2]).read().strip() or 0)
crashes = int(sys.argv[3])
total = int(sys.argv[5] or 0)
fails = []

def check(name, cond, detail):
    print(f"  {'PASS' if cond else 'FAIL'}  {name}: {detail}")
    if not cond:
        fails.append(name)

# health ok everywhere except the intentional kill windows
down = {r["tag"] for r in rows if r["ok"] != "1"}
allowed = {f"crash{i}_down" for i in range(1, crashes + 1)}
bad_down = down - allowed
check("health", not bad_down, f"unhealthy samples: {sorted(bad_down) or 'none'}")

live = [r for r in rows if r["tag"] == "live" or r["tag"] == "baseline" or r["tag"] == "final"]
drops = [r for r in rows if r["dropped"] not in ("", "0")]
check("no drops", not drops, f"samples with dropped!=0: {len(drops)}")

# delivered rows: crash cycles lose the in-memory queue + UDP during
# downtime, so the floor is looser when crashes ran
min_ratio = 0.5 if crashes else 0.95
check("rows delivered", total >= sent * min_ratio,
      f"stored={total} sent={sent} (min {min_ratio:.0%})")

base = next((r for r in rows if r["tag"] == "baseline"), None)
check("baseline sample", base is not None, "warmup sample exists")
if base:
    g0, h0 = int(base["goroutines"] or 0), int(base["heap_mb"] or 0)
    gmax = max(int(r["goroutines"] or 0) for r in live)
    hmax = max(int(r["heap_mb"] or 0) for r in live)
    check("goroutines bounded", gmax <= g0 + 150, f"baseline={g0} max={gmax} (limit {g0+150})")
    check("heap bounded", hmax <= h0 + 128, f"baseline={h0}MB max={hmax}MB (limit {h0+128}MB)")

# uptime resets only across crash cycles
prev = None
resets = 0
for r in rows:
    if r["uptime_s"] == "":
        continue
    u = int(r["uptime_s"])
    if prev is not None and u < prev:
        resets += 1
    prev = u
check("uptime resets ≤ crashes", resets <= max(crashes, 1),
      f"resets={resets} crashes={crashes}")

# delivered rows: stats total from the live server is checked by the caller
check("load ran", sent > 0, f"sent={sent}")
print(f"  sent={sent} crashes={crashes} samples={len(rows)}")
sys.exit(1 if fails else 0)
PY
then
  echo "[soak] PASS"
else
  echo "[soak] FAIL — see assertions above; artifacts in $WORK" >&2
  SOAK_FAILED=1
  KEEP=1
fi

if [ "$SOAK_FAILED" = 1 ]; then
  echo "server log tail:" >&2
  tail -30 "$SLOG" >&2 || true
  exit 1
fi
exit 0
