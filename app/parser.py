"""Syslog message parsing: RFC 5424, RFC 3164, and graceful fallback."""

import json
import re
import time
from datetime import datetime, timezone

FACILITIES = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
]
SEVERITIES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]

_PRI_RE = re.compile(r"^<(\d{1,3})>")

_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ver>\d)\s+"
    r"(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<procid>\S+)\s+(?P<msgid>\S+)\s+"
    r"(?P<rest>.*)$",
    re.DOTALL,
)

_RFC3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<rest>.*)$",
    re.DOTALL,
)

_TAG_RE = re.compile(r"^(?P<tag>[\w\.\-/]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$", re.DOTALL)

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
_DAYS_IN_MONTH = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]


def _parse_sd(rest):
    """Parse RFC 5424 structured data. Returns (sd_dict_or_None, remaining_msg)."""
    rest = rest.lstrip()
    if rest.startswith("-"):
        return None, rest[1:].lstrip()
    if not rest.startswith("["):
        return None, rest
    sd = {}
    i = 0
    n = len(rest)
    while i < n and rest[i] == "[":
        j = i + 1
        # element id
        while j < n and rest[j] not in " ]":
            j += 1
        sd_id = rest[i + 1:j]
        params = {}
        while j < n and rest[j] != "]":
            while j < n and rest[j] == " ":
                j += 1
            if j < n and rest[j] == "]":
                break
            k = j
            while j < n and rest[j] != "=":
                j += 1
            key = rest[k:j]
            j += 1  # skip =
            if j < n and rest[j] == '"':
                j += 1
                val = []
                while j < n and rest[j] != '"':
                    if rest[j] == "\\" and j + 1 < n:
                        j += 1
                    val.append(rest[j])
                    j += 1
                j += 1  # closing quote
                params[key] = "".join(val)
            else:
                k = j
                while j < n and rest[j] not in " ]":
                    j += 1
                params[key] = rest[k:j]
        sd[sd_id] = params
        j += 1  # skip ]
        i = j
    msg = rest[i:].lstrip()
    # RFC 5424 allows a UTF-8 BOM before MSG
    if msg.startswith("\ufeff"):
        msg = msg[1:]
    return (sd or None), msg


def _parse_5424_ts(ts):
    if ts == "-":
        return None
    try:
        if ts.endswith("Z"):
            return ts[:-1] + "+00:00"
        return ts  # already ISO-8601
    except (ValueError, IndexError):
        return None


def _parse_3164_ts(ts, year):
    try:
        mon = _MONTHS[ts[0:3]]
        rest = ts[3:].strip()
        day_s, time_s = rest.split(" ", 1) if " " in rest else (rest, "00:00:00")
        hh, mm, ss = (int(x) for x in time_s.split(":"))
        day = int(day_s)
        return f"{year}-{mon:02d}-{day:02d}T{hh:02d}:{mm:02d}:{ss:02d}+00:00"
    except (KeyError, ValueError):
        return None


_CURRENT_YEAR = None


def parse(raw, src_ip=""):
    """Parse a raw syslog line into a dict. Never raises."""
    global _CURRENT_YEAR
    now_epoch = time.time()
    if _CURRENT_YEAR is None or (now_epoch % 86400) < 1:
        _CURRENT_YEAR = datetime.now(timezone.utc).year
    out = {
        "ts": None, "host": src_ip or "unknown", "app": "", "procid": "",
        "msgid": "", "facility": 1, "severity": 6, "structured": None,
        "message": raw, "raw": raw,
    }

    m = _RFC5424_RE.match(raw)
    if m and m.group("ver") == "1":
        pri = int(m.group("pri"))
        if pri <= 191:
            out["facility"], out["severity"] = divmod(pri, 8)
            out["ts"] = _parse_5424_ts(m.group("ts"))
            for f in ("host", "app", "procid", "msgid"):
                v = m.group(f)
                out[f] = "" if v == "-" else v
            if not out["host"]:
                out["host"] = src_ip or "unknown"
            sd, msg = _parse_sd(m.group("rest"))
            out["structured"] = json.dumps(sd) if sd else None
            out["message"] = msg
            return out

    m = _RFC3164_RE.match(raw)
    if m:
        pri = int(m.group("pri"))
        if pri <= 191:
            out["facility"], out["severity"] = divmod(pri, 8)
            out["ts"] = _parse_3164_ts(m.group("ts"), _CURRENT_YEAR or 2026)
            out["host"] = m.group("host")
            rest = m.group("rest")
            tm = _TAG_RE.match(rest)
            if tm:
                out["app"] = tm.group("tag")
                out["procid"] = tm.group("pid") or ""
                out["message"] = tm.group("msg")
            else:
                out["message"] = rest
            return out

    # Fallback: bare PRI or plain text
    m = _PRI_RE.match(raw)
    if m:
        pri = int(m.group(1))
        if pri <= 191:
            out["facility"], out["severity"] = divmod(pri, 8)
            out["message"] = raw[m.end():]
    return out


def detect_json(out):
    """If the message body is a JSON object, surface it as structured data
    (many modern apps ship JSON over syslog). Cheap check before parsing."""
    msg = out["message"].strip()
    if len(msg) > 2 and msg[0] == "{" and msg[-1] == "}" and not out["structured"]:
        try:
            obj = json.loads(msg)
            if isinstance(obj, dict):
                out["structured"] = json.dumps({"json": obj})
        except (json.JSONDecodeError, ValueError):
            pass
    return out
