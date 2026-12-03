"""Log-source parsers. Every parser yields the same LogEvent, so every rule
works unchanged on every source.

Supported
  sshd, RFC 3339 timestamps   2026-12-03T14:02:00.000000+00:00 host sshd[1]: Failed password ...
  sshd, classic syslog        Dec  3 14:02:00 host sshd[1]: Failed password ...   (year/tz supplied)
  sshd, journalctl short-iso  2026-12-03T14:02:00+0000 host sshd[1]: ...
  Windows Security, JSON lines (one event per line) with EventID 4625 / 4624 --
    e.g. Get-WinEvent ... | ForEach-Object { ... } | ConvertTo-Json -Compress
    Fields used: TimeCreated, EventID, TargetUserName, IpAddress, LogonType, SubStatus.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from detection.engine import LogEvent, parse_line

SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<src_ip>\S+) port \d+"
)
WIN_INVALID_USER = "0xc0000064"          # "user name does not exist"
WIN_REMOTE_LOGON_TYPES = {3, 10}         # network (NLA-era RDP failures) and RemoteInteractive


def parse_syslog_line(raw: str, year: int, tz=timezone.utc) -> LogEvent | None:
    m = SYSLOG.match(raw)
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['hms']}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    return LogEvent(ts, m["result"], m["user"], m["src_ip"], invalid=bool(m["invalid"]))


def parse_windows_record(rec: dict) -> LogEvent | None:
    eid = int(rec.get("EventID") or rec.get("Id") or 0)
    if eid not in (4624, 4625):
        return None
    ip = (rec.get("IpAddress") or "").strip()
    if ip in ("", "-", "::1", "127.0.0.1"):
        return None
    if int(rec.get("LogonType") or 0) not in WIN_REMOTE_LOGON_TYPES:
        return None
    ts = datetime.fromisoformat(str(rec["TimeCreated"]).replace("Z", "+00:00"))
    user = str(rec.get("TargetUserName") or "").lower()   # Windows names are case-insensitive
    return LogEvent(ts, "Failed" if eid == 4625 else "Accepted", user, ip,
                    invalid=str(rec.get("SubStatus", "")).lower() == WIN_INVALID_USER, source="winsec")


def parse_lines(lines: Iterable[str], year: int | None = None) -> Iterator[LogEvent]:
    """Auto-detects the format of each line."""
    year = year or datetime.now(timezone.utc).year
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        if raw[0] == "{":
            try:
                ev = parse_windows_record(json.loads(raw))
            except (ValueError, KeyError):
                ev = None
        elif raw[0].isdigit():
            ev = parse_line(raw)
        else:
            ev = parse_syslog_line(raw, year)
        if ev:
            yield ev


def parse_any(path, year: int | None = None) -> list[LogEvent]:
    with open(Path(path)) as fh:
        events = list(parse_lines(fh, year))
    events.sort(key=lambda e: e.ts)
    return events
