"""Log-source parsers. Every parser yields the same LogEvent, so every rule
works unchanged on every source.

Supported
  sshd, RFC 3339 timestamps   2026-12-03T14:02:00.000000+00:00 host sshd[1]: Failed password ...
  sshd, classic syslog        Dec  3 14:02:00 host sshd[1]: Failed password ...   (year/tz supplied)
                              incl. "message repeated N times: [ ... ]" (expanded to N events)
  legacy PAM                  Jun 14 15:16:01 host sshd(pam_unix)[1]: authentication failure; ... rhost=X user=Y
  sshd, journalctl short-iso  2026-12-03T14:02:00+0000 host sshd[1]: ...
  Cowrie honeypot, cowrie.json (cowrie.login.failed / cowrie.login.success)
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

SYSLOG_HEAD = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) (?P<host>\S+) "
    r"(?P<proc>sshd(?:\(pam_unix\))?)\[\d+\]: (?P<body>.*)$"
)
PASSWORD = re.compile(r"(?P<result>Failed|Accepted) password for (?P<invalid>invalid user )?(?P<user>.*) "
                      r"from (?P<src_ip>\S+) port \d+(?: ssh2)?\s*$")   # end-anchored: see engine.LINE
REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*?) ?\]$")
# Legacy (pre-2010) PAM format, e.g. RHEL/Fedora "sshd(pam_unix)[pid]: authentication failure;
# logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=1.2.3.4  user=root". No "user=" means the
# account does not exist, and the attempted name is not logged at all.
PAM_FAIL = re.compile(r"authentication failure;.*rhost=(?P<rhost>\S+)(?:\s+user=(?P<user>\S+))?")
UNKNOWN_USER = "(unknown)"
WIN_INVALID_USER = "0xc0000064"          # "user name does not exist"
WIN_REMOTE_LOGON_TYPES = {3, 10}         # network (NLA-era RDP failures) and RemoteInteractive


def parse_syslog_line(raw: str, year: int, tz=timezone.utc) -> list[LogEvent]:
    """Classic syslog sshd line -> 0..N events. N > 1 for "message repeated N times"."""
    m = SYSLOG_HEAD.match(raw)
    if not m:
        return []
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['hms']}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    body, count = m["body"], 1
    if r := REPEATED.match(body):
        body, count = r["msg"], int(r["n"])
    if p := PASSWORD.search(body):
        return [LogEvent(ts, p["result"], p["user"], p["src_ip"], invalid=bool(p["invalid"]))] * count
    if m["proc"] == "sshd(pam_unix)" and (p := PAM_FAIL.search(body)):
        user = p["user"]
        return [LogEvent(ts, "Failed", user or UNKNOWN_USER, p["rhost"], invalid=user is None)] * count
    return []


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


# Cowrie honeypot JSON (cowrie.json). A honeypot has no real users: by default only
# "root" counts as an existing account, so every other name is "invalid user".
COWRIE_VALID_USERS = frozenset({"root"})


def parse_cowrie_record(rec: dict, valid_users=COWRIE_VALID_USERS) -> LogEvent | None:
    eid = rec.get("eventid")
    if eid not in ("cowrie.login.failed", "cowrie.login.success"):
        return None
    ts = datetime.fromisoformat(str(rec["timestamp"]).replace("Z", "+00:00"))
    user = str(rec.get("username", ""))
    return LogEvent(ts, "Failed" if eid.endswith("failed") else "Accepted", user, rec["src_ip"],
                    invalid=user not in valid_users, source="cowrie")


def parse_lines(lines: Iterable[str], year: int | None = None) -> Iterator[LogEvent]:
    """Auto-detects the format of each line."""
    year = year or datetime.now(timezone.utc).year
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        if raw[0] == "{":
            try:
                rec = json.loads(raw)
                ev = parse_cowrie_record(rec) if "eventid" in rec else parse_windows_record(rec)
            except (ValueError, KeyError, TypeError):
                ev = None
        elif raw[0].isdigit():
            ev = parse_line(raw)
        else:
            yield from parse_syslog_line(raw, year)
            continue
        if ev:
            yield ev


def parse_any(path, year: int | None = None) -> list[LogEvent]:
    with open(Path(path)) as fh:
        events = list(parse_lines(fh, year))
    events.sort(key=lambda e: e.ts)
    return events
