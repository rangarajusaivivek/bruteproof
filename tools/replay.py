#!/usr/bin/env python3
"""Replay a slice of the generated auth.log in real time, with timestamps moved
to "now", into a file Splunk is monitoring. This is how you watch a scheduled
alert fire live and measure time-to-alert inside Splunk.

  python3 tools/replay.py data/v1/auth.log --from 14:01:30 --to 14:14:00 --out /var/log/lab/auth_live.log

Event spacing is kept exactly (real time, no speed-up), so the rolling windows
behave as in the validation. --dry-run prints the plan without waiting.
"""
import argparse
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

TS = re.compile(r"^(\S+) ")

ap = argparse.ArgumentParser()
ap.add_argument("log", type=Path)
ap.add_argument("--from", dest="start", required=True, help="HH:MM:SS (UTC, as in the log)")
ap.add_argument("--to", dest="end", required=True, help="HH:MM:SS (UTC, as in the log)")
ap.add_argument("--out", type=Path, required=True)
ap.add_argument("--dry-run", action="store_true")
a = ap.parse_args()

lines = []
for raw in a.log.read_text().splitlines():
    ts = datetime.fromisoformat(TS.match(raw)[1])
    if a.start <= ts.strftime("%H:%M:%S") <= a.end:
        lines.append((ts, raw[len(TS.match(raw)[0]):]))
if not lines:
    raise SystemExit("no events in that window")

origin = datetime.strptime(f"{lines[0][0]:%Y-%m-%d} {a.start}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
now = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=2)
print(f"{len(lines)} events, {lines[0][0]:%H:%M:%S}-{lines[-1][0]:%H:%M:%S} in the log -> "
      f"{now + (lines[0][0] - origin):%H:%M:%S}-{now + (lines[-1][0] - origin):%H:%M:%S} UTC wall clock")
if a.dry_run:
    raise SystemExit(0)

a.out.parent.mkdir(parents=True, exist_ok=True)
with a.out.open("a") as fh:
    for ts, rest in lines:
        when = now + (ts - origin)
        time.sleep(max(0.0, (when - datetime.now(timezone.utc)).total_seconds()))
        fh.write(f"{when:%Y-%m-%dT%H:%M:%S}.000000+00:00 {rest}\n")
        fh.flush()
        print(f"{when:%H:%M:%S}  {rest[:90]}", flush=True)
