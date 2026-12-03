#!/usr/bin/env python3
"""Compare a Splunk CSV export of the [all_alerts] search with what the
validated reference engine finds on the same dataset.

  1. In Splunk, run the [all_alerts] search from splunk/detections.spl (All time).
  2. Export -> CSV. Keep the first_alert_epoch column.
  3. python3 tools/check_splunk_export.py data/v3 ~/Downloads/all_alerts.csv

The reference is computed here, by running the engine with the same context the
Splunk app ships (VPN allowlist, internal -> low, known_sources). Matches on
(rule, src_ip, user) and compares first-alert times to the second -- except
distributed_spray, whose SPL is a scheduled-search approximation of the
engine's time-driven grace logic; there only presence is required and the
time difference is reported.

Exit code 0 = Splunk agrees with the reference, 1 = it does not.
"""
import argparse
import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import parse, run_rules  # noqa: E402
from validate_rules import tuned_config  # noqa: E402

TIME_EXEMPT = {"distributed_spray"}

ap = argparse.ArgumentParser()
ap.add_argument("dataset", type=Path)
ap.add_argument("export", type=Path)
a = ap.parse_args()

expected = {}
for al in run_rules(parse(a.dataset / "auth.log"), tuned_config(a.dataset)):
    user = al.key[1] if len(al.key) > 1 else "*"
    expected[(al.rule, al.key[0], user)] = al.first_ts.timestamp()

got = {}
with open(a.export, newline="") as fh:
    for row in csv.DictReader(fh):
        got[(row["rule"], row["src_ip"], row.get("user") or "*")] = float(row["first_alert_epoch"])


def hms(x):
    return f"{datetime.fromtimestamp(x, timezone.utc):%H:%M:%S}Z"


ok = True
for k in sorted(set(expected) | set(got)):
    e, g = expected.get(k), got.get(k)
    if e is None:
        print(f"EXTRA   {k}  (Splunk fired, reference did not)"); ok = False
    elif g is None:
        print(f"MISSING {k}  (reference fired at {hms(e)}, Splunk did not)"); ok = False
    elif k[0] in TIME_EXEMPT:
        print(f"OK      {k}  {hms(g)} (approximation; reference {hms(e)}, delta {g - e:+.0f}s)")
    elif abs(e - g) > 0.5:
        print(f"TIME    {k}  reference {hms(e)} vs Splunk {hms(g)}"); ok = False
    else:
        print(f"OK      {k}  {hms(g)}")
print(f"\n{len(expected)} reference alerts, {len(got)} Splunk alerts.")
print("Splunk matches the validated results." if ok else "Mismatch -- see lines above (LAB.md, 'If the numbers differ').")
sys.exit(0 if ok else 1)
