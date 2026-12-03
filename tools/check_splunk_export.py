#!/usr/bin/env python3
"""Compare a Splunk CSV export of the [all_alerts] search with what the
validated reference engine says Splunk should find.

  1. In Splunk, run the [all_alerts] search from splunk/detections.spl (All time).
  2. Export -> CSV. Keep the first_alert_epoch column.
  3. python3 tools/check_splunk_export.py data/v2 ~/Downloads/all_alerts.csv

Matches on (rule, src_ip, user) and compares first-alert times to the second.
Exit code 0 = Splunk agrees with the validation, 1 = it does not.
"""
import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("dataset", type=Path)
ap.add_argument("export", type=Path)
a = ap.parse_args()

# The Splunk app always applies the tuning (VPN allowlist, internal -> low), so compare
# with the tuned run. Severity is not compared, only whether and when each alert fires.
ref = a.dataset / "validation_results_tuned.json"
res = json.loads(ref.read_text())
expected = {}
for al in res["alerts"]:
    user = al["key"][1] if len(al["key"]) > 1 else "*"
    expected[(al["rule"], al["key"][0], user)] = datetime.fromisoformat(al["first_alert"]).timestamp()

got = {}
with open(a.export, newline="") as fh:
    for row in csv.DictReader(fh):
        got[(row["rule"], row["src_ip"], row.get("user") or "*")] = float(row["first_alert_epoch"])

ok = True
for k in sorted(set(expected) | set(got)):
    e, g = expected.get(k), got.get(k)
    if e is None:
        print(f"EXTRA   {k}  (Splunk fired, reference did not)"); ok = False
    elif g is None:
        print(f"MISSING {k}  (reference fired at {datetime.fromtimestamp(e, timezone.utc):%H:%M:%S}Z, Splunk did not)"); ok = False
    elif abs(e - g) > 0.5:
        print(f"TIME    {k}  reference {datetime.fromtimestamp(e, timezone.utc):%H:%M:%S}Z vs Splunk "
              f"{datetime.fromtimestamp(g, timezone.utc):%H:%M:%S}Z"); ok = False
    else:
        print(f"OK      {k}  {datetime.fromtimestamp(g, timezone.utc):%H:%M:%S}Z")
print("\nSplunk matches the validated results." if ok else "\nMismatch -- see lines above (LAB.md, 'If the numbers differ').")
sys.exit(0 if ok else 1)
