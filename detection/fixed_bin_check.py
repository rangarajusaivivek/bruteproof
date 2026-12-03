#!/usr/bin/env python3
"""What do FIXED time bins cost compared to rolling windows?

The original report's SPL (`bucket _time span=5m`) and pySigma's auto-converted
SPL (`bin _time span=5m`) both count inside fixed, clock-aligned bins. This
script emulates that logic and compares it with the rolling-window engine on
the same log, campaign by campaign, plus a synthetic straddle case.

Usage: python3 detection/fixed_bin_check.py data/v1 data/v2
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detection.engine import TIER1, TIER2, is_internal, parse, run_rules  # noqa: E402


def binned(events, span_s):
    def b(ts):
        epoch = int(ts.timestamp())
        return epoch - epoch % span_s
    return b


def fixed_bin_alerts(events) -> set[tuple[str, str]]:
    """Returns {(rule, src_ip)} the fixed-bin SPL would report."""
    out = set()
    fails = [e for e in events if e.result == "Failed"]
    for rule, span, n, key in (("ssh_brute_force", 300, 5, "acct"),
                               ("long_window_brute_force", 3600, 10, "acct")):
        c = defaultdict(int)
        for e in fails:
            c[(binned(events, span)(e.ts), e.src_ip, e.user)] += 1
        out |= {(rule, k[1]) for k, v in c.items() if v >= n}
    users = defaultdict(set)
    for e in fails:
        users[(binned(events, 600)(e.ts), e.src_ip)].add(e.user)
    out |= {("password_spraying", k[1]) for k, v in users.items() if len(v) >= 10}
    # temporal_ordered as converted: >=3 failures in a 60m bin, then an external success in the same bin
    f60, first_fail_bin = defaultdict(int), {}
    for e in fails:
        f60[(binned(events, 3600)(e.ts), e.src_ip)] += 1
    for e in events:
        if e.result == "Accepted" and not is_internal(e.src_ip):
            k = (binned(events, 3600)(e.ts), e.src_ip)
            if f60.get(k, 0) >= 3:
                out.add(("success_after_failures", e.src_ip))
    return out


def compare(dataset: Path) -> dict:
    gt = json.loads((dataset / "ground_truth.json").read_text())
    events = parse(dataset / "auth.log")
    rolling = {(a.rule, a.src_ip) for a in run_rules(events, rules=TIER1 + TIER2)}
    fixed = fixed_bin_alerts(events)
    ip2c = {ip: n for n, c in gt["campaigns"].items() for ip in c["src_ips"]}
    return {
        "dataset": str(dataset),
        "rolling_only": sorted(f"{r} {ip} [{ip2c[ip]}]" for r, ip in rolling - fixed),
        "fixed_only": sorted(f"{r} {ip} [{ip2c[ip]}]" for r, ip in fixed - rolling),
        "agree": len(rolling & fixed),
    }


def straddle_demo() -> dict:
    """5 failures 30 s apart from 14:03:30 to 14:05:30: a clock-aligned 5-minute
    bin boundary at 14:05:00 splits them 3/2."""
    from datetime import datetime, timezone
    from detection.engine import LogEvent
    t0 = datetime(2026, 12, 3, 14, 3, 30, tzinfo=timezone.utc)
    ev = [LogEvent(t0 + timedelta(seconds=30 * i), "Failed", "root", "192.0.2.99") for i in range(5)]
    return {"rolling_fires": any(a.rule == "ssh_brute_force" for a in run_rules(ev, rules=TIER1 + TIER2)),
            "fixed_bin_fires": ("ssh_brute_force", "192.0.2.99") in fixed_bin_alerts(ev)}


if __name__ == "__main__":
    res = {"datasets": [compare(Path(p)) for p in sys.argv[1:]], "straddle_demo": straddle_demo()}
    print(json.dumps(res, indent=2))
    Path("results").mkdir(exist_ok=True)
    Path("results/fixed_bin_check.json").write_text(json.dumps(res, indent=2))


def shift_sweep(dataset: Path) -> dict:
    """Shift the whole log by 0..59 minutes (attacks no longer start on round
    clock times) and count, per campaign, how many offsets fixed bins miss a
    detection that rolling windows make."""
    from dataclasses import replace
    gt = json.loads((dataset / "ground_truth.json").read_text())
    base = parse(dataset / "auth.log")
    ip2c = {ip: n for n, c in gt["campaigns"].items() for ip in c["src_ips"]}
    misses, camp_miss = defaultdict(int), defaultdict(int)
    for m in range(60):
        ev = [replace(e, ts=e.ts + timedelta(minutes=m)) for e in base]
        rolling = {(a.rule, a.src_ip) for a in run_rules(ev, rules=TIER1 + TIER2)}
        fixed = fixed_bin_alerts(ev)
        for rule, ip in rolling - fixed:
            misses[f"{rule} [{ip2c[ip]}]"] += 1
        for camp in {ip2c[ip] for _, ip in rolling} - {ip2c[ip] for _, ip in fixed}:
            camp_miss[camp] += 1
    return {"dataset": str(dataset), "offsets_tested": 60,
            "fixed_bin_misses_by_rule_campaign": dict(sorted(misses.items())),
            "campaigns_fully_missed_by_fixed_bins": dict(sorted(camp_miss.items()))}


if __name__ == "__main__" and len(sys.argv) > 1:
    sweep = [shift_sweep(Path(p)) for p in sys.argv[1:]]
    print(json.dumps(sweep, indent=2))
    res["shift_sweep"] = sweep
    Path("results/fixed_bin_check.json").write_text(json.dumps(res, indent=2))
