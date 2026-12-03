#!/usr/bin/env python3
"""Score the detection rules against a generated log and its ground truth.

Usage:
  python3 validate_rules.py data/v1                       # tier 1 + tier 2, untuned
  python3 validate_rules.py data/v2 --tuned               # with the tuning inputs applied
  python3 validate_rules.py data/v1 --rules tier1         # only the original two rules

Writes <dataset>/validation_results[ _tier1 | _tuned].json and prints a summary.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from detection.engine import RuleConfig, max_window_counts, parse, run_rules  # noqa: E402

TIER1 = ("ssh_brute_force", "password_spraying")
ALL = TIER1 + ("long_window_brute_force", "success_after_failures")
PAGING = {"high", "critical", "medium"}

TUNING = RuleConfig(
    spray_allowlist=frozenset({"10.8.0.1"}),  # known VPN egress -- from the network inventory
    page_internal_sources=False,              # internal sources -> low-severity ticket, not a page
)


def fmt_delta(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m}m{s:02d}s" if m else f"{s}s"


def score(dataset: Path, rules: tuple, cfg: RuleConfig) -> dict:
    gt = json.loads((dataset / "ground_truth.json").read_text())
    events = parse(dataset / "auth.log")
    alerts = run_rules(events, cfg, rules)
    ip_to_campaign = {ip: name for name, c in gt["campaigns"].items() for ip in c["src_ips"]}

    paging = [a for a in alerts if a.severity in PAGING]
    tickets = [a for a in alerts if a.severity not in PAGING]

    campaigns = {}
    for name, c in gt["campaigns"].items():
        ips = set(c["src_ips"])
        mine = [a for a in paging if a.src_ip in ips]
        camp_events = [e for e in events if e.src_ip in ips]
        start = camp_events[0].ts
        row = {"kind": c["kind"], "events": len(camp_events),
               "rules_fired": sorted({a.rule for a in mine})}
        if mine:
            first = min(a.first_ts for a in mine)
            covered = sum(e.ts >= first for e in camp_events)
            row.update(first_alert=first.isoformat(), latency_s=(first - start).total_seconds(),
                       latency=fmt_delta((first - start).total_seconds()),
                       events_covered=covered, events_before_alert=len(camp_events) - covered)
        else:
            row.update(first_alert=None, events_covered=0, events_before_alert=len(camp_events))
        if c["kind"] == "attack":
            row["outcome"] = "TP" if mine else "FN"
        else:
            row["outcome"] = "FP" if mine else "TN"
        campaigns[name] = row

    attack_events = sum(r["events"] for r in campaigns.values() if r["kind"] == "attack")
    covered = sum(r["events_covered"] for r in campaigns.values() if r["kind"] == "attack")
    benign_ips = {ip for n, c in gt["campaigns"].items() if c["kind"] == "benign" for ip in c["src_ips"]}
    outcomes = [r["outcome"] for r in campaigns.values()]

    return {
        "dataset": str(dataset), "profile": gt["profile"], "seed": gt["seed"],
        "total_events": len(events), "rules": list(rules),
        "tuning": {"spray_allowlist": sorted(cfg.spray_allowlist),
                   "page_internal_sources": cfg.page_internal_sources},
        "summary": {"TP": outcomes.count("TP"), "FP": outcomes.count("FP"),
                    "FN": outcomes.count("FN"), "TN": outcomes.count("TN"),
                    "attack_events": attack_events, "attack_events_covered": covered},
        "campaigns": campaigns,
        "alerts": [{"rule": a.rule, "key": list(a.key), "first_alert": a.first_ts.isoformat(),
                    "hits": a.hits, "severity": a.severity,
                    "campaign": ip_to_campaign.get(a.src_ip, "?"), "detail": a.detail}
                   for a in alerts],
        "low_severity_tickets": len(tickets),
        "benign_margins": max_window_counts(events, benign_ips, cfg),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", type=Path)
    ap.add_argument("--rules", choices=["tier1", "all"], default="all")
    ap.add_argument("--tuned", action="store_true")
    a = ap.parse_args()
    rules = TIER1 if a.rules == "tier1" else ALL
    cfg = TUNING if a.tuned else RuleConfig()
    res = score(a.dataset, rules, cfg)
    suffix = ("_tier1" if a.rules == "tier1" else "") + ("_tuned" if a.tuned else "")
    out = a.dataset / f"validation_results{suffix}.json"
    out.write_text(json.dumps(res, indent=2))

    s = res["summary"]
    print(f"\n== {res['profile']} | rules={a.rules} | tuned={a.tuned} | {res['total_events']} events ==")
    print(f"Campaigns: TP {s['TP']}  FP {s['FP']}  FN {s['FN']}  TN {s['TN']}   "
          f"attack events covered {s['attack_events_covered']}/{s['attack_events']}")
    for name, r in res["campaigns"].items():
        lat = r.get("latency", "-")
        print(f"  {r['outcome']:2}  {name:18} events={r['events']:3}  covered={r['events_covered']:3}  "
              f"latency={lat:8}  rules={','.join(r['rules_fired']) or '-'}")
    print("Alerts:")
    for al in res["alerts"]:
        print(f"  {al['first_alert'][11:19]}  {al['severity']:8} {al['rule']:24} {'/'.join(al['key']):28} "
              f"hits={al['hits']:3}  [{al['campaign']}]")
    print("Benign margins:", res["benign_margins"])
    print(f"-> {out}")


if __name__ == "__main__":
    main()
