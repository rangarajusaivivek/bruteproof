#!/usr/bin/env python3
"""Score the detection rules against a generated log and its ground truth.

Usage:
  python3 validate_rules.py data/v1 --rules tier1          # the original report's two rules
  python3 validate_rules.py data/v2 --rules tier12 --tuned # v2 rule set
  python3 validate_rules.py data/v3 --tuned                # all rules, with context/tuning

Rule sets: tier1 (2 rules), tier12 (4 rules, = v2), all (8 rules, = v3).
--tuned applies configuration inputs (never fitted to the data): the VPN egress
allowlist, internal sources -> low-severity tickets, and known_sources.json
(each user's previously seen source IPs) when the dataset ships one.

An alert counts toward the campaign that contributed the plurality of its source
IPs. Low-severity alerts are tickets, not detections, and don't score.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from detection.engine import ALL_RULES, TIER1, TIER2, RuleConfig, max_window_counts, parse, run_rules  # noqa: E402

RULESETS = {"tier1": TIER1, "tier12": TIER1 + TIER2, "all": ALL_RULES}
RULE_LABEL = {"tier1": "v1 rule set (2 rules)", "tier12": "v2 rule set (4 rules)", "all": "v3 rule set (all 8 rules)"}
PAGING = {"medium", "high", "critical"}


def tuned_config(dataset: Path, base: RuleConfig = RuleConfig()) -> RuleConfig:
    known = {}
    ks = dataset / "known_sources.json"
    if ks.exists():
        known = {u: frozenset(ips) for u, ips in json.loads(ks.read_text()).items()}
    return replace(base, spray_allowlist=frozenset({"10.8.0.1"}),  # VPN egress, from the network inventory
                   page_internal_sources=False, known_sources=known)


def fmt_delta(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m}m{s:02d}s" if m else f"{s}s"


def attribute(alert, ip2c: dict) -> str:
    votes = Counter(ip2c.get(ip, "?") for ip in alert.ips)
    return votes.most_common(1)[0][0] if votes else "?"


def score(dataset: Path, rules: tuple, cfg: RuleConfig, events=None, gt=None) -> dict:
    gt = gt or json.loads((dataset / "ground_truth.json").read_text())
    events = events if events is not None else parse(dataset / "auth.log")
    alerts = run_rules(events, cfg, rules)
    ip2c = {ip: name for name, c in gt["campaigns"].items() for ip in c["src_ips"]}
    owner = {id(a): attribute(a, ip2c) for a in alerts}
    paging = [a for a in alerts if a.severity in PAGING]

    campaigns = {}
    for name, c in gt["campaigns"].items():
        ips = set(c["src_ips"])
        mine = [a for a in paging if owner[id(a)] == name]
        camp_events = [e for e in events if e.src_ip in ips]
        row = {"kind": c["kind"], "events": len(camp_events), "src_ips": len(ips),
               "rules_fired": sorted({a.rule for a in mine})}
        if mine and camp_events:
            first = min(a.first_ts for a in mine)
            covered = sum(e.ts >= first for e in camp_events)
            lat = (first - camp_events[0].ts).total_seconds()
            row.update(first_alert=first.isoformat(), latency_s=lat, latency=fmt_delta(lat),
                       events_covered=covered, events_before_alert=len(camp_events) - covered)
        else:
            row.update(first_alert=None, events_covered=0, events_before_alert=len(camp_events))
        row["outcome"] = ("TP" if mine else "FN") if c["kind"] == "attack" else ("FP" if mine else "TN")
        campaigns[name] = row

    attack_events = sum(r["events"] for r in campaigns.values() if r["kind"] == "attack")
    covered = sum(r["events_covered"] for r in campaigns.values() if r["kind"] == "attack")
    benign_ips = {ip for c in gt["campaigns"].values() if c["kind"] == "benign" for ip in c["src_ips"]}
    outcomes = [r["outcome"] for r in campaigns.values()]
    return {
        "dataset": str(dataset), "profile": gt["profile"], "seed": gt["seed"],
        "total_events": len(events), "rules": list(rules),
        "tuning": {"spray_allowlist": sorted(cfg.spray_allowlist),
                   "page_internal_sources": cfg.page_internal_sources,
                   "known_sources_users": len(cfg.known_sources)},
        "summary": {"TP": outcomes.count("TP"), "FP": outcomes.count("FP"),
                    "FN": outcomes.count("FN"), "TN": outcomes.count("TN"),
                    "attack_events": attack_events, "attack_events_covered": covered},
        "campaigns": campaigns,
        "alerts": [{"rule": a.rule, "key": list(a.key), "first_alert": a.first_ts.isoformat(),
                    "hits": a.hits, "severity": a.severity, "campaign": owner[id(a)],
                    "contributing_ips": len(a.ips),
                    "benign_ips_in_alert": len([i for i in a.ips if i in benign_ips]),
                    "detail": a.detail} for a in alerts],
        "low_severity_tickets": len(alerts) - len(paging),
        "benign_margins": max_window_counts(events, benign_ips, cfg),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", type=Path)
    ap.add_argument("--rules", choices=list(RULESETS), default="all")
    ap.add_argument("--tuned", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    rules = RULESETS[a.rules]
    cfg = tuned_config(a.dataset) if a.tuned else RuleConfig()
    res = score(a.dataset, rules, cfg)
    # The rule set is ALWAYS in the filename: an unsuffixed "validation_results.json" once held
    # the 8-rule run, so a reader opening it saw v1's missed slow attack as "caught".
    suffix = f"_{a.rules}" + ("_tuned" if a.tuned else "")
    out = a.dataset / f"validation_results{suffix}.json"
    s = res["summary"]
    missed = [n for n, r in res["campaigns"].items() if r["outcome"] == "FN"]
    fps = [n for n, r in res["campaigns"].items() if r["outcome"] == "FP"]
    res = {"headline": f"{RULE_LABEL[a.rules]}{' with context/tuning' if a.tuned else ''}: "
                       f"{s['TP']} attacks caught, {s['FN']} missed{' (' + ', '.join(missed) + ')' if missed else ''}, "
                       f"{s['FP']} false positive(s){' (' + ', '.join(fps) + ')' if fps else ''}", **res}
    out.write_text(json.dumps(res, indent=2))

    print(f"\n== {res['profile']} | rules={a.rules} | tuned={a.tuned} | {res['total_events']} events ==")
    print(f"Campaigns: TP {s['TP']}  FP {s['FP']}  FN {s['FN']}  TN {s['TN']}   "
          f"attack events covered {s['attack_events_covered']}/{s['attack_events']}")
    if a.quiet:
        return
    for name, r in res["campaigns"].items():
        print(f"  {r['outcome']:2}  {name:24} ips={r['src_ips']:3} events={r['events']:3} covered={r['events_covered']:3}"
              f"  latency={r.get('latency', '-'):8} rules={','.join(r['rules_fired']) or '-'}")
    print("Alerts:")
    for al in res["alerts"]:
        print(f"  {al['first_alert'][11:19]}  {al['severity']:8} {al['rule']:42} {'/'.join(al['key']):26} "
              f"hits={al['hits']:3} ips={al['contributing_ips']:2} [{al['campaign']}]")
    print("Benign margins:", res["benign_margins"])
    print(f"-> {out}")


if __name__ == "__main__":
    main()
