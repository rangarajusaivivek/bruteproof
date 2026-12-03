#!/usr/bin/env python3
"""Ablation on v3: switch off one design choice at a time and re-score, then
show how many incidents the paging alerts collapse into.

Usage: python3 benchmark/ablation.py data/v3   -> results/v3_ablation.json
"""
import json
import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import RuleConfig, parse, run_rules  # noqa: E402
from detection.incidents import correlate  # noqa: E402
from validate_rules import RULESETS, score, tuned_config  # noqa: E402

ds = Path(sys.argv[1] if len(sys.argv) > 1 else "data/v3")
events = parse(ds / "auth.log")
gt = json.loads((ds / "ground_truth.json").read_text())
base = tuned_config(ds)
variants = {
    "v3 full (8 rules + context)": (RULESETS["all"], base),
    "without resolution grace": (RULESETS["all"], replace(base, dist_spray_grace_s=0)),
    "without known_sources history": (RULESETS["all"], replace(base, known_sources={})),
    "without any context/tuning": (RULESETS["all"], RuleConfig()),
    "v2 rule set (4 rules)": (RULESETS["tier12"], base),
    "v1 rule set (2 rules)": (RULESETS["tier1"], base),
}
rows = []
for name, (rules, cfg) in variants.items():
    r = score(ds, rules, cfg, events=events, gt=gt)
    c, s = r["campaigns"], r["summary"]
    row = {"variant": name, **s,
           "paging_alerts": sum(a["severity"] != "low" for a in r["alerts"]),
           "fp_campaigns": [k for k, v in c.items() if v["outcome"] == "FP"],
           "fn_campaigns": [k for k, v in c.items() if v["outcome"] == "FN"]}
    rows.append(row)
    print(f"{name:32} TP {s['TP']} FP {s['FP']} FN {s['FN']}  pages {row['paging_alerts']:2}  "
          f"FP={row['fp_campaigns']} FN={row['fn_campaigns']}")

alerts = run_rules(events, base)
incidents = correlate(alerts)
ip2c = {ip: n for n, c in gt["campaigns"].items() for ip in c["src_ips"]}
inc_rows = []
print(f"\n{sum(a.severity != 'low' for a in alerts)} paging alerts -> {len(incidents)} incidents")
for i in incidents:
    camps = sorted({ip2c.get(ip, '?') for a in i.alerts for ip in a.ips})
    inc_rows.append({"start": i.start.isoformat(), "end": i.end.isoformat(), "severity": i.severity,
                     "alerts": len(i.alerts), "source_ips": i.source_ips, "campaigns": camps, "rules": i.rules})
    print(f"  {i.start:%H:%M}-{i.end:%H:%M} {i.severity:8} alerts={len(i.alerts):2} ips={i.source_ips:2} {camps}")
(ROOT / "results").mkdir(exist_ok=True)
(ROOT / "results" / "v3_ablation.json").write_text(json.dumps({"variants": rows, "incidents": inc_rows}, indent=2))
