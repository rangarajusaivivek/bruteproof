#!/usr/bin/env python3
"""Score the rules on REAL auth logs (no designed scenarios, no ground truth).

Labelling (stated, conservative): a source that never logs in successfully is
treated as an attacker; a source that does log in is treated as legitimate.
On an internet-facing lab server this is close to true, but it is an
assumption, not ground truth.

Per log, reports for every defence:
  * attacker sources detected / blocked, attempts blocked, time to detect
  * legitimate logins denied
  * how attempts are distributed per source (the per-IP-threshold blind spot)
  * dictionary rule coverage of the usernames real attackers tried

Usage: python3 benchmark/real_data.py data/real/loghub_openssh_2k.log:2015 data/real/loghub_linux_2k.log:2005
       python3 benchmark/real_data.py data/honeypot/20261210/all.json::honeypot   (every source = attacker)
Arguments are path[:year[:honeypot]]; the year is only needed for classic syslog lines.
Writes results/real_data.json
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from benchmark.response_sim import Fail2ban, NoPolicy, ProjectPolicy, simulate  # noqa: E402
from detection.engine import ALL_RULES, TIER1, TIER2, RuleConfig, load_blocklist, run_rules  # noqa: E402
from detection.parsers import UNKNOWN_USER, parse_any  # noqa: E402

CFG = RuleConfig(page_internal_sources=False)   # no allowlist, no history: nothing is known about these hosts


def evaluate(path: Path, year: int | None, honeypot: bool = False) -> dict:
    events = parse_any(path, year=year)
    # On a honeypot nobody is legitimate, logins included.
    legit = set() if honeypot else {e.src_ip for e in events if e.result == "Accepted"}
    fails = [e for e in events if e.result == "Failed"]
    attackers = {e.src_ip for e in fails} - legit
    ip2kind = {ip: "attack" for ip in attackers} | {ip: "benign" for ip in legit}
    first_seen = {}
    for e in fails:
        first_seen.setdefault(e.src_ip, e.ts)
    per_src = Counter(e.src_ip for e in fails if e.src_ip in attackers)
    if not per_src:
        raise SystemExit(f"{path}: no failed logins from attacker sources")

    out = {"file": path.name, "mode": "honeypot" if honeypot else "server", "events": len(events),
           "failures": len(fails),
           "span": [events[0].ts.isoformat(), events[-1].ts.isoformat()],
           "attacker_sources": len(attackers), "legit_sources": len(legit),   # counts only: no real IPs in results
           "legit_sources_with_failures": len(legit & {e.src_ip for e in fails}),
           "attempts_per_attacker_source": {
               "median": statistics.median(per_src.values()), "max": max(per_src.values()),
               "sources_under_5_attempts": sum(v < 5 for v in per_src.values()),
               "share_of_attempts_from_top_source": round(max(per_src.values()) / sum(per_src.values()), 3)}}

    # --- detection: which attacker sources does each rule set flag, and how fast?
    det = {}
    for name, rules in (("v1 (2 rules)", TIER1), ("v2 (4 rules)", TIER1 + TIER2), ("v3 (8 rules)", ALL_RULES)):
        alerts = [a for a in run_rules(events, CFG, rules) if a.severity != "low"]
        flagged = {}
        for a in alerts:
            for ip in a.ips:
                if ip in attackers:
                    flagged[ip] = min(flagged.get(ip, a.first_ts), a.first_ts)
        lat = [(flagged[ip] - first_seen[ip]).total_seconds() for ip in flagged]
        det[name] = {
            "attacker_sources_flagged": len(flagged),
            "attacker_attempts_from_flagged_sources_pct": round(
                100 * sum(per_src[ip] for ip in flagged) / sum(per_src.values()), 1),
            "median_seconds_to_flag_source": statistics.median(lat) if lat else None,
            "legit_sources_flagged": len({ip for a in alerts for ip in a.ips} & legit),
            "alerts_by_rule": dict(Counter(a.rule for a in alerts)),
        }
    out["detection"] = det

    # --- response: what would each defence have blocked?
    out["response"] = {name: simulate(events, ip2kind, pol) for name, pol in (
        ("fail2ban_default", Fail2ban(5, 600, 600)),
        ("fail2ban_strict", Fail2ban(3, 3600, 86400)),
        ("this_project", ProjectPolicy(CFG)),
        ("this_project+strike3", ProjectPolicy(CFG, strike=(3, 3600, 3600))))}

    # --- dictionary rule: how well does the shipped list cover real attackers' invalid usernames?
    ubl = load_blocklist()
    inv = [e for e in fails if e.invalid and e.src_ip in attackers]
    named = [e for e in inv if e.user != UNKNOWN_USER]
    hit = [e for e in named if e.user.strip().lower() in ubl]
    srcs_hit = {e.src_ip for e in hit}
    out["dictionary_rule"] = {
        "invalid_user_attempts": len(inv),
        "with_username_logged": len(named),
        "on_shipped_list_pct": round(100 * len(hit) / len(named), 1) if named else None,
        "attacker_sources_that_tried_a_listed_name": len(srcs_hit),
        "top_unlisted_names": Counter(e.user for e in named if e.user.strip().lower() not in ubl).most_common(10),
    }
    return out


def main():
    results = []
    for arg in sys.argv[1:]:
        path, year, mode = (arg.split(":") + ["", ""])[:3]
        r = evaluate(Path(path), int(year) if year else None, honeypot=(mode == "honeypot"))
        results.append(r)
        a = r["attempts_per_attacker_source"]
        print(f"\n== {r['file']}: {r['failures']} failures, {r['attacker_sources']} attacker sources, "
              f"legit {r['legit_sources']} | {r['span'][0][:10]} .. {r['span'][1][:10]}")
        print(f"   per-source attempts: median {a['median']}, max {a['max']} "
              f"({a['share_of_attempts_from_top_source']:.0%} of all), {a['sources_under_5_attempts']} sources under 5")
        for name, d in r["detection"].items():
            print(f"   {name:13} flags {d['attacker_sources_flagged']:2}/{r['attacker_sources']} sources "
                  f"({d['attacker_attempts_from_flagged_sources_pct']}% of attempts), median {d['median_seconds_to_flag_source']}s to flag, "
                  f"legit flagged {d['legit_sources_flagged']}  {d['alerts_by_rule']}")
        for name, s in r["response"].items():
            print(f"   {name:22} blocks {s['attack_attempts_blocked_pct']:5}% of attack attempts, "
                  f"legit logins denied {s['legit_logins_denied']}/{s['legit_logins_total']}")
        print("   dictionary:", r["dictionary_rule"])
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "real_data.json").write_text(json.dumps(results, indent=2, default=str))


if __name__ == "__main__":
    main()
