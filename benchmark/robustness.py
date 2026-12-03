#!/usr/bin/env python3
"""One seed is an anecdote. Regenerate the v3 dataset with N different seeds
(timings, account choices, botnet usernames, typo counts all change) and report
the distribution of outcomes, plus threshold trade-off sweeps.

What this does and does not show: it tests robustness to *variation inside the
scenario designs*. It does not test attack designs the generator doesn't have.

Usage: python3 benchmark/robustness.py --seeds 200
Writes results/robustness.json and results/threshold_sweep.json
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import random
import statistics
import sys
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import ALL_RULES, RuleConfig, parse_line, run_rules  # noqa: E402
from benchmark.response_sim import Fail2ban, ProjectPolicy, simulate  # noqa: E402
from validate_rules import score  # noqa: E402

spec = importlib.util.spec_from_file_location("gen", ROOT / "generator" / "generate_auth_log.py")
gen = importlib.util.module_from_spec(spec)
sys.modules["gen"] = gen
spec.loader.exec_module(gen)


def dataset(seed: int, profile: str = "v3"):
    evs = gen.build(profile, seed)
    rng = random.Random(seed + 1)
    events = [parse_line(e.line(rng)) for e in evs]
    gt = gen.ground_truth(evs, profile, seed)
    known = {u: frozenset(v) for u, v in gen.known_sources().items()}
    return events, gt, known


def tuned(known) -> RuleConfig:
    return RuleConfig(spray_allowlist=frozenset({"10.8.0.1"}), page_internal_sources=False, known_sources=known)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))] if xs else None


def robustness(seeds: int) -> dict:
    outcome = defaultdict(Counter)
    latency = defaultdict(list)
    totals = Counter()
    sims = defaultdict(lambda: defaultdict(list))
    for s in range(1, seeds + 1):
        events, gt, known = dataset(s)
        res = score(Path("."), ALL_RULES, tuned(known), events=events, gt=gt)
        for name, r in res["campaigns"].items():
            outcome[name][r["outcome"]] += 1
            if r.get("latency_s") is not None and r["kind"] == "attack":
                latency[name].append(r["latency_s"])
        totals.update({k: res["summary"][k] for k in ("TP", "FP", "FN")})
        ip2kind = {ip: c["kind"] for c in gt["campaigns"].values() for ip in c["src_ips"]}
        for pname, pol in (("fail2ban_default", Fail2ban(5, 600, 600)),
                           ("fail2ban_strict", Fail2ban(3, 3600, 86400)),
                           ("this_project", ProjectPolicy(tuned(known))),
                           ("this_project+strike3", ProjectPolicy(tuned(known), strike=(3, 3600, 3600)))):
            r = simulate(events, ip2kind, pol)
            for k in ("attack_attempts_blocked_pct", "compromises", "legit_logins_denied"):
                sims[pname][k].append(r[k])
    return {
        "seeds": seeds,
        "campaign_outcomes": {k: dict(v) for k, v in outcome.items()},
        "latency_s": {k: {"p50": pct(v, 50), "p90": pct(v, 90), "max": max(v), "n": len(v)}
                      for k, v in latency.items()},
        "totals_per_seed_mean": {k: round(v / seeds, 2) for k, v in totals.items()},
        "response": {p: {k: {"mean": round(statistics.mean(v), 2), "min": min(v), "max": max(v)}
                         for k, v in d.items()} for p, d in sims.items()},
    }


def sweep(seeds: int) -> dict:
    """Raw rule behaviour (no context/tuning) as one threshold moves."""
    out = {}
    plans = {
        "ssh_brute_force.bf_count": ("ssh_brute_force", "bf_count", [2, 3, 4, 5, 6, 8, 10], "bruteforce"),
        "distributed_spray.dist_spray_users": ("distributed_spray", "dist_spray_users",
                                               [4, 6, 8, 10, 12, 15, 20], "proxy_spray_compromise"),
        "distributed_spray.no_grace.dist_spray_users": ("distributed_spray", "dist_spray_users",
                                                        [4, 6, 8, 10, 12, 15, 20], "proxy_spray_compromise"),
    }
    data = [dataset(s) for s in range(1, seeds + 1)]
    for label, (rule, param, values, target) in plans.items():
        rows = []
        for v in values:
            cfg = replace(RuleConfig(), **{param: v})
            if "no_grace" in label:
                cfg = replace(cfg, dist_spray_grace_s=0)
            fp_seeds, tp, lat, fp_by = 0, 0, [], Counter()
            for events, gt, _ in data:
                res = score(Path("."), (rule,), cfg, events=events, gt=gt)
                c = res["campaigns"]
                fps = [n for n, r in c.items() if r["outcome"] == "FP"]
                fp_seeds += bool(fps)
                fp_by.update(fps)
                if c[target]["outcome"] == "TP":
                    tp += 1
                    lat.append(c[target]["latency_s"])
            rows.append({"threshold": v, "detect_rate": round(tp / seeds, 3),
                         "seeds_with_benign_fp": round(fp_seeds / seeds, 3),
                         "latency_p50_s": pct(lat, 50),
                         "fp_campaigns": {k: round(n / seeds, 2) for k, n in sorted(fp_by.items())}})
        out[label] = rows
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=200)
    ap.add_argument("--sweep-seeds", type=int, default=50)
    a = ap.parse_args()
    (ROOT / "results").mkdir(exist_ok=True)
    rob = robustness(a.seeds)
    (ROOT / "results" / "robustness.json").write_text(json.dumps(rob, indent=2))
    print(json.dumps(rob, indent=2))
    sw = sweep(a.sweep_seeds)
    (ROOT / "results" / "threshold_sweep.json").write_text(json.dumps(sw, indent=2))
    print(json.dumps(sw, indent=2))
