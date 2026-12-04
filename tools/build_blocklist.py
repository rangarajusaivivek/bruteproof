#!/usr/bin/env python3
"""Grow the attacker-username list from your own failed-login logs
(the "collector" half of Dictionary-Based Blocking).

A name is proposed when:
  * sshd marked it "invalid user" (it does not exist locally -- so a real
    account can never be added),
  * it came from a source that never logged in successfully, and
  * at least --min-sources distinct sources tried it (one noisy source can't
    poison the list on its own).

  python3 tools/build_blocklist.py /var/log/auth.log* --min-sources 2 > new_names.txt
  python3 tools/build_blocklist.py logs/*.log --merge      # print the merged list

--holdout FRAC evaluates honestly instead: learn from the first part of the
time range, measure coverage on the rest, for the shipped list vs shipped+learned.
"""
from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import load_blocklist  # noqa: E402
from detection.parsers import UNKNOWN_USER, parse_any  # noqa: E402


def candidates(events, min_sources: int) -> set[str]:
    legit = {e.src_ip for e in events if e.result == "Accepted"}
    srcs = defaultdict(set)
    for e in events:
        if e.result == "Failed" and e.invalid and e.user != UNKNOWN_USER and e.src_ip not in legit:
            name = e.user.strip().lower()
            if name:
                srcs[name].add(e.src_ip)
    return {n for n, s in srcs.items() if len(s) >= min_sources}


def coverage(events, names: set[str]) -> tuple[float, int, int]:
    legit = {e.src_ip for e in events if e.result == "Accepted"}
    inv = [e for e in events if e.result == "Failed" and e.invalid and e.user != UNKNOWN_USER
           and e.src_ip not in legit]
    attackers = {e.src_ip for e in events if e.result == "Failed" and e.src_ip not in legit}
    hit = [e for e in inv if e.user.strip().lower() in names]
    return (100 * len(hit) / len(inv) if inv else 0.0), len({e.src_ip for e in hit}), len(attackers)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--year", type=int)
    ap.add_argument("--min-sources", type=int, default=2)
    ap.add_argument("--merge", action="store_true")
    ap.add_argument("--holdout", type=float, help="fraction of the time range used for learning")
    a = ap.parse_args()
    events = sorted((e for p in a.logs for e in parse_any(p, year=a.year)), key=lambda e: e.ts)
    shipped = load_blocklist()

    if a.holdout:
        cut = events[0].ts + (events[-1].ts - events[0].ts) * a.holdout
        learn, test = [e for e in events if e.ts < cut], [e for e in events if e.ts >= cut]
        learned = candidates(learn, a.min_sources) - shipped
        for label, names in (("shipped list", shipped), ("shipped + learned", shipped | learned)):
            pct, srcs, total = coverage(test, names)
            print(f"{label:18} covers {pct:5.1f}% of held-out invalid-user attempts; "
                  f"{srcs}/{total} held-out attacker sources tried a listed name")
        print(f"learned from first {a.holdout:.0%} of the time range ({len(learn)} events): {sorted(learned)}")
        return

    new = candidates(events, a.min_sources) - shipped
    for n in sorted(shipped | new if a.merge else new):
        print(n)


if __name__ == "__main__":
    main()
