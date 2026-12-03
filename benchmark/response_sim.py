#!/usr/bin/env python3
"""What would each defence actually have stopped?

Replays a dataset in time order. When a policy decides to block, later events
it covers never reach sshd (and are not seen by the detector either). Counts
attack attempts blocked, compromises prevented, and legitimate logins denied.

Policies
  none               nothing blocks
  fail2ban_default   per source IP: >=5 failures in 10 min -> ban 10 min
                     (the sshd jail defaults: maxretry=5, findtime=10m, bantime=10m)
  fail2ban_strict    per source IP: >=3 failures in 60 min -> ban 24 h
  this_project+strike3  as this_project, plus: an EXTERNAL source with >=3 failures in
                     60 min is banned 1 h, unless it is in the targeted user's known
                     history (internal sources are never struck)
  this_project       the 8 detections with context, mapped to responses:
                       per-source rules (non-low severity) -> ban that IP 24 h
                       distributed_account_attack          -> shield that account 1 h:
                                                              external password attempts from
                                                              sources not in its history are dropped
                       distributed_spray                   -> shield the host 1 h (same, all accounts)

Limits, stated: attackers here are not adaptive (they don't change behaviour when
blocked), and a "shield" assumes a control that can drop password auth per source
(e.g. sshd Match blocks or a firewall set fed by the detector).

Usage: python3 benchmark/response_sim.py data/v3
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import ALL_RULES, Detector, is_external, parse  # noqa: E402
from validate_rules import tuned_config  # noqa: E402

PER_SOURCE = {"ssh_brute_force", "password_spraying", "long_window_brute_force", "attacker_username",
              "success_after_failures", "account_success_after_distributed_failures"}


class Fail2ban:
    def __init__(self, maxretry, findtime_s, bantime_s):
        self.maxretry, self.findtime, self.bantime = maxretry, findtime_s, bantime_s
        self.fails = defaultdict(deque)
        self.banned_until = {}

    def blocked(self, e):
        u = self.banned_until.get(e.src_ip)
        return u is not None and e.ts < u

    def observe(self, e):
        if e.result != "Failed":
            return
        q = self.fails[e.src_ip]
        q.append(e.ts)
        while (e.ts - q[0]).total_seconds() > self.findtime:
            q.popleft()
        if len(q) >= self.maxretry:
            self.banned_until[e.src_ip] = e.ts + timedelta(seconds=self.bantime)
            q.clear()


class ProjectPolicy:
    def __init__(self, cfg, strike: tuple | None = None):
        """strike=(failures, window_s, ban_s): optional external-only strike rule --
        ban an external source after N failures in the window, unless the source is
        in the targeted user's known history. Internal sources are never struck."""
        self.cfg, self.strike = cfg, strike
        self._strikes = defaultdict(deque)
        self.det = Detector(cfg, ALL_RULES)
        self.ip_ban, self.acct_shield = {}, {}
        self.host_shield = None

    def _known(self, e):
        return e.src_ip in self.cfg.known_sources.get(e.user, ())

    def blocked(self, e):
        if (u := self.ip_ban.get(e.src_ip)) and e.ts < u:
            return True
        if is_external(e.src_ip) and not self._known(e):
            if (u := self.acct_shield.get(e.user)) and e.ts < u:
                return True
            if self.host_shield and e.ts < self.host_shield:
                return True
        return False

    def observe(self, e):
        if self.strike and e.result == "Failed" and is_external(e.src_ip) and not self._known(e):
            n, window, ban = self.strike
            q = self._strikes[e.src_ip]
            q.append(e.ts)
            while (e.ts - q[0]).total_seconds() > window:
                q.popleft()
            if len(q) >= n:
                self.ip_ban[e.src_ip] = max(self.ip_ban.get(e.src_ip, e.ts), e.ts + timedelta(seconds=ban))
        for a in self.det.feed(e):
            if a.severity == "low":
                continue
            if a.rule in PER_SOURCE:
                self.ip_ban[a.key[0]] = a.first_ts + timedelta(hours=24)
            elif a.rule == "distributed_account_attack":
                self.acct_shield[a.key[1]] = a.first_ts + timedelta(hours=1)
            elif a.rule == "distributed_spray":
                self.host_shield = a.first_ts + timedelta(hours=1)


class NoPolicy:
    def blocked(self, e): return False
    def observe(self, e): pass


def simulate(events, ip2kind, policy) -> dict:
    m = defaultdict(int)
    for e in events:
        kind = ip2kind.get(e.src_ip, "benign")
        tag = f"{kind}_{'login' if e.result == 'Accepted' else 'fail'}"
        m[f"{tag}_total"] += 1
        if policy.blocked(e):
            m[f"{tag}_blocked"] += 1
        else:
            policy.observe(e)
    return {
        "attack_attempts_blocked_pct": round(100 * m["attack_fail_blocked"] / max(m["attack_fail_total"], 1), 1),
        "attack_attempts_reaching_sshd": m["attack_fail_total"] - m["attack_fail_blocked"],
        "compromises": m["attack_login_total"] - m["attack_login_blocked"],
        "compromises_possible": m["attack_login_total"],
        "legit_logins_denied": m["benign_login_blocked"],
        "legit_logins_total": m["benign_login_total"],
    }


def run(dataset: Path) -> dict:
    gt = json.loads((dataset / "ground_truth.json").read_text())
    ip2kind = {ip: c["kind"] for c in gt["campaigns"].values() for ip in c["src_ips"]}
    events = parse(dataset / "auth.log")
    policies = {
        "none": NoPolicy(),
        "fail2ban_default": Fail2ban(5, 600, 600),
        "fail2ban_strict": Fail2ban(3, 3600, 86400),
        "this_project": ProjectPolicy(tuned_config(dataset)),
        "this_project+strike3": ProjectPolicy(tuned_config(dataset), strike=(3, 3600, 3600)),
    }
    return {name: simulate(events, ip2kind, p) for name, p in policies.items()}


if __name__ == "__main__":
    out = {}
    for d in sys.argv[1:]:
        res = run(Path(d))
        out[d] = res
        print(f"\n{d}")
        print(f"  {'policy':18} {'attack attempts blocked':>24} {'compromises':>12} {'legit logins denied':>20}")
        for name, r in res.items():
            print(f"  {name:18} {r['attack_attempts_blocked_pct']:>23}% {r['compromises']:>6} of {r['compromises_possible']:<4}"
                  f" {r['legit_logins_denied']:>8} of {r['legit_logins_total']}")
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "response_sim.json").write_text(json.dumps(out, indent=2))
