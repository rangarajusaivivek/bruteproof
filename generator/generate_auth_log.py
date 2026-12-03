#!/usr/bin/env python3
"""Seeded synthetic sshd auth.log generator with recorded ground truth.

Profiles
--------
v1  The dataset described in the original report: benign noise (46 events)
    plus three attacks -- classic brute-force, password spray, and a
    low-and-slow brute-force kept under the 5-in-5 threshold on purpose.
v3  v2 plus distributed attacks that defeat per-source counting (an
    off-hours botnet and a residential-proxy spray that lands a password),
    plus hard benign traffic (18 remote employees on home IPs, a traveller),
    and a known_sources.json history file.
v2  v1 plus production-style stressors the report predicted would cause
    trouble: a shared VPN/NAT egress IP on a password-expiry morning, an
    automation job retrying a stale credential, a remote employee who
    mistypes from a home IP, and two compromises (a spray that lands a
    password, and a slow guesser that eventually gets in).

All attacker / external IPs are RFC 5737 documentation ranges, internal IPs
are RFC 1918, all usernames are invented. Nothing here touches a real system.

Usage:  python3 generator/generate_auth_log.py --profile v1 --seed 42 --out data/v1
"""
from __future__ import annotations

import argparse
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAY = datetime(2026, 12, 3, tzinfo=timezone.utc)
HOST = "srv-app01"

# Accounts that exist on the target host. Anything else is logged by sshd as
# "invalid user".
EXISTING = {
    "alice", "bob", "carol", "dave", "erin", "frank", "grace", "henry",
    "root", "backup", "deploy", "monitor", "oracle", "postgres", "mysql",
    "ubuntu", "svc_report", "sales", "support",
}
USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "henry"]
USER_IP = {u: f"10.0.1.{11 + i}" for i, u in enumerate(USERS)}

SPRAY_TARGETS = USERS + [
    "admin", "test", "guest", "postgres", "mysql", "ubuntu", "ec2-user",
    "support", "sales", "jenkins", "gitlab", "operator", "root", "www-data",
    "git", "ftp",
]  # 24 accounts


@dataclass(order=True)
class Event:
    ts: datetime
    result: str = field(compare=False)  # "Failed" | "Accepted"
    user: str = field(compare=False)
    src_ip: str = field(compare=False)
    campaign: str = field(compare=False)  # ground-truth label, never written to the log

    def line(self, rng: random.Random) -> str:
        pid = rng.randint(2000, 65000)
        port = rng.randint(32768, 60999)
        stamp = self.ts.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00")
        if self.result == "Accepted":
            msg = f"Accepted password for {self.user} from {self.src_ip} port {port} ssh2"
        elif self.user in EXISTING:
            msg = f"Failed password for {self.user} from {self.src_ip} port {port} ssh2"
        else:
            msg = f"Failed password for invalid user {self.user} from {self.src_ip} port {port} ssh2"
        return f"{stamp} {HOST} sshd[{pid}]: {msg}"

    def windows(self, rng: random.Random) -> str:
        """The same event as a Windows Security record (JSON line), as exported by
        Get-WinEvent. Failed RDP logons under NLA are LogonType 3; successful
        interactive RDP sessions are LogonType 10."""
        failed = self.result == "Failed"
        rec = {
            "TimeCreated": self.ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "EventID": 4625 if failed else 4624,
            "Computer": "WIN-APP01.corp.example",
            "TargetUserName": self.user,
            "TargetDomainName": "CORP",
            "IpAddress": self.src_ip,
            "IpPort": str(rng.randint(32768, 60999)),
            "LogonType": 3 if failed else 10,
            "Status": "0xc000006d" if failed else "0x0",
            "SubStatus": ("0xc000006a" if self.user in EXISTING else "0xc0000064") if failed else "0x0",
            "WorkstationName": "-",
        }
        return json.dumps(rec, separators=(",", ":"))


def at(h: int, m: int, s: int = 0) -> datetime:
    return DAY.replace(hour=h, minute=m, second=s)


# --------------------------------------------------------------------- benign
def benign(rng: random.Random) -> list[Event]:
    ev: list[Event] = []
    logins_per_user = [4, 4, 4, 4, 4, 3, 3, 3]  # 29 successful user logins
    rng.shuffle(logins_per_user)
    # Typo bursts (failures immediately before a success). Max burst = 3, by design:
    # a real user fails 1-3 times, then gets it right or gives up.
    typo_bursts = {"alice": 3, "carol": 2, "erin": 1, "grace": 1}  # 7 failures
    misspelled = {"alice": "alcie", "bob": "bobb"}  # 2 invalid-user failures

    for user, n in zip(USERS, logins_per_user):
        ip = USER_IP[user]
        starts = sorted(rng.sample(range(8 * 3600, 18 * 3600), n))
        for i, sec in enumerate(starts):
            t = DAY + timedelta(seconds=sec)
            if i == 0 and user in typo_bursts:
                for _ in range(typo_bursts[user]):
                    ev.append(Event(t, "Failed", user, ip, "benign"))
                    t += timedelta(seconds=rng.randint(4, 12))
            if i == n - 1 and user in misspelled:  # mistyped username on a later login
                ev.append(Event(t, "Failed", misspelled[user], ip, "benign"))
                t += timedelta(seconds=rng.randint(5, 15))
            ev.append(Event(t, "Accepted", user, ip, "benign"))

    # Service accounts
    t = at(3, 15)
    ev += [Event(t, "Failed", "backup", "10.0.5.10", "benign"),
           Event(t + timedelta(seconds=30), "Failed", "backup", "10.0.5.10", "benign"),
           Event(t + timedelta(seconds=60), "Accepted", "backup", "10.0.5.10", "benign")]
    t = at(11, 40, 5)
    ev += [Event(t, "Failed", "deploy", "10.0.5.11", "benign"),
           Event(t + timedelta(seconds=20), "Accepted", "deploy", "10.0.5.11", "benign")]
    for h in (6, 12, 18):
        ev.append(Event(at(h, 0, 2), "Accepted", "monitor", "10.0.5.12", "benign"))
    return ev


# -------------------------------------------------------------------- attacks
def brute_force(rng: random.Random) -> list[Event]:
    ev, t = [], at(14, 2, 0)
    for _ in range(87):
        ev.append(Event(t, "Failed", "root", "203.0.113.45", "bruteforce"))
        t += timedelta(seconds=rng.randint(6, 10))
    return ev


def password_spray(rng: random.Random, ip="198.51.100.23", start=at(15, 30),
                   n_accounts=24, n_attempts=30, campaign="spray",
                   hit: str | None = None) -> list[Event]:
    """1-2 attempts per account. If `hit` is set, the final attempt against
    that account succeeds (the spray landed a password)."""
    targets = rng.sample(SPRAY_TARGETS, n_accounts)
    if hit and hit not in targets:
        targets[-1] = hit
    order = list(targets)
    repeats = rng.sample([a for a in targets if a != hit], n_attempts - n_accounts)
    for r in repeats:  # second attempt somewhere after the first
        order.insert(rng.randint(order.index(r) + 1, len(order)), r)
    if hit:
        order.remove(hit)
        order.append(hit)
    ev, t = [], start
    for i, acct in enumerate(order):
        result = "Accepted" if (hit and i == len(order) - 1) else "Failed"
        ev.append(Event(t, result, acct, ip, campaign))
        t += timedelta(seconds=rng.randint(25, 35))
    return ev


def slow_brute_force(rng: random.Random) -> list[Event]:
    """4 bursts of 4 failures, ~90 s apart inside a burst, ~7-9 min gaps between
    bursts -- never 5 failures in any 5-minute window."""
    ev, t = [], at(16, 0, 0)
    for b in range(4):
        for i in range(4):
            ev.append(Event(t, "Failed", "oracle", "192.0.2.77", "slow_bruteforce"))
            if i < 3:
                t += timedelta(seconds=rng.randint(85, 95))
        t += timedelta(seconds=rng.randint(420, 540))
    return ev


# ------------------------------------------------------- v2 production stressors
def vpn_password_expiry(rng: random.Random) -> list[Event]:
    """Shared VPN egress 10.8.0.1. Monday-style password-expiry morning: 12
    different users each fail once with their old password, then succeed."""
    ev, t = [], at(9, 0)
    users = [f"emp{n:02d}" for n in range(1, 13)]
    EXISTING.update(users)
    for u in users:
        ev.append(Event(t, "Failed", u, "10.8.0.1", "benign_vpn"))
        ev.append(Event(t + timedelta(seconds=rng.randint(10, 40)), "Accepted", u, "10.8.0.1", "benign_vpn"))
        t += timedelta(seconds=rng.randint(20, 45))
    return ev


def stale_automation(rng: random.Random) -> list[Event]:
    """A reporting job whose password was rotated but whose config was not:
    retries every 60 s for 45 minutes from an internal host."""
    ev, t = [], at(10, 30)
    for _ in range(45):
        ev.append(Event(t, "Failed", "svc_report", "10.0.5.20", "benign_automation"))
        t += timedelta(seconds=60 + rng.randint(-2, 2))
    return ev


def remote_employee(rng: random.Random) -> list[Event]:
    """henry working from home (external IP), 3 typos then a success."""
    ev, t = [], at(19, 20)
    for _ in range(3):
        ev.append(Event(t, "Failed", "henry", "203.0.113.200", "benign_remote"))
        t += timedelta(seconds=rng.randint(5, 12))
    ev.append(Event(t, "Accepted", "henry", "203.0.113.200", "benign_remote"))
    return ev


def slow_then_success(rng: random.Random) -> list[Event]:
    """Patient attacker: 4 failures against deploy, ~12 min apart, then the 5th
    guess works. Far below every count threshold."""
    ev, t = [], at(20, 0)
    for _ in range(4):
        ev.append(Event(t, "Failed", "deploy", "192.0.2.150", "slow_compromise"))
        t += timedelta(seconds=rng.randint(660, 780))
    ev.append(Event(t, "Accepted", "deploy", "192.0.2.150", "slow_compromise"))
    return ev


# ------------------------------------------------ v3 distributed attacks + context
def botnet_root(rng: random.Random) -> list[Event]:
    """Off-hours botnet: 40 sources, 1-3 attempts each, 45 minutes. No source
    ever crosses a per-IP threshold. Mostly root, plus dictionary names."""
    ev = []
    ips = [f"203.0.113.{101 + i}" for i in range(40)]
    names = ["root"] * 6 + ["admin", "ubnt", "test", "user", "support", "oracle"]
    for ip in ips:
        t = at(1, 0) + timedelta(seconds=rng.randint(0, 45 * 60))
        for _ in range(rng.randint(1, 3)):
            ev.append(Event(t, "Failed", rng.choice(names), ip, "botnet_root"))
            t += timedelta(seconds=rng.randint(20, 90))
    return ev


def proxy_spray_compromise(rng: random.Random) -> list[Event]:
    """Residential-proxy password spray: 12 VALID accounts x 3 password rounds,
    every attempt from a different source IP, ~40-60 s apart. The third round
    lands carol's password. No IP ever repeats, no dictionary usernames."""
    accounts = ["emp01", "emp02", "emp03", "emp04", "emp06", "emp07", "emp08",
                "alice", "bob", "carol", "dave", "frank"]
    ips = iter(f"198.51.100.{101 + i}" for i in range(36))
    ev, t = [], at(13, 0)
    for rnd in range(3):
        order = rng.sample(accounts, len(accounts))
        if rnd == 2:
            order.remove("carol")
            order.append("carol")
        for acct in order:
            hit = rnd == 2 and acct == "carol"
            ev.append(Event(t, "Accepted" if hit else "Failed", acct, next(ips), "proxy_spray_compromise"))
            t += timedelta(seconds=rng.randint(40, 60))
    return ev


REMOTE_HOME = {f"emp{n:02d}": f"192.0.2.{9 + n}" for n in range(1, 19)}   # emp01..emp18


def remote_workforce(rng: random.Random) -> list[Event]:
    """Monday start of day: 18 remote employees, each from their own home IP,
    0-2 typos then a successful login. Lots of external failures from many
    sources on many accounts -- exactly what a naive distributed rule flags."""
    EXISTING.update(REMOTE_HOME)
    ev = []
    for user, ip in REMOTE_HOME.items():
        t = at(8, 50) + timedelta(seconds=rng.randint(0, 20 * 60))  # start-of-day cluster
        for _ in range(rng.choice([0, 1, 1, 2])):
            ev.append(Event(t, "Failed", user, ip, "benign_remote_workforce"))
            t += timedelta(seconds=rng.randint(5, 40))
        ev.append(Event(t, "Accepted", user, ip, "benign_remote_workforce"))
    return ev


def traveler(rng: random.Random) -> list[Event]:
    """emp05 travelling: fails once on hotel Wi-Fi, once on a phone hotspot,
    then logs in from the hotspot -- a source never seen before."""
    t = at(21, 30)
    return [Event(t, "Failed", "emp05", "192.0.2.60", "benign_traveler"),
            Event(t + timedelta(seconds=95), "Failed", "emp05", "192.0.2.61", "benign_traveler"),
            Event(t + timedelta(seconds=110), "Accepted", "emp05", "192.0.2.61", "benign_traveler")]


def known_sources() -> dict:
    """30-day history of each user's successful external login sources (as an
    identity provider or a SIEM lookup would hold it). 3 of the 18 remote
    employees are on new networks today; henry's home IP is known."""
    ks = {u: [ip] for u, ip in REMOTE_HOME.items() if u not in ("emp04", "emp11", "emp17")}
    ks["henry"] = ["203.0.113.200"]
    return ks


# ------------------------------------------------------------------------ main
CAMPAIGN_META = {
    "bruteforce": ("attack", "T1110.001", "Classic brute-force: one IP, one account, fast"),
    "spray": ("attack", "T1110.003", "Password spray: one IP, 24 accounts, 1-2 attempts each"),
    "slow_bruteforce": ("attack", "T1110.001", "Low-and-slow: bursts of 4, never 5-in-5 (control expected to evade tier 1)"),
    "spray_compromise": ("attack", "T1110.003", "Spray that lands a password on the last attempt"),
    "slow_compromise": ("attack", "T1110.001", "4 failures ~12 min apart, then a successful login"),
    "benign": ("benign", None, "Workday logins, typo bursts <=3, misspelled usernames, service accounts"),
    "benign_vpn": ("benign", None, "Shared VPN egress, 12 users fail once on password-expiry morning"),
    "benign_automation": ("benign", None, "Internal job retrying a rotated credential every 60 s"),
    "benign_remote": ("benign", None, "Employee on home IP, 3 typos then success"),
    "botnet_root": ("attack", "T1110.001", "Off-hours botnet: 40 sources x 1-3 attempts, root + dictionary names"),
    "proxy_spray_compromise": ("attack", "T1110.003", "Residential-proxy spray: 36 sources, 12 valid accounts x 3 rounds, lands carol"),
    "benign_remote_workforce": ("benign", None, "18 remote employees, own home IPs, 0-2 typos then success"),
    "benign_traveler": ("benign", None, "Employee fails from hotel and hotspot, logs in from new hotspot IP"),
}


def build(profile: str, seed: int) -> list[Event]:
    rng = random.Random(seed)
    ev = benign(rng) + brute_force(rng) + password_spray(rng) + slow_brute_force(rng)
    if profile in ("v2", "v3"):
        ev += vpn_password_expiry(rng) + stale_automation(rng) + remote_employee(rng)
        ev += password_spray(rng, ip="198.51.100.77", start=at(17, 10), n_accounts=12,
                             n_attempts=12, campaign="spray_compromise", hit="sales")
        ev += slow_then_success(rng)
    if profile == "v3":
        ev += botnet_root(rng) + proxy_spray_compromise(rng) + remote_workforce(rng) + traveler(rng)
    return sorted(ev)


def ground_truth(events: list[Event], profile: str, seed: int) -> dict:
    camps: dict[str, dict] = {}
    for e in events:
        c = camps.setdefault(e.campaign, {"events": 0, "failed": 0, "accepted": 0,
                                          "src_ips": set(), "users": set(),
                                          "start": e.ts, "end": e.ts})
        c["events"] += 1
        c["failed" if e.result == "Failed" else "accepted"] += 1
        c["src_ips"].add(e.src_ip)
        c["users"].add(e.user)
        c["end"] = e.ts
    out = {}
    for name, c in camps.items():
        kind, technique, desc = CAMPAIGN_META[name]
        out[name] = {
            "kind": kind, "mitre": technique, "description": desc,
            "events": c["events"], "failed": c["failed"], "accepted": c["accepted"],
            "src_ips": sorted(c["src_ips"]), "distinct_users": len(c["users"]),
            "start": c["start"].isoformat(), "end": c["end"].isoformat(),
        }
    return {"profile": profile, "seed": seed, "total_events": len(events),
            "host": HOST, "campaigns": out}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=["v1", "v2", "v3"], default="v1")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data/v1")
    ap.add_argument("--windows", action="store_true",
                    help="also write security.jsonl: the same events as Windows 4625/4624 RDP logons")
    a = ap.parse_args()
    events = build(a.profile, a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    line_rng = random.Random(a.seed + 1)  # pids/ports only; keeps event timing independent
    (out / "auth.log").write_text("\n".join(e.line(line_rng) for e in events) + "\n")
    (out / "ground_truth.json").write_text(json.dumps(ground_truth(events, a.profile, a.seed), indent=2))
    if a.windows:
        win_rng = random.Random(a.seed + 2)
        (out / "security.jsonl").write_text("\n".join(e.windows(win_rng) for e in events) + "\n")
    if a.profile == "v3":
        (out / "known_sources.json").write_text(json.dumps(known_sources(), indent=2))
    print(f"{a.profile}: wrote {len(events)} events to {out/'auth.log'}")


if __name__ == "__main__":
    main()
