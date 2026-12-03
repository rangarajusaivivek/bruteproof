"""Reference implementation of the detection logic.

This is the same logic as the Sigma correlation rules and the rolling-window
SPL, written in plain Python so it can be run against the generated log and
scored against ground truth. It parses the raw auth.log text -- it never reads
the ground-truth labels.

Window semantics (shared with the SPL in splunk/): a rule fires on event e_i
when the last N qualifying events in the group, ending at e_i, span <= the
timespan. "5 in 5 minutes" therefore means t(e_i) - t(e_{i-4}) <= 300 s.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime

LINE = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<src_ip>\S+) port \d+"
)


@dataclass(frozen=True)
class LogEvent:
    ts: datetime
    result: str
    user: str
    src_ip: str


@dataclass(frozen=True)
class RuleConfig:
    # Tier 1 (original report)
    bf_count: int = 5
    bf_window_s: int = 300
    spray_users: int = 10
    spray_window_s: int = 600
    # Tier 2 (the report's "what I'd improve")
    long_count: int = 10
    long_window_s: int = 3600
    saf_failures: int = 3
    saf_window_s: int = 3600
    # Tuning inputs (configuration, not fitted to the data)
    spray_allowlist: frozenset[str] = frozenset()
    page_internal_sources: bool = True  # False -> internal-source hits become low-severity tickets


@dataclass
class Alert:
    rule: str
    key: tuple
    first_ts: datetime
    hits: int
    severity: str
    detail: str

    @property
    def src_ip(self) -> str:
        return self.key[0]


def parse(path) -> list[LogEvent]:
    events = []
    with open(path) as fh:
        for raw in fh:
            m = LINE.match(raw)
            if m:
                events.append(LogEvent(datetime.fromisoformat(m["ts"]), m["result"],
                                       m["user"], m["src_ip"]))
    events.sort(key=lambda e: e.ts)
    return events


def is_internal(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_private and not _is_doc_range(ip)


def _is_doc_range(ip: str) -> bool:
    # RFC 5737 ranges report is_private=True in Python's ipaddress module; for this
    # project they stand in for the public internet, so treat them as external.
    a = ipaddress.ip_address(ip)
    return any(a in ipaddress.ip_network(n) for n in
               ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


class _AlertBook:
    def __init__(self):
        self.alerts: dict[tuple, Alert] = {}

    def hit(self, rule, key, ts, severity, detail):
        k = (rule, key)
        if k in self.alerts:
            self.alerts[k].hits += 1
        else:
            self.alerts[k] = Alert(rule, key, ts, 1, severity, detail)


def _sev(ip: str, base: str, cfg: RuleConfig) -> str:
    if not cfg.page_internal_sources and is_internal(ip):
        return "low"
    return base


def run_rules(events: list[LogEvent], cfg: RuleConfig = RuleConfig(),
              rules=("ssh_brute_force", "password_spraying",
                     "long_window_brute_force", "success_after_failures")) -> list[Alert]:
    book = _AlertBook()
    per_acct_5 = defaultdict(deque)    # (ip,user) -> timestamps, for rule 1
    per_acct_60 = defaultdict(deque)   # (ip,user) -> timestamps, for rule 3
    per_ip_users = defaultdict(deque)  # ip -> (ts,user), for rule 2
    per_ip_fail = defaultdict(deque)   # ip -> timestamps, for rule 4

    for e in events:
        if e.result == "Failed":
            k = (e.src_ip, e.user)

            q = per_acct_5[k]
            q.append(e.ts)
            if len(q) > cfg.bf_count:
                q.popleft()
            if "ssh_brute_force" in rules and len(q) == cfg.bf_count and \
                    (q[-1] - q[0]).total_seconds() <= cfg.bf_window_s:
                book.hit("ssh_brute_force", k, e.ts, _sev(e.src_ip, "high", cfg),
                         f">= {cfg.bf_count} failures for {e.user} in {cfg.bf_window_s // 60}m")

            q = per_acct_60[k]
            q.append(e.ts)
            if len(q) > cfg.long_count:
                q.popleft()
            if "long_window_brute_force" in rules and len(q) == cfg.long_count and \
                    (q[-1] - q[0]).total_seconds() <= cfg.long_window_s:
                book.hit("long_window_brute_force", k, e.ts, _sev(e.src_ip, "medium", cfg),
                         f">= {cfg.long_count} failures for {e.user} in {cfg.long_window_s // 60}m")

            q = per_ip_users[e.src_ip]
            q.append((e.ts, e.user))
            while (e.ts - q[0][0]).total_seconds() > cfg.spray_window_s:
                q.popleft()
            distinct = len({u for _, u in q})
            if "password_spraying" in rules and distinct >= cfg.spray_users and \
                    e.src_ip not in cfg.spray_allowlist:
                book.hit("password_spraying", (e.src_ip,), e.ts, _sev(e.src_ip, "high", cfg),
                         f">= {cfg.spray_users} distinct failed accounts in {cfg.spray_window_s // 60}m")

            per_ip_fail[e.src_ip].append(e.ts)

        else:  # Accepted
            q = per_ip_fail[e.src_ip]
            while q and (e.ts - q[0]).total_seconds() > cfg.saf_window_s:
                q.popleft()
            if "success_after_failures" in rules and not is_internal(e.src_ip) and \
                    len(q) >= cfg.saf_failures:
                book.hit("success_after_failures", (e.src_ip, e.user), e.ts, "critical",
                         f"login as {e.user} after {len(q)} failures from this IP in "
                         f"{cfg.saf_window_s // 60}m")

    return sorted(book.alerts.values(), key=lambda a: a.first_ts)


def max_window_counts(events: list[LogEvent], ips: set[str], cfg: RuleConfig = RuleConfig()) -> dict:
    """Closest approach to each threshold for a set of source IPs (benign margin)."""
    fails = [e for e in events if e.result == "Failed" and e.src_ip in ips]
    best = {"rule1_max_failures_per_account_5m": 0,
            "rule2_max_distinct_accounts_per_ip_10m": 0,
            "rule3_max_failures_per_account_60m": 0,
            "rule4_max_failures_before_external_success_60m": 0}
    for i, e in enumerate(fails):
        same = [f for f in fails[: i + 1] if f.src_ip == e.src_ip]
        acct = [f for f in same if f.user == e.user]
        best["rule1_max_failures_per_account_5m"] = max(
            best["rule1_max_failures_per_account_5m"],
            sum((e.ts - f.ts).total_seconds() <= cfg.bf_window_s for f in acct))
        best["rule3_max_failures_per_account_60m"] = max(
            best["rule3_max_failures_per_account_60m"],
            sum((e.ts - f.ts).total_seconds() <= cfg.long_window_s for f in acct))
        best["rule2_max_distinct_accounts_per_ip_10m"] = max(
            best["rule2_max_distinct_accounts_per_ip_10m"],
            len({f.user for f in same if (e.ts - f.ts).total_seconds() <= cfg.spray_window_s}))
    for e in events:
        if e.result == "Accepted" and e.src_ip in ips and not is_internal(e.src_ip):
            n = sum(1 for f in fails if f.src_ip == e.src_ip and
                    0 <= (e.ts - f.ts).total_seconds() <= cfg.saf_window_s)
            best["rule4_max_failures_before_external_success_60m"] = max(
                best["rule4_max_failures_before_external_success_60m"], n)
    return best
