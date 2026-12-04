"""Reference implementation of the detection logic -- streaming.

`Detector.feed(event)` takes one authentication event at a time and returns
any alerts that open because of it; `Detector.tick(now)` evaluates rules that
depend on the passage of time (the distributed-spray rule waits a grace period
to see whether a failure is followed by the same user's success). Batch
validation, the benchmark, and the live `sshwatch` CLI all run this same code.

Window semantics (shared with the SPL in splunk/): a count rule fires on event
e_i when the last N qualifying events in its group, ending at e_i, span <= the
timespan. "5 in 5 minutes" means t(e_i) - t(e_{i-4}) <= 300 s.

Rules
  Tier 1  ssh_brute_force            >=5 failures, same (src, user), 5 m
          password_spraying          >=10 distinct failed users, same src, 10 m
  Tier 2  long_window_brute_force    >=10 failures, same (src, user), 60 m
          success_after_failures     external login after >=3 failures from that src, 60 m
  Tier 3  attacker_username          external failure for a NON-EXISTENT account on the
                                     attacker-username list -> first attempt
          distributed_account_attack >=5 distinct external srcs failing on one user, 30 m
          distributed_spray          >=10 users / >=5 external srcs with UNRESOLVED failures
                                     (no success from that src+user within a 5 m grace), 30 m
          account_success_after_distributed_failures
                                     external login for a user that had failures from
                                     >=2 distinct external srcs in the prior 60 m
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

LINE = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) sshd\[\d+\]: "
    # The username is attacker-controlled and may contain spaces or a fake " from <ip> port <n>".
    # Greedy (.*) plus an end anchor binds src_ip to the LAST "from ... port ..." -- the one sshd
    # writes itself -- so a crafted username can't redirect the event to another address.
    r"(?P<result>Failed|Accepted) password for (?P<invalid>invalid user )?(?P<user>.*) "
    r"from (?P<src_ip>\S+) port \d+(?: ssh2)?\s*$"
)
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
BLOCKLIST_FILE = Path(__file__).with_name("username_blocklist.txt")

TIER1 = ("ssh_brute_force", "password_spraying")
TIER2 = ("long_window_brute_force", "success_after_failures")
TIER3 = ("attacker_username", "distributed_account_attack", "distributed_spray",
         "account_success_after_distributed_failures")
ALL_RULES = TIER1 + TIER2 + TIER3


@dataclass(frozen=True)
class LogEvent:
    ts: datetime
    result: str            # "Failed" | "Accepted"
    user: str
    src_ip: str
    invalid: bool = False  # the account does not exist on the host (sshd "invalid user", 4625 0xC0000064)
    source: str = "sshd"


def load_blocklist(path: Path = BLOCKLIST_FILE) -> frozenset[str]:
    return frozenset(l.strip().lower() for l in path.read_text().splitlines()
                     if l.strip() and not l.startswith("#"))


@dataclass(frozen=True)
class RuleConfig:
    # Tier 1 (original report)
    bf_count: int = 5
    bf_window_s: int = 300
    spray_users: int = 10
    spray_window_s: int = 600
    # Tier 2
    long_count: int = 10
    long_window_s: int = 3600
    saf_failures: int = 3
    saf_window_s: int = 3600
    # Tier 3
    username_blocklist: frozenset[str] = field(default_factory=load_blocklist)
    deny_valid_usernames: frozenset[str] = frozenset()  # e.g. {"root"} when PermitRootLogin no
    dist_acct_sources: int = 5
    dist_acct_window_s: int = 1800
    dist_spray_users: int = 10
    dist_spray_sources: int = 5
    dist_spray_window_s: int = 1800
    dist_spray_grace_s: int = 300   # 0 disables resolution-awareness (ablation)
    acct_saf_sources: int = 2
    acct_saf_window_s: int = 3600
    # Context / tuning inputs (configuration, never fitted to the data)
    spray_allowlist: frozenset[str] = frozenset()
    page_internal_sources: bool = True
    known_sources: dict = field(default_factory=dict)  # user -> set of src IPs seen in history
    episode_gap_s: int = 3600       # a hit after this much quiet opens a new alert (SIEM-style throttle)


@dataclass
class Alert:
    rule: str
    key: tuple
    first_ts: datetime
    hits: int
    severity: str
    detail: str
    ips: frozenset = frozenset()   # source IPs that contributed when the alert opened

    @property
    def src_ip(self) -> str:
        return self.key[0]


# ------------------------------------------------------------------ parsing
def parse_line(raw: str) -> LogEvent | None:
    m = LINE.match(raw)
    if not m:
        return None
    return LogEvent(datetime.fromisoformat(m["ts"]), m["result"], m["user"], m["src_ip"],
                    invalid=bool(m["invalid"]))


def parse(path) -> list[LogEvent]:
    """Parse an auth log in any supported format (see detection/parsers.py)."""
    from detection.parsers import parse_any
    return parse_any(path)


def is_external(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True   # a hostname (sshd/PAM log the reverse-DNS name when UseDNS is on): remote

    # RFC 5737 documentation ranges stand in for the internet in this project
    # (Python's ipaddress marks them private, so check them first).
    if any(a in n for n in DOC_NETS):
        return True
    return a.is_global


def is_internal(ip: str) -> bool:
    return not is_external(ip)


# ----------------------------------------------------------------- detector
class Detector:
    def __init__(self, cfg: RuleConfig = RuleConfig(), rules=ALL_RULES):
        self.cfg, self.rules = cfg, set(rules)
        self.alerts: dict[tuple, Alert] = {}
        self._episode: dict[tuple, tuple] = {}   # (rule,key) -> (episode number, last hit ts)
        self._acct5 = defaultdict(deque)       # (ip,user) -> ts           R1
        self._acct60 = defaultdict(deque)      # (ip,user) -> ts           R3
        self._ip_users = defaultdict(deque)    # ip -> (ts,user)           R2
        self._ip_fail = defaultdict(deque)     # ip -> ts                  R4
        self._user_ext = defaultdict(deque)    # user -> (ts,ip) external  R6, R8
        self._ext_fail = deque()               # (ts,ip,user) external     R7
        self._last_success: dict[tuple, datetime] = {}  # (ip,user) -> ts  R7
        self.now: datetime | None = None

    # -- helpers
    def _open(self, rule, key, ts, severity, detail, ips) -> list[Alert]:
        n, last = self._episode.get((rule, key), (0, None))
        if last is not None and (ts - last).total_seconds() <= self.cfg.episode_gap_s:
            self._episode[(rule, key)] = (n, ts)
            self.alerts[(rule, key, n)].hits += 1
            return []
        n = n + 1 if last is not None else 0
        self._episode[(rule, key)] = (n, ts)
        a = Alert(rule, key, ts, 1, severity, detail, frozenset(ips))
        self.alerts[(rule, key, n)] = a
        return [a]

    def _sev(self, ip: str, base: str) -> str:
        if not self.cfg.page_internal_sources and is_internal(ip):
            return "low"
        return base

    def _known(self, user: str, ip: str) -> bool:
        return ip in self.cfg.known_sources.get(user, ())

    @staticmethod
    def _trim(q: deque, now: datetime, window_s: int, key=lambda x: x):
        while q and (now - key(q[0])).total_seconds() > window_s:
            q.popleft()

    # -- public API
    def feed(self, e: LogEvent) -> list[Alert]:
        c, R, out = self.cfg, self.rules, []
        self.now = e.ts
        ext = is_external(e.src_ip)

        if e.result == "Failed":
            k = (e.src_ip, e.user)

            q = self._acct5[k]; q.append(e.ts)
            if len(q) > c.bf_count: q.popleft()
            if "ssh_brute_force" in R and len(q) == c.bf_count and \
                    (q[-1] - q[0]).total_seconds() <= c.bf_window_s:
                out += self._open("ssh_brute_force", k, e.ts, self._sev(e.src_ip, "high"),
                                  f">= {c.bf_count} failures for {e.user} in {c.bf_window_s // 60}m", {e.src_ip})

            q = self._acct60[k]; q.append(e.ts)
            if len(q) > c.long_count: q.popleft()
            if "long_window_brute_force" in R and len(q) == c.long_count and \
                    (q[-1] - q[0]).total_seconds() <= c.long_window_s:
                out += self._open("long_window_brute_force", k, e.ts, self._sev(e.src_ip, "medium"),
                                  f">= {c.long_count} failures for {e.user} in {c.long_window_s // 60}m", {e.src_ip})

            q = self._ip_users[e.src_ip]; q.append((e.ts, e.user))
            self._trim(q, e.ts, c.spray_window_s, key=lambda x: x[0])
            if "password_spraying" in R and e.src_ip not in c.spray_allowlist and \
                    len({u for _, u in q}) >= c.spray_users:
                out += self._open("password_spraying", (e.src_ip,), e.ts, self._sev(e.src_ip, "high"),
                                  f">= {c.spray_users} distinct failed accounts in {c.spray_window_s // 60}m", {e.src_ip})

            self._ip_fail[e.src_ip].append(e.ts)

            if ext:
                name = e.user.lower()
                if "attacker_username" in R and (
                        (e.invalid and name in c.username_blocklist) or name in c.deny_valid_usernames):
                    out += self._open("attacker_username", (e.src_ip,), e.ts, "medium",
                                      f"tried attacker-dictionary username '{e.user}'", {e.src_ip})

                q = self._user_ext[e.user]; q.append((e.ts, e.src_ip))
                self._trim(q, e.ts, max(c.dist_acct_window_s, c.acct_saf_window_s), key=lambda x: x[0])
                recent = {ip for t, ip in q if (e.ts - t).total_seconds() <= c.dist_acct_window_s}
                if "distributed_account_attack" in R and len(recent) >= c.dist_acct_sources:
                    out += self._open("distributed_account_attack", ("*", e.user), e.ts, "high",
                                      f"{len(recent)} external sources failing on {e.user} in "
                                      f"{c.dist_acct_window_s // 60}m", recent)

                self._ext_fail.append((e.ts, e.src_ip, e.user))

        else:  # Accepted
            self._last_success[(e.src_ip, e.user)] = e.ts
            if ext:
                q = self._ip_fail[e.src_ip]
                self._trim(q, e.ts, c.saf_window_s)
                if "success_after_failures" in R and len(q) >= c.saf_failures:
                    known = self._known(e.user, e.src_ip)
                    out += self._open("success_after_failures", (e.src_ip, e.user), e.ts,
                                      "low" if known else "critical",
                                      f"login as {e.user} after {len(q)} failures from this source in "
                                      f"{c.saf_window_s // 60}m" + (" (known source for user)" if known else ""),
                                      {e.src_ip})

                q = self._user_ext[e.user]
                self._trim(q, e.ts, max(c.dist_acct_window_s, c.acct_saf_window_s), key=lambda x: x[0])
                srcs = {ip for t, ip in q if (e.ts - t).total_seconds() <= c.acct_saf_window_s}
                if "account_success_after_distributed_failures" in R and len(srcs) >= c.acct_saf_sources \
                        and not self._known(e.user, e.src_ip):
                    out += self._open("account_success_after_distributed_failures", (e.src_ip, e.user), e.ts,
                                      "critical",
                                      f"login as {e.user} from a new source after failures from "
                                      f"{len(srcs)} external sources in {c.acct_saf_window_s // 60}m", srcs | {e.src_ip})

        out += self.tick(e.ts)
        return out

    def tick(self, now: datetime) -> list[Alert]:
        """Time-driven evaluation (distributed spray). Safe to call often."""
        c = self.cfg
        if "distributed_spray" not in self.rules:
            return []
        self._trim(self._ext_fail, now, c.dist_spray_window_s, key=lambda x: x[0])
        users, ips = set(), set()
        for ts, ip, user in self._ext_fail:
            age = (now - ts).total_seconds()
            if age < c.dist_spray_grace_s:
                continue  # still inside the grace period -- can't tell typo from spray yet
            s = self._last_success.get((ip, user))
            if c.dist_spray_grace_s and s is not None and s >= ts:
                continue  # resolved: the same user logged in from the same source -> a typo
            users.add(user)
            ips.add(ip)
        if len(users) >= c.dist_spray_users and len(ips) >= c.dist_spray_sources:
            return self._open("distributed_spray", ("*",), now, "high",
                              f"{len(users)} accounts / {len(ips)} external sources with unresolved "
                              f"failures in {c.dist_spray_window_s // 60}m", ips)
        return []

    def flush(self) -> list[Alert]:
        """End of a batch: let the grace period elapse for the last events."""
        if self.now is None:
            return []
        from datetime import timedelta
        out = []
        for s in range(60, self.cfg.dist_spray_grace_s + 61, 60):
            out += self.tick(self.now + timedelta(seconds=s))
        return out


def run_rules(events: list[LogEvent], cfg: RuleConfig = RuleConfig(), rules=ALL_RULES) -> list[Alert]:
    d = Detector(cfg, rules)
    for e in events:
        d.feed(e)
    d.flush()
    return sorted(d.alerts.values(), key=lambda a: a.first_ts)


def max_window_counts(events: list[LogEvent], ips: set[str], cfg: RuleConfig = RuleConfig()) -> dict:
    """Closest approach to the per-source thresholds for a set of source IPs (benign margin)."""
    fails = [e for e in events if e.result == "Failed" and e.src_ip in ips]
    best = {"rule1_max_failures_per_account_5m": 0,
            "rule2_max_distinct_accounts_per_ip_10m": 0,
            "rule3_max_failures_per_account_60m": 0,
            "rule4_max_failures_before_external_success_60m": 0}
    by_ip = defaultdict(list)
    for f in fails:
        by_ip[f.src_ip].append(f)
    for ip, fl in by_ip.items():
        for i, e in enumerate(fl):
            prev = fl[: i + 1]
            acct = [f for f in prev if f.user == e.user]
            best["rule1_max_failures_per_account_5m"] = max(best["rule1_max_failures_per_account_5m"],
                sum((e.ts - f.ts).total_seconds() <= cfg.bf_window_s for f in acct))
            best["rule3_max_failures_per_account_60m"] = max(best["rule3_max_failures_per_account_60m"],
                sum((e.ts - f.ts).total_seconds() <= cfg.long_window_s for f in acct))
            best["rule2_max_distinct_accounts_per_ip_10m"] = max(best["rule2_max_distinct_accounts_per_ip_10m"],
                len({f.user for f in prev if (e.ts - f.ts).total_seconds() <= cfg.spray_window_s}))
    for e in events:
        if e.result == "Accepted" and e.src_ip in ips and is_external(e.src_ip):
            n = sum(1 for f in by_ip.get(e.src_ip, []) if 0 <= (e.ts - f.ts).total_seconds() <= cfg.saf_window_s)
            best["rule4_max_failures_before_external_success_60m"] = max(
                best["rule4_max_failures_before_external_success_60m"], n)
    return best
