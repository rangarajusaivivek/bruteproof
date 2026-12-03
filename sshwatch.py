#!/usr/bin/env python3
"""sshwatch -- the validated detections, running live on a real host.

A smarter fail2ban for one box or a small fleet without a SIEM: the same 8
rules that are scored against ground truth in this repo, including the ones
per-IP tools cannot express (distributed botnets, residential-proxy sprays,
login-after-failures). Standard library only.

  # follow a log file (handles rotation)
  python3 sshwatch.py --follow /var/log/auth.log

  # journald hosts (Debian 12+/Kali/Ubuntu with no auth.log)
  journalctl -fu ssh -o short-iso | python3 sshwatch.py -

  # Windows RDP: forward 4625/4624 as JSON lines (see docs/windows.md)
  python3 sshwatch.py --follow security.jsonl

  # replay a file once and exit (what the validation does)
  python3 sshwatch.py data/v3/auth.log --config sshwatch.example.json

Alerts are written as JSON lines to stdout (or --out). Blocking is OFF unless
you pass --enforce; without it, the block command is only printed. Internal,
allowlisted and malformed addresses are never passed to the block command.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shlex
import subprocess
import sys
import time
from dataclasses import fields, replace
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from detection.engine import ALL_RULES, Detector, RuleConfig, is_internal  # noqa: E402
from detection.parsers import parse_lines  # noqa: E402

BLOCKING_RULES = {"ssh_brute_force", "password_spraying", "long_window_brute_force", "attacker_username",
                  "success_after_failures", "account_success_after_distributed_failures"}


def load_config(path: str | None) -> tuple[RuleConfig, dict]:
    cfg, extra = RuleConfig(), {}
    if not path:
        return cfg, extra
    raw = json.loads(Path(path).read_text())
    known = {}
    if raw.get("known_sources_file"):
        ks = Path(path).parent / raw["known_sources_file"]
        known = {u: frozenset(v) for u, v in json.loads(ks.read_text()).items()}
    names = {f.name for f in fields(RuleConfig)}
    overrides = {k: v for k, v in raw.get("thresholds", {}).items() if k in names}
    cfg = replace(cfg, **overrides,
                  spray_allowlist=frozenset(raw.get("spray_allowlist", [])),
                  deny_valid_usernames=frozenset(u.lower() for u in raw.get("deny_valid_usernames", [])),
                  page_internal_sources=raw.get("page_internal_sources", False),
                  known_sources=known)
    extra["never_block"] = [ipaddress.ip_network(n) for n in raw.get("never_block", [])]
    extra["strike"] = raw.get("strike")
    return cfg, extra


class Strike:
    """Optional external-only strike rule (measured in benchmark/response_sim.py as
    this_project+strike3): an external source with N failures in the window is
    blocked, unless it is in the targeted user's known history."""

    def __init__(self, failures: int, window_s: int, cfg: RuleConfig):
        self.n, self.window, self.cfg = failures, window_s, cfg
        self.q: dict[str, list] = {}

    def feed(self, ev) -> bool:
        if ev.result != "Failed" or is_internal(ev.src_ip) or \
                ev.src_ip in self.cfg.known_sources.get(ev.user, ()):
            return False
        q = [t for t in self.q.get(ev.src_ip, []) if (ev.ts - t).total_seconds() <= self.window] + [ev.ts]
        self.q[ev.src_ip] = q
        return len(q) == self.n


class Responder:
    def __init__(self, template: str | None, enforce: bool, never_block, cfg: RuleConfig):
        self.template, self.enforce, self.never_block, self.cfg = template, enforce, never_block, cfg
        self.done: set[str] = set()

    def safe_ip(self, ip: str) -> str | None:
        try:
            a = ipaddress.ip_address(ip)            # rejects anything that isn't an address
        except ValueError:
            return None
        if is_internal(ip) or ip in self.cfg.spray_allowlist or any(a in n for n in self.never_block):
            return None
        return str(a)

    def handle(self, alert) -> str | None:
        if alert.severity == "low" or alert.rule not in BLOCKING_RULES:
            return None
        return self.block(alert.key[0])

    def block(self, raw_ip: str) -> str | None:
        if not self.template:
            return None
        ip = self.safe_ip(raw_ip)
        if ip is None or ip in self.done:
            return None
        self.done.add(ip)
        argv = [part.replace("{ip}", ip) for part in shlex.split(self.template)]  # no shell, ever
        if not self.enforce:
            return "dry-run: " + shlex.join(argv)
        r = subprocess.run(argv, capture_output=True, text=True, timeout=10)
        return f"ran: {shlex.join(argv)} -> exit {r.returncode}"


def follow(path: Path):
    """tail -F: yields new lines, reopens on rotation/truncation."""
    fh, ino = None, None
    while True:
        if fh is None:
            try:
                fh = path.open()
                ino = os.fstat(fh.fileno()).st_ino
                fh.seek(0, os.SEEK_END)
            except FileNotFoundError:
                time.sleep(1)
                continue
        line = fh.readline()
        if line:
            yield line
            continue
        try:
            st = path.stat()
            if st.st_ino != ino or st.st_size < fh.tell():
                fh.close()
                fh = path.open()
                ino = os.fstat(fh.fileno()).st_ino
                continue
        except FileNotFoundError:
            pass
        yield None          # idle: lets the caller run time-based rules
        time.sleep(0.5)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", nargs="?", help="log file to read once, or - for stdin")
    ap.add_argument("--follow", metavar="FILE", help="follow a live log file")
    ap.add_argument("--config", help="JSON config (see sshwatch.example.json)")
    ap.add_argument("--out", help="append alerts (JSON lines) to this file instead of stdout")
    ap.add_argument("--block-cmd", help='e.g. "nft add element inet sshwatch blocklist { {ip} }"')
    ap.add_argument("--enforce", action="store_true", help="actually run --block-cmd (default: print only)")
    ap.add_argument("--year", type=int, help="year for classic syslog timestamps (default: current)")
    a = ap.parse_args()
    if not (a.source or a.follow):
        ap.error("give a log file, - for stdin, or --follow FILE")

    cfg, extra = load_config(a.config)
    det = Detector(cfg, ALL_RULES)
    resp = Responder(a.block_cmd, a.enforce, extra.get("never_block", []), cfg)
    st = extra.get("strike")
    strike = Strike(st["failures"], st["window_s"], cfg) if st else None
    out = open(a.out, "a") if a.out else sys.stdout
    n_events = n_alerts = 0
    last_tick = time.monotonic()

    def emit(alerts):
        nonlocal n_alerts
        for al in alerts:
            n_alerts += 1
            action = resp.handle(al)
            rec = {"time": al.first_ts.isoformat(), "rule": al.rule, "severity": al.severity,
                   "key": list(al.key), "detail": al.detail, "source_ips": sorted(al.ips)[:20],
                   "response": action}
            out.write(json.dumps(rec) + "\n")
            out.flush()
            print(f"[{al.severity.upper():8}] {al.first_ts:%H:%M:%S} {al.rule}: {al.detail}"
                  + (f"  -> {action}" if action else ""), file=sys.stderr)

    if a.follow:
        lines = follow(Path(a.follow))
    elif a.source == "-":
        lines = iter(sys.stdin.readline, "")
    else:
        lines = open(a.source)

    try:
        for line in lines:
            if line is not None:
                for ev in parse_lines([line], a.year):
                    n_events += 1
                    emit(det.feed(ev))
                    if strike and strike.feed(ev):
                        action = resp.block(ev.src_ip)
                        out.write(json.dumps({"time": ev.ts.isoformat(), "rule": "strike", "severity": "low",
                                              "key": [ev.src_ip], "detail": f"{strike.n} external failures in "
                                              f"{strike.window // 60}m", "response": action}) + "\n")
                        if action:
                            print(f"[STRIKE  ] {ev.ts:%H:%M:%S} {ev.src_ip} -> {action}", file=sys.stderr)
            if (a.follow or a.source == "-") and time.monotonic() - last_tick > 30:
                emit(det.tick(datetime.now(timezone.utc)))
                last_tick = time.monotonic()
    except KeyboardInterrupt:
        pass
    if not a.follow:
        emit(det.flush())
    print(f"sshwatch: {n_events} auth events, {n_alerts} alerts", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
