"""Boundary tests for the rule engine: the edges an interviewer will poke at."""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import LogEvent, RuleConfig, is_internal, run_rules  # noqa: E402

T0 = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def fails(ip, user, offsets):
    return [LogEvent(T0 + timedelta(seconds=s), "Failed", user, ip) for s in offsets]


def rules_fired(events, **kw):
    return {a.rule for a in run_rules(sorted(events, key=lambda e: e.ts), RuleConfig(**kw))}


def test_five_in_exactly_300s_fires():
    assert "ssh_brute_force" in rules_fired(fails("192.0.2.1", "root", [0, 60, 120, 180, 300]))


def test_five_in_301s_does_not_fire():
    assert "ssh_brute_force" not in rules_fired(fails("192.0.2.1", "root", [0, 60, 120, 180, 301]))


def test_four_failures_never_fire_rule1():
    assert "ssh_brute_force" not in rules_fired(fails("192.0.2.1", "root", [0, 1, 2, 3]))


def test_rolling_window_catches_bucket_straddle():
    # 5 failures across 12:04:00-12:06:00 straddle a fixed 5-minute bucket boundary
    # (12:05:00). A `bucket span=5m` search splits them 2/3 and misses; rolling fires.
    assert "ssh_brute_force" in rules_fired(fails("192.0.2.1", "root", [240, 270, 300, 330, 360]))


def test_spray_needs_distinct_accounts_not_attempts():
    same_acct = fails("192.0.2.9", "admin", range(0, 300, 20))  # 15 attempts, 1 account
    assert "password_spraying" not in rules_fired(same_acct)
    many = [LogEvent(T0 + timedelta(seconds=30 * i), "Failed", f"u{i}", "192.0.2.9") for i in range(10)]
    assert "password_spraying" in rules_fired(many)


def test_spray_allowlist_suppresses():
    many = [LogEvent(T0 + timedelta(seconds=30 * i), "Failed", f"u{i}", "10.8.0.1") for i in range(10)]
    assert "password_spraying" not in rules_fired(many, spray_allowlist=frozenset({"10.8.0.1"}))


def test_success_after_failures_external_only():
    for ip, expected in (("198.51.100.5", True), ("10.0.1.11", False)):
        ev = fails(ip, "alice", [0, 10, 20]) + [LogEvent(T0 + timedelta(seconds=30), "Accepted", "alice", ip)]
        assert ("success_after_failures" in rules_fired(ev)) is expected


def test_success_after_failures_window_expires():
    ev = fails("198.51.100.5", "alice", [0, 10, 20]) + \
        [LogEvent(T0 + timedelta(seconds=3700), "Accepted", "alice", "198.51.100.5")]
    assert "success_after_failures" not in rules_fired(ev)


def test_documentation_ranges_count_as_external():
    assert not is_internal("203.0.113.45") and not is_internal("192.0.2.77")
    assert is_internal("10.8.0.1")


def test_generator_is_reproducible(tmp_path):
    for d in ("a", "b"):
        subprocess.run([sys.executable, str(ROOT / "generator/generate_auth_log.py"),
                        "--profile", "v1", "--seed", "42", "--out", str(tmp_path / d)], check=True,
                       capture_output=True)
    assert (tmp_path / "a/auth.log").read_bytes() == (tmp_path / "b/auth.log").read_bytes()
    gt = json.loads((tmp_path / "a/ground_truth.json").read_text())
    assert gt["total_events"] == 179
    assert gt["campaigns"]["bruteforce"]["failed"] == 87
    assert gt["campaigns"]["spray"]["distinct_users"] == 24
