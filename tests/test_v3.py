"""Tests for the v3 additions: distributed rules, dictionary rule, parsers,
incident correlation, alert episodes, response safety, Windows parity."""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detection.engine import Detector, LogEvent, RuleConfig, run_rules  # noqa: E402
from detection.incidents import correlate  # noqa: E402
from detection.parsers import parse_lines  # noqa: E402
from sshwatch import Responder  # noqa: E402

T0 = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def ev(sec, result, user, ip, invalid=False):
    return LogEvent(T0 + timedelta(seconds=sec), result, user, ip, invalid=invalid)


def fired(events, rules=None, **kw):
    kwargs = {"rules": rules} if rules else {}
    return {a.rule for a in run_rules(sorted(events, key=lambda e: e.ts), RuleConfig(**kw), **kwargs)}


# ---------------------------------------------------------------- dictionary rule
def test_dictionary_rule_fires_on_first_attempt_for_nonexistent_account():
    alerts = run_rules([ev(0, "Failed", "admin", "198.51.100.9", invalid=True)])
    assert [a.rule for a in alerts] == ["attacker_username"]


def test_dictionary_rule_never_fires_for_a_real_local_account():
    assert "attacker_username" not in fired([ev(0, "Failed", "oracle", "198.51.100.9", invalid=False)])


def test_dictionary_rule_ignores_internal_sources():
    assert "attacker_username" not in fired([ev(0, "Failed", "admin", "10.0.1.5", invalid=True)])


def test_deny_valid_usernames_covers_root_when_root_login_is_disabled():
    assert "attacker_username" in fired([ev(0, "Failed", "root", "198.51.100.9")],
                                        deny_valid_usernames=frozenset({"root"}))


# ----------------------------------------------------------- distributed rules
def test_distributed_account_attack_needs_five_external_sources():
    four = [ev(60 * i, "Failed", "root", f"203.0.113.{i}") for i in range(4)]
    assert "distributed_account_attack" not in fired(four)
    assert "distributed_account_attack" in fired(four + [ev(300, "Failed", "root", "203.0.113.99")])


def test_distributed_spray_ignores_typos_resolved_by_the_same_user():
    evs = []
    for i in range(12):  # 12 remote users, each fails once then logs in 20 s later
        ip = f"192.0.2.{10 + i}"
        evs += [ev(60 * i, "Failed", f"emp{i}", ip), ev(60 * i + 20, "Accepted", f"emp{i}", ip)]
    assert "distributed_spray" not in fired(evs)
    assert "distributed_spray" in fired(evs, dist_spray_grace_s=0)  # the ablation


def test_distributed_spray_fires_on_unresolved_failures_after_grace():
    evs = [ev(45 * i, "Failed", f"acct{i}", f"198.51.100.{100 + i}") for i in range(12)]
    alerts = [a for a in run_rules(evs) if a.rule == "distributed_spray"]
    assert alerts and alerts[0].first_ts >= evs[9].ts + timedelta(seconds=300)


def test_account_success_after_distributed_failures_and_known_source():
    evs = [ev(0, "Failed", "carol", "198.51.100.1"), ev(60, "Failed", "carol", "198.51.100.2"),
           ev(120, "Accepted", "carol", "198.51.100.3")]
    assert "account_success_after_distributed_failures" in fired(evs)
    assert "account_success_after_distributed_failures" not in fired(
        evs, known_sources={"carol": frozenset({"198.51.100.3"})})


def test_alert_episodes_reopen_after_quiet_period():
    burst = lambda start: [ev(start + 10 * i, "Failed", "root", "198.51.100.9") for i in range(5)]
    alerts = [a for a in run_rules(burst(0) + burst(3 * 3600)) if a.rule == "ssh_brute_force"]
    assert len(alerts) == 2


def test_streaming_equals_batch():
    evs = [ev(30 * i, "Failed", f"u{i % 13}", f"198.51.100.{i % 7}") for i in range(60)]
    d = Detector()
    streamed = [a.rule for e in evs for a in d.feed(e)] + [a.rule for a in d.flush()]
    assert sorted(streamed) == sorted(a.rule for a in run_rules(evs))


# ------------------------------------------------------------------- parsers
def test_all_sshd_formats_parse_identically():
    iso = "2026-12-03T14:02:00.000000+00:00 h sshd[1]: Failed password for invalid user admin from 198.51.100.9 port 4 ssh2"
    classic = "Dec  3 14:02:00 h sshd[1]: Failed password for invalid user admin from 198.51.100.9 port 4 ssh2"
    journal = "2026-12-03T14:02:00+0000 h sshd[1]: Failed password for invalid user admin from 198.51.100.9 port 4 ssh2"
    parsed = [next(parse_lines([x], year=2026)) for x in (iso, classic, journal)]
    assert parsed[0] == parsed[1] == parsed[2]
    assert parsed[0].invalid and parsed[0].user == "admin"


def test_windows_4625_parsing():
    rec = {"TimeCreated": "2026-12-03T14:02:00.000Z", "EventID": 4625, "TargetUserName": "Administrator",
           "IpAddress": "198.51.100.9", "LogonType": 3, "SubStatus": "0xC0000064"}
    e = next(parse_lines([json.dumps(rec)]))
    assert (e.result, e.user, e.invalid, e.source) == ("Failed", "administrator", True, "winsec")
    local = dict(rec, IpAddress="-")
    assert list(parse_lines([json.dumps(local)])) == []
    interactive = dict(rec, LogonType=2)
    assert list(parse_lines([json.dumps(interactive)])) == []


def test_unparseable_lines_are_skipped():
    assert list(parse_lines(["garbage", "", "{not json", "Dec 3 bad line"])) == []


# ------------------------------------------------------ incidents & response
def test_botnet_dictionary_alerts_collapse_into_one_incident():
    evs = [ev(60 * i, "Failed", "admin", f"203.0.113.{i}", invalid=True) for i in range(20)]
    incidents = correlate(run_rules(evs))
    assert len(incidents) == 1 and len(incidents[0].alerts) >= 20


@pytest.mark.parametrize("bad", ["1.2.3.4;rm -rf /", "$(id)", "`id`", "10.0.0.5", "192.168.1.1",
                                 "not-an-ip", "198.51.100.9 && reboot"])
def test_responder_never_passes_unsafe_values(bad):
    assert Responder("echo {ip}", False, [], RuleConfig()).safe_ip(bad) is None


def test_responder_is_dry_run_by_default():
    r = Responder("nft add element inet sshwatch blocklist { {ip} }", False, [], RuleConfig())
    a = run_rules([ev(10 * i, "Failed", "root", "198.51.100.9") for i in range(5)])[0]
    assert r.handle(a).startswith("dry-run:")


# -------------------------------------------------------- dataset-level checks
@pytest.fixture(scope="module")
def v3(tmp_path_factory):
    d = tmp_path_factory.mktemp("v3")
    subprocess.run([sys.executable, str(ROOT / "generator/generate_auth_log.py"), "--profile", "v3",
                    "--seed", "42", "--out", str(d), "--windows"], check=True, capture_output=True)
    return d


def test_windows_export_produces_identical_alerts(v3):
    from validate_rules import tuned_config
    from detection.engine import parse
    cfg = tuned_config(v3)
    key = lambda al: [(a.rule, a.key, a.first_ts) for a in al]
    assert key(run_rules(parse(v3 / "auth.log"), cfg)) == key(run_rules(parse(v3 / "security.jsonl"), cfg))


def test_v3_regression_gate(v3):
    """CI gate: all attacks detected, only the documented traveller FP."""
    from validate_rules import score, tuned_config, RULESETS
    res = score(v3, RULESETS["all"], tuned_config(v3))
    c = res["campaigns"]
    assert [n for n, r in c.items() if r["outcome"] == "FN"] == []
    assert [n for n, r in c.items() if r["outcome"] == "FP"] == ["benign_traveler"]


def test_strike_rule_exempts_internal_and_known_sources():
    from sshwatch import Strike
    cfg = RuleConfig(known_sources={"henry": frozenset({"203.0.113.200"})})
    s = Strike(3, 3600, cfg)
    assert not any(s.feed(ev(10 * i, "Failed", "henry", "203.0.113.200")) for i in range(5))   # known home IP
    assert not any(s.feed(ev(10 * i, "Failed", "bob", "10.0.1.12")) for i in range(5))         # internal
    assert [s.feed(ev(600 * i, "Failed", "deploy", "192.0.2.150")) for i in range(3)] == [False, False, True]


@pytest.mark.parametrize("line", [
    "Dec 10 08:24:35 h sshd[1]: Failed password for invalid user x from 10.0.0.5 port 1 from 198.51.100.9 port 5555 ssh2",
    "2026-12-03T08:24:35.000000+00:00 h sshd[1]: Failed password for invalid user x from 10.0.0.5 port 1 from 198.51.100.9 port 5555 ssh2",
])
def test_crafted_username_cannot_redirect_source_ip(line):
    """Log injection: the username is attacker-controlled. The source must be the address sshd appended."""
    e = next(parse_lines([line], year=2026))
    assert e.src_ip == "198.51.100.9" and e.user == "x from 10.0.0.5 port 1"


def test_username_with_spaces_from_real_log():
    line = "Dec 10 08:24:35 LabSZ sshd[24361]: Failed password for invalid user  0101 from 198.51.100.180 port 36279 ssh2"
    e = next(parse_lines([line], year=2015))
    assert (e.user, e.src_ip, e.invalid) == (" 0101", "198.51.100.180", True)


def test_message_repeated_expands_and_legacy_pam_parses():
    rep = "Dec 10 07:13:56 LabSZ sshd[1]: message repeated 5 times: [ Failed password for root from 198.51.100.76 port 42393 ssh2]"
    assert len(list(parse_lines([rep], year=2015))) == 5
    pam = ("Jun 15 02:04:59 combo sshd(pam_unix)[1]: authentication failure; logname= uid=0 euid=0 "
           "tty=NODEVssh ruser= rhost=host-1.example.net  user=root")
    e = next(parse_lines([pam], year=2005))
    assert (e.result, e.user, e.src_ip, e.invalid) == ("Failed", "root", "host-1.example.net", False)
    unknown = "Jun 14 15:16:01 combo sshd(pam_unix)[1]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=203.0.113.4 "
    e = next(parse_lines([unknown], year=2005))
    assert e.invalid and e.user == "(unknown)"


def test_cowrie_json_parses():
    f = {"eventid": "cowrie.login.failed", "timestamp": "2026-12-04T01:02:03.456789Z",
         "src_ip": "198.51.100.7", "username": "admin", "password": "123456", "session": "abc"}
    s = dict(f, eventid="cowrie.login.success", username="root")
    other = dict(f, eventid="cowrie.command.input", input="uname -a")
    evs = list(parse_lines([json.dumps(x) for x in (f, s, other)]))
    assert [(e.result, e.user, e.invalid, e.source) for e in evs] == [
        ("Failed", "admin", True, "cowrie"), ("Accepted", "root", False, "cowrie")]
