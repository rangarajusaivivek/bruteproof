# bruteproof

**Brute-force and password-spray detections for SSH & RDP, measured, not claimed.**
Sigma rules, a Splunk app, a live detector (`sshwatch.py`), and a benchmark against fail2ban.

[![detections](https://github.com/rangarajusaivivek/bruteproof-/actions/workflows/ci.yml/badge.svg)](https://github.com/rangarajusaivivek/bruteproof-/actions/workflows/ci.yml)

Detection-as-code for credential attacks on SSH and Windows RDP: eight rules,
each one scored against data whose ground truth is recorded before any rule runs.
It also ships a live detector (`sshwatch.py`), a Splunk app, Sigma rules, and a
benchmark against fail2ban.

**Author:** Sai Vivek Rangaraju · **All data is synthetic.** Attacker and external IPs are
RFC 5737 documentation ranges, internal IPs are RFC 1918, and every username is invented.

## Verification status

| Layer | Status | Evidence |
|---|---|---|
| Rule logic (Python reference engine) | verified | 41 tests and dataset checksums, run by CI on every push (Python 3.11–3.13) |
| Sigma rules | convert cleanly | pySigma → Splunk conversion in CI; fixed-bin caveat measured (`detection/fixed_bin_check.py`) |
| Real logs | measured | Loghub OpenSSH/Linux, fetched and scored in CI (`benchmark/real_data.py`) |
| **Splunk run** | **not yet run** | `tools/splunk_lab_run.sh` is ready but has only been tested against a mock; screenshots go in `docs/splunk/` |

## The real-world problem

- **Credentials are still the front door.** The 2025 Verizon DBIR puts credential abuse at
  22% of breaches, the top initial-access vector. Sophos's 2026 Active Adversary Report has
  brute-force (15.6%) nearly level with vulnerability exploitation (16%) as an initial
  access method, with no MFA in 59% of cases.
- **Per-IP counting, the way most hosts defend, is losing.** In a four-year study of
  ~500 servers (Singh et al., NSDI 2024), fail2ban at default settings blocked only
  66.1% of SSH brute-force attacks. Blocking on the *usernames* attackers try instead
  blocked about 99.5%, with about a fifth of fail2ban's false positives.
- **Attackers distribute on purpose.** Cisco Talos (2024) tracked brute-force against
  VPN, SSH and web logins coming from Tor exit nodes and anonymizing proxy services. Microsoft traced
  highly evasive password sprays to a network of compromised routers (CovertNetwork-1658).
  Midnight Blizzard's spray against Microsoft used deliberately few attempts to stay
  under detection thresholds.

A rule that groups by source IP, like v1 of this project and like fail2ban, is blind to all
of that by construction. v3 is built around closing that gap, and measuring it.

## What it detects

| Tier | Rule | Catches | First added |
|---|---|---|---|
| 1 | `ssh_brute_force`: 5 failures, same source+account, 5 m | classic brute-force | v1 |
| 1 | `password_spraying`: 10 accounts from one source, 10 m | single-source spray | v1 |
| 2 | `long_window_brute_force`: 10 failures, same source+account, 60 m | low-and-slow | v2 |
| 2 | `success_after_failures`: external login after 3 failures from that source | the attacker got in | v2 |
| 3 | `attacker_username`: external attempt on a **non-existent** account from the attacker dictionary | botnets and sprays, **on the first attempt** (DBB-style) | v3 |
| 3 | `distributed_account_attack`: 5 external sources failing on one account, 30 m | botnets where no IP crosses a threshold | v3 |
| 3 | `distributed_spray`: 10 accounts + 5 sources with **unresolved** failures, 30 m | residential-proxy spray (every attempt from a new IP) | v3 |
| 3 | `account_success_after_distributed_failures`: login from a new source after failures from 2+ sources on that account | the proxy spray that lands a password | v3 |

Context the rules use (configuration you own, never fitted to logs): a VPN-egress
allowlist, "internal sources open tickets, not pages", and each user's known login
sources (`known_sources.json`, as an IdP or VPN log would supply it).

## Results

### v3 dataset: 424 events, 7 attacks, 6 benign scenarios (seed 42)

| Campaign | What it is | v1 rules | v2 rules | **v3** |
|---|---|---|---|---|
| botnet_root | 40 sources × 1–3 attempts, off-hours | missed | missed | **caught, 1m33s** |
| proxy_spray_compromise | 36 sources, 1 attempt each, lands carol's password | missed | missed | **caught, 16 min before the compromise** |
| bruteforce | 87 failures on root | 34 s | 34 s | 34 s |
| spray | 30 attempts, 24 accounts, one source | 5m02s | 5m02s | **59 s** (dictionary rule) |
| spray_compromise | spray that lands `sales` | 4m27s | 4m27s | **first attempt** |
| slow_bruteforce | bursts of 4, never 5-in-5 | missed | 25m04s | 25m04s |
| slow_compromise | 4 failures ~12 min apart, then a login | missed | at login | at login |
| 6 benign scenarios | VPN egress, broken automation, remote employee, **18-person remote workforce**, traveller, workday noise | 0 FP | 0 FP | **1 FP** (traveller, kept on purpose) |
| **Score** | | 3 TP · 4 FN | 5 TP · 2 FN | **7 TP · 0 FN · 1 FP** |

**Reconciling with the original v1 report.** The v1 dataset here was *rebuilt from the report's
written spec*; the original generated files were not preserved. Because the random gaps between
events differ, the timings moved: brute-force detected at **34 s (report: 29 s)**, spray at
**5m02s (report: 4m44s)**. Every outcome reproduces exactly: 2 caught, 0 false positives, 1 missed
(the slow brute-force), 103/133 attack events covered, 83/87 and 20/30 per campaign, benign peaks
3-vs-5 and 1-vs-10. The rebuilt measurement with the v1 rules is `data/v1/validation_results_tier1.json`.

### Ablation: each design choice earns its place (`benchmark/ablation.py`)

| Remove… | What breaks |
|---|---|
| the 5-minute resolution grace | the remote workforce's start-of-day typos read as a distributed spray (+1 FP) |
| the known-sources history | the remote employee who mistypes from home pages as a compromise (+1 FP) |
| all context | +3 FPs: VPN egress, broken automation, remote employee |
| tier 3 (v2 rule set) | both distributed attacks missed |

**Alert fatigue:** the 39 paging alerts correlate into **8 incidents**: one per attack
campaign, plus the traveller. Each incident is a single campaign (`detection/incidents.py`).

### What would each defence actually have stopped? (`benchmark/response_sim.py`)

![response comparison](docs/response_comparison.png)

Mean of 200 regenerated v3 datasets:

| Policy | Attack attempts blocked | Compromises (of 3) | Legit logins denied |
|---|---|---|---|
| fail2ban default (5 / 10 m, ban 10 m) | 39% | 2 | 8 |
| fail2ban strict (3 / 60 m, ban 24 h) | 51% | 1 | 15 (it bans the VPN egress: the whole office) |
| this project | 72% | 1 (the slow guesser, every seed) | **0** |
| this project + strike-3 (external-only, history-exempt) | **76%** | **0** | **0** |

The residential-proxy compromise is prevented in 200/200 seeds: the distributed-spray
alert fires ~13 minutes in, well before the third password round lands. Strike-3 was
added *after* v2 showed fail2ban-strict stopping the slow compromise. Its cost shows
on v2, which has no history file: it blocks a remote employee for an hour after three typos.

### Robustness (`benchmark/robustness.py`, 200 seeds)

Timings, botnet usernames, typo counts and account picks all change per seed.
Every campaign has the same outcome in **all 200 seeds**: 7/7 attacks detected, and
the traveller false positive every time. Median / p90 time to detect: brute-force
32 s / 36 s · botnet 34 s / 3m13s · spray 30 s / 2m01s · proxy spray 12m57s / 13m27s ·
slow brute-force 26m30s / 27m38s. This shows robustness to variation *inside* the
scenarios, not to attack designs the generator doesn't have.

### Threshold trade-offs (50 seeds, raw rules without context)

![distributed spray trade-off](docs/distributed_spray_tradeoff.png)

- **Brute-force count:** at ≤3 it fires on real users' typo bursts. From 4 to 6 it fires on the
  broken automation job. At ≥8 nothing benign fires, but latency doubles (33 s → 72 s at 10).
  Context, not a higher threshold, is what lets 5 stay.
- **Distributed spray:** the grace period removes the workforce FP at *every* threshold, for
  about 5 extra minutes of latency. Above 12 accounts the spray is never caught, because it only
  targets 12. A spray threshold has to scale with how many accounts an attacker can see.

### On real attacks: Loghub server logs (`benchmark/real_data.py`)

Two public, real-world logs from [Loghub](https://github.com/logpai/loghub), fetched by
`tools/fetch_real_data.sh` and not redistributed here. No ground truth: a source that never
logs in counts as an attacker, a source that does counts as legitimate.

| | OpenSSH lab server (2015, ~4 h) | Linux server (2005, 6 weeks) |
|---|---|---|
| Failures / attacker sources | 528 / 23 | 489 / 47 |
| Shape | one source made 54% of attempts; 11 of 23 sources made fewer than 5 | median 10 attempts per source |
| Attacker sources flagged: v1 → v3 | **11 → 17** (median time to flag 22 s → 11 s) | 39 → 39 |
| Attempts blocked: fail2ban default / this project / +strike-3 | 83% / 88% / 92% | 53% / 55% / 70% |
| Legitimate logins denied | 0 of 1 | n/a (none in the log) |
| Shipped username list covers | 64% of invalid-user attempts | n/a: this log format omits the name |

What real data taught that synthetic data couldn't:
- **The gain from v3 depends on what the log records.** On the 2015 server the dictionary rule
  catches 6 sources the count rules can't see. The 2005 server's PAM format doesn't log the
  attempted name for non-existent accounts, so tier 3 adds nothing there.
- **The seed username list is only 64% of the way there.** Learning from the first half of the
  2015 log and testing on the second raises coverage to 67% (`tools/build_blocklist.py --holdout`).
  It needs days of collection, which is what the honeypot kit is for.
- **Parsers meet real formats.** The real logs required: `message repeated N times` expansion
  (it hid 8 failures); legacy `sshd(pam_unix)` lines; hostnames instead of IPs; and a real
  attacker's username with a leading space. That last one led to a fix for **log injection**:
  a crafted username containing `from 10.0.0.5 port 1` could have redirected a naive parser to
  an internal, never-blocked IP. Usernames are now bound to the address sshd appends (tested).

### Your own real data: reject-all honeypot kit (`deploy/honeypot/`, `docs/honeypot.md`)

A setup script and a collector for a one-week Cowrie honeypot on a small cloud VM.
Testing Cowrie 3.1.10 locally showed its default config accepts almost any password, so bots
stop guessing after one or two tries. The kit ships a reject-all config instead: every attempt
fails, campaigns run their full course, and nobody reaches the fake shell. `sshwatch.py` and
`benchmark/real_data.py` read Cowrie's JSON directly. Verified end to end against a live
local Cowrie.

### Earlier findings that still hold

- **Rolling windows, not buckets.** Fixed clock-aligned bins (the v1 SPL and pySigma's
  auto-converted SPL) miss the slow brute-force in 11 of 60 clock alignments and the
  slow compromise in 35 of 60. Rolling windows miss neither (`detection/fixed_bin_check.py`).
- **Parsing isn't validating.** The v1 spray rule was valid YAML and invalid Sigma (pySigma
  rejects it). All Sigma rules are now converted in CI.

## Same rules, second log source: Windows RDP

`--windows` writes the v3 scenarios as Windows 4625/4624 events (LogonType 3/10,
SubStatus 0xC0000064 for non-existent accounts). The engine produces **the same 42
alerts** from either file (tested). See `docs/windows.md` for the PowerShell export
and Splunk macro.

## Use it

```bash
# score
python3 generator/generate_auth_log.py --profile v3 --out data/v3 --windows
python3 validate_rules.py data/v3 --tuned
python3 benchmark/ablation.py data/v3
python3 benchmark/response_sim.py data/v3
python3 benchmark/robustness.py --seeds 200

# run live on a host (monitor-only by default; docs/deploy.md)
sudo python3 sshwatch.py --follow /var/log/auth.log --config sshwatch.json
journalctl -fu ssh -o short-iso | python3 sshwatch.py - --config sshwatch.json

# Splunk lab (LAB.md) and Sigma
python3 splunk/build_app.py && python3 sigma/convert.py
python3 -m pytest -q tests
```

Python 3.11+, standard library only for the engine, `sshwatch` and benchmarks.
pytest, pySigma and matplotlib for tests, conversion and charts.
CI (`.github/workflows/ci.yml`) regenerates every dataset and checks it against
`data/CHECKSUMS.sha256`. It then runs 41 tests, including the v3 regression gate
(no missed attacks, only the documented FP), converts all Sigma rules, and builds the Splunk app.

## Honest boundaries

- **Mostly synthetic data.** Every v1–v3 scenario was designed by the same person who wrote the
  rules, so the 200-seed runs show stability, not generalisation. The real-log results are small
  (two 2,000-line public logs) and have no ground truth, and a honeypot can't measure false positives.
- **Not yet run inside Splunk.** `tools/splunk_lab_run.sh` (LAB.md, fast path) turns that run into one
  command with a pass/fail diff; until it has been run, no SPL here is proven on a real Splunk. The `distributed_spray` SPL is a scheduled-search approximation of the
  engine's grace logic. Emulated on all three datasets, it fires 34 s from the engine on v3,
  with no FP and nothing on v1/v2.
- **Sigma can't express everything.** The distributed-spray grace and the known-sources lookup
  aren't Sigma features. Those Sigma rules are labelled as approximations, and the measured
  cost is stated in the rule.
- **Attackers here don't adapt** to being blocked. Real ones rotate faster.
- **Severity of the dictionary rule.** It is "medium" and meant to drive automatic blocking,
  not a human page. Incident correlation is what keeps the analyst queue at 8.

## Who this helps

- **Small orgs, homelabs, cloud VMs with SSH or RDP exposed and no SIEM.** `sshwatch.py` is a
  drop-in that sees the botnets and proxy sprays fail2ban can't, without banning the office VPN.
- **Detection engineers.** Validated Sigma + rolling-window SPL, ablations, and a CI gate:
  a template for proving a rule works, not just shipping it.
- **SOC analysts.** Incident grouping (39 alerts to 8), triage notes per rule, and a response
  benchmark that prices every block in legitimate users denied.

## Roadmap (not built yet)

1. **A week of your own real data.** The kit is ready (`docs/honeypot.md`). Run it, then score
   with `collect.sh`. Public real logs are a start, but they are short (2,000 lines each).
2. **Enrichment.** ASN / hosting-provider and Tor-exit context on external sources; the
   residential-proxy problem makes per-IP reputation weak, but ASN diversity is a signal.
3. **Identity-provider logs.** Map Entra ID / Okta sign-ins onto the same event model. Most real
   sprays now hit IdPs, and the distributed rules carry over unchanged.
4. **Shared username blocklist.** DBB's real strength is a list built across many hosts.
   `sshwatch` instances could publish the usernames they see, with no IPs shared.
5. **Credential stuffing (T1110.004)** for web logins: many accounts, one attempt each, high
   invalid-user ratio.
6. **More backends.** pySigma has Elastic and Sentinel (KQL) backends, so the same rules can
   reach other SIEMs, and the good ones are candidates for a SigmaHQ pull request.

## Layout

```
detection/engine.py            streaming detector (8 rules, episodes, context)
detection/parsers.py           sshd (RFC 3339 / syslog incl. repeats / journald / legacy PAM), Windows 4625/4624, Cowrie JSON
detection/incidents.py         alert -> incident correlation
detection/username_blocklist.txt  attacker-dictionary seed list
detection/fixed_bin_check.py   fixed bins vs rolling windows, 60-offset sweep
generator/generate_auth_log.py seeded datasets v1/v2/v3, ground truth, known_sources, --windows
validate_rules.py              score any rule set against ground truth
benchmark/                     ablation, response simulation vs fail2ban, 200-seed robustness, real logs, charts
deploy/honeypot/               reject-all Cowrie setup.sh, cowrie.cfg, collect.sh
sshwatch.py                    live detector + dry-run-by-default blocking hook
sigma/                         16 rules (Linux + Windows), convert.py -> splunk/sigma_converted.spl
splunk/                        build_app.py -> detections.spl, app (.tgz), dashboard, lookups
tools/                         splunk_lab_run.sh, replay.py, check_splunk_export.py, build_blocklist.py, fetch_real_data.sh
docs/                          deploy.md, windows.md, honeypot.md, charts
tests/                         41 tests incl. v3 regression gate and log-injection cases
LAB.md                         Splunk lab, step by step
```

## Sources

- [Verizon 2025 DBIR press release](https://www.verizon.com/about/news/2025-data-breach-investigations-report)
- [Sophos Active Adversary Report 2026](https://www.sophos.com/en-gb/press/press-releases/sophos-active-adversary-report-2026-identity-attacks-dominate-as-threat-groups-proliferate)
- [Singh et al., "Where The Wild Things Are: Brute-Force SSH Attacks In The Wild And How To Stop Them", NSDI 2024](https://www.usenix.org/system/files/nsdi24-singh-sachin.pdf)
- [Cisco Talos: large-scale brute-force activity targeting VPNs and SSH (2024)](https://blog.talosintelligence.com/large-scale-brute-force-activity-targeting-vpns-ssh-services-with-commonly-used-login-credentials/)
- [Microsoft: Chinese threat actors use CovertNetwork-1658 for password spray attacks](https://www.microsoft.com/en-us/security/blog/?p=136262)
- [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics (Zhu et al., ISSRE 2023)](https://github.com/logpai/loghub)
- [Cowrie SSH/Telnet honeypot](https://github.com/cowrie/cowrie)
- [Microsoft: Midnight Blizzard guidance for responders](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)

## License

MIT, see [LICENSE](LICENSE). The Loghub logs used in the real-data benchmark are not included; they are fetched from their source under Loghub's own terms (`tools/fetch_real_data.sh`).
