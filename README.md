# SSH Brute-Force Detection: v2

Sigma rules, rolling-window Splunk SPL, a dashboard, and a validation harness
that scores every rule against a synthetic auth.log whose ground truth was
recorded before any rule ran. Mapped to MITRE ATT&CK T1110.001 / T1110.003
(plus T1078 for the success-after-failure alert).

**Author:** Sai Vivek Rangaraju, 3 December 2026.
**All data is synthetic.** Attacker and external IPs are RFC 5737 documentation
ranges, internal IPs are RFC 1918, and every username is invented.

## What changed since v1

| | v1 report | v2 (this repo) |
|---|---|---|
| Rules | 2 (brute-force, spray) | 4: adds a **60-minute low-and-slow rule** and **success-after-failures** |
| Test data | 179 events, 3 attacks | v1 rebuilt **plus** a 269-event stress set with 5 attacks and the FP sources v1 predicted |
| SPL | Fixed 5m/10m buckets | **Rolling windows** (`streamstats time_window`), the same semantics the validator scores |
| Sigma | YAML-parsed | Loaded, reference-resolved and **converted by pySigma 2.2**. This exposed a spec error in the v1 spray rule |
| Splunk | Written, not run | Installable app (props, index, macros, lookup, saved searches, dashboard), a lab guide, a replay tool, and a checker that diffs Splunk's export against the validation |
| Tests | None | 10 pytest boundary tests (window edges, bucket straddle, allowlist, external-only, reproducibility) |

## Results (measured with `validate_rules.py`)

### v1 dataset, rebuilt from the report's spec (seed 42)

Same shape as the report: 179 events, 145 failures, 46 benign, attacks of
87 / 30 / 16 events. The generator is rebuilt from the spec, so the event
timings are not byte-identical to the original run.

| Campaign | Tier 1 only | Tier 1 + tier 2 |
|---|---|---|
| Brute-force (87) | **TP**, 34 s, 83/87 covered | TP, 34 s |
| Password spray (30) | **TP**, 5m02s, 20/30 covered | TP, 5m02s |
| Slow brute-force (16) | **FN**, 0/16 | **TP**, 25m04s at the 10th failure, 7/16 covered |
| Benign (46) | TN | TN |
| **Score** | 2 TP, 0 FP, 1 FN; 103/133 covered | **3 TP, 0 FP, 0 FN; 110/133 covered** |

Tier-1 outcomes match the report exactly (2/0/1, 103/133, 83/87, 20/30,
benign margins 3-vs-5 and 1-vs-10). The latencies differ (34 s vs 29 s,
5m02s vs 4m44s) only because of the random inter-event gaps.

### v2 stress dataset (269 events): the production false positives v1 predicted, made real

| Campaign | Shape | Tier 1 | All 4 rules | All 4 + tuning |
|---|---|---|---|---|
| bruteforce | 87 fails, root | TP 34 s | TP | TP |
| spray | 30 fails, 24 accounts | TP 5m02s | TP | TP |
| slow_bruteforce | 16 fails, bursts of 4 | **FN** | TP 25m04s | TP |
| spray_compromise | 11 fails, 12th guess **logs in** as sales | TP 4m27s | TP, plus a **critical** alert at the login | TP |
| slow_compromise | 4 fails ~12 min apart, then **logs in** as deploy | **FN** | TP at the login (critical) | TP |
| benign_vpn | 12 users fail once behind VPN egress 10.8.0.1 | **FP** (spray rule) | FP | **TN** (allowlist) |
| benign_automation | rotated credential retried every 60 s | **FP** (brute-force) | FP | TN (low-severity ticket, not a page) |
| benign_remote | henry, home IP, 3 typos then login | TN | **FP** (success-after-failures) | **FP**, kept on purpose |
| benign | workday noise | TN | TN | TN |
| **Score** | | 3 TP, 2 FP, 2 FN | 5 TP, 3 FP, 0 FN | **5 TP, 1 FP, 0 FN** |

The tuning inputs are configuration, not values fitted to the data: a VPN
egress allowlist that comes from the network inventory, and a policy that
internal sources open tickets instead of pages.

## Findings

1. **Tier 2 closes both misses, and the slow compromise is the one that matters.** The
   60-minute rule catches the slow brute-force 25 minutes in. The patient attacker who
   *succeeds* after 4 failures is below every count threshold and gets caught only at
   the moment of login. That 46-minute "latency" is really "detected at compromise",
   and it is the honest framing: count rules alone can never see this attack.
2. **On the compromised spray, tier 1 beat the attacker by 62 seconds.** The spray alert
   fired at 17:14:27, and the successful guess landed at 17:15:29. With automatic
   blocking on the spray alert, that login would not have happened.
3. **Each tier-2 rule trades a miss for a false positive, and the report should say so.**
   Success-after-failures fires on a remote employee who mistypes three times. The rule
   keeps that FP on purpose, because closing it would also close the alert for a real
   compromise. Triage is one message to the user.
4. **Fixed buckets are not the same detection as rolling windows, and the gap is measurable.**
   The v1 SPL (`bucket _time span=5m`) and pySigma's auto-converted SPL (`bin _time span=...`)
   both count inside clock-aligned bins. On the dataset as generated they agree with the
   rolling engine. But the attacks start on round clock times, which flatters bins. Shifting
   the log through all 60 minute offsets (`detection/fixed_bin_check.py`), fixed bins
   **completely miss the slow brute-force in 11/60 alignments and the slow compromise in
   35/60**, where rolling windows catch both every time. A 5-failure burst straddling a bin
   boundary is missed outright (unit-tested). The v2 SPL is rolling.
5. **The v1 spray rule parsed as YAML but was not valid Sigma.** It had `field: user` at the
   correlation level. pySigma 2.2 rejects that with *"Value count correlation rule without
   field reference"*, because Sigma v2 puts `field` under `condition`. This is the same
   lesson as the v1 YAML bug, one layer deeper: parsing is not validating. Fixed.
6. **v1 dashboard panel 1 would have rendered empty.** It counts `eval(result="Failed")`, but
   no `result` field is ever extracted. The app now extracts `action` (failure/success) at
   search time, and the panel uses it.

## Honest boundaries

- The validation is still the Python reference engine, not a Splunk run. The Splunk
  run is `LAB.md`, and `tools/check_splunk_export.py` turns it into a pass/fail
  comparison instead of an eyeball check.
- `streamstats time_window` edge behaviour (whether an event exactly 300 s back
  counts) has not been confirmed in Splunk. The engine counts it as inside. No alert in
  either dataset depends on that edge, but the lab guide says what to look for.
- Splunk Free has no alerting. Scheduled alerts and the live replay demo need the
  60-day Enterprise trial.
- 0 FP on v1 and 1 FP on v2 are properties of these datasets. They are evidence, not a
  production false-positive rate.

## Run it

```bash
python3 generator/generate_auth_log.py --profile v1 --seed 42 --out data/v1
python3 generator/generate_auth_log.py --profile v2 --seed 42 --out data/v2
python3 validate_rules.py data/v1 --rules tier1     # the original report's numbers
python3 validate_rules.py data/v1                   # + tier 2
python3 validate_rules.py data/v2 --tuned           # stress set with tuning
python3 detection/fixed_bin_check.py data/v1 data/v2
python3 -m pytest -q tests
pip install pysigma pysigma-backend-splunk && python3 sigma/convert.py
python3 splunk/build_app.py                          # rebuilds SPL, saved searches, dashboard, app .tgz
```

Python 3.10+, standard library only, except pytest, PyYAML and pySigma for the
tests and the conversion.

## Layout

```
generator/generate_auth_log.py   seeded dataset + ground truth (profiles v1, v2)
detection/engine.py              reference rule logic (rolling windows), parses raw log text
detection/fixed_bin_check.py     fixed-bin vs rolling comparison + 60-offset sweep
validate_rules.py                scores rules vs ground truth -> validation_results*.json
sigma/                           base rules + 5 correlation rules, convert.py (pySigma)
splunk/build_app.py              single source of truth for all SPL
splunk/detections.spl            paste-ready searches + dashboard panels + v1 comparison
splunk/sigma_converted.spl       pySigma output, kept for comparison
splunk/TA-ssh-bruteforce-lab/    Splunk app (also packaged as .tgz)
tools/replay.py                  real-time replay into a monitored file (live alert demo)
tools/check_splunk_export.py     diff a Splunk CSV export against the validation
tests/test_engine.py             boundary tests
data/v1, data/v2                 auth.log, ground_truth.json, validation results
results/fixed_bin_check.json     sweep output
LAB.md                           step-by-step Splunk lab for the home laptop
```

## MITRE ATT&CK

| Technique | Rule(s) | Evidence |
|---|---|---|
| T1110.001 Password Guessing | ssh_brute_force, long_window_brute_force | bruteforce, slow_bruteforce |
| T1110.003 Password Spraying | password_spraying | spray, spray_compromise |
| T1078 Valid Accounts (outcome of T1110) | success_after_failures | spray_compromise, slow_compromise |

## IOCs (synthetic, documentation ranges)

`203.0.113.45` brute-force vs root · `198.51.100.23` spray, 24 accounts ·
`192.0.2.77` slow brute-force vs oracle · `198.51.100.77` spray, compromised `sales` ·
`192.0.2.150` slow guessing, compromised `deploy`. `203.0.113.200` is benign (remote employee).
