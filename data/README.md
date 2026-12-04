# Datasets and validation results

Synthetic, seeded (seed 42) auth logs with ground truth recorded before any rule ran.
Regenerate with `generator/generate_auth_log.py`; `CHECKSUMS.sha256` proves the bytes match.

| Dataset | What's in it |
|---|---|
| `v1/` | the original report's design: workday noise, brute-force, single-source spray, slow brute-force |
| `v2/` | v1 plus production false-positive sources and two compromises |
| `v3/` | v2 plus a botnet, a residential-proxy spray, a remote workforce and a traveller; also `security.jsonl` (same events as Windows 4625/4624) and `known_sources.json` |

## Which results file to open

**The rule set is always in the filename**: `_tier1` = the v1 rules (2), `_tier12` = the v2 rules (4),
`_all` = the v3 rules (8); `_tuned` = with context (VPN allowlist, internal sources as tickets,
known sources). Each file's first field, `headline`, says the same in words.
To compare with the **original v1 report**, open `v1/validation_results_tier1.json` (same rules, rebuilt dataset; timings differ by seconds, outcomes match).

| File | Headline |
|---|---|
| `data/v1/validation_results_all.json` | v3 rule set (all 8 rules): 3 attacks caught, 0 missed, 0 false positive(s) |
| `data/v1/validation_results_tier1.json` | v1 rule set (2 rules): 2 attacks caught, 1 missed (slow_bruteforce), 0 false positive(s) |
| `data/v2/validation_results_all_tuned.json` | v3 rule set (all 8 rules) with context/tuning: 5 attacks caught, 0 missed, 1 false positive(s) (benign_remote) |
| `data/v2/validation_results_tier12_tuned.json` | v2 rule set (4 rules) with context/tuning: 5 attacks caught, 0 missed, 1 false positive(s) (benign_remote) |
| `data/v3/validation_results_all_tuned.json` | v3 rule set (all 8 rules) with context/tuning: 7 attacks caught, 0 missed, 1 false positive(s) (benign_traveler) |
| `data/v3/validation_results_tier12_tuned.json` | v2 rule set (4 rules) with context/tuning: 5 attacks caught, 2 missed (botnet_root, proxy_spray_compromise), 0 false positive(s) |
| `data/v3/validation_results_tier1_tuned.json` | v1 rule set (2 rules) with context/tuning: 3 attacks caught, 4 missed (botnet_root, proxy_spray_compromise, slow_bruteforce, slow_compromise), 0 false positive(s) |

Real-log results (Loghub) and the benchmarks are in `../results/`.
