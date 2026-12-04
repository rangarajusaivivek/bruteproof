# Splunk run: evidence

**Status: not yet run.** Every result in this repo comes from the Python reference engine.
Nothing here has been executed inside Splunk yet. This folder is where that evidence goes.

After `bash tools/splunk_lab_run.sh` passes (LAB.md), commit:

| File | What it shows |
|---|---|
| `../../results/splunk/check_v1.txt`, `check_v2.txt`, `check_v3.txt` | the checker's alert-by-alert comparison, written by the script |
| `../../results/splunk/all_alerts_v*.csv`, `eventtype_counts_v*.csv` | Splunk's own exports |
| `../../results/splunk/splunk_version.txt` | which Splunk version produced them |
| `A-timeline.png` | "Failed vs successful logins over time" (v3) |
| `B-top-sources.png` | "Top source IPs by failed logins" |
| `C-detections.png` | "Detections fired (all eight rules)" with severity colours |
| `D-checker.png` | terminal showing `PASS: Splunk matches the reference engine…` |
| `E-hunting.png` | "Hunting: sources failing below the tier-1 rate" |

Then change the "Splunk" row of the README's verification table from "not yet run"
to the Splunk version and date.
