# Splunk lab: run the detections for real (home laptop)

This is the step the report left open: run the SPL inside Splunk, render the
dashboard, take the screenshots, and confirm Splunk finds exactly what the
validation says it should. Expect about 45 minutes, plus 15 for the live demo.

## What you need

- A Linux VM (Kali or Ubuntu in VMware is fine) with **4 GB RAM and 20 GB free disk** for Splunk.
- Splunk Enterprise from splunk.com (free account). A new install runs as a
  **60-day Enterprise trial**. Do the live-alert part (step 6) inside the trial:
  **Splunk Free has no alerting**, so scheduled alerts stop working after you
  convert to the Free licence. The searches and the dashboard work on either.
- This project folder copied to the VM.

## 1. Install Splunk and the lab app

```bash
sudo dpkg -i splunk-*.deb                      # or extract the .tgz into /opt
sudo /opt/splunk/bin/splunk start --accept-license    # create the admin user when prompted
sudo tar xzf splunk/TA-ssh-bruteforce-lab.tgz -C /opt/splunk/etc/apps/
sudo /opt/splunk/bin/splunk restart
```

The app creates the `linux` index, the `sshd:auth` sourcetype (timestamp
format and field extraction), the `ssh_auth` macro, the VPN allowlist lookup,
the four saved searches (disabled), and the dashboard.

**Set your Splunk time zone to UTC:** user menu, Preferences, Time zone. The
logs are UTC. If you skip this, every time in Splunk shows 5 hours earlier than
in the report (Eastern).

## 2. Load the dataset

Settings, then Add Data, then Upload. Choose `data/v1/auth.log`:

- Source type: **sshd:auth** (pick it from the list; don't let Splunk auto-detect)
- Index: **linux**
- Host: `srv-app01`

Then do the same for `data/v2/auth.log`, but put it in its own index
(create `linux_v2` under Settings, Indexes) so the two datasets never mix. To
search v2, edit the `ssh_auth` macro (Settings, Advanced search, Search macros)
to `index=linux_v2 sourcetype="sshd:auth"`.

**Sanity check** (All time): `index=linux sourcetype="sshd:auth" | stats count by EventType`
should return **Failed password 145, Accepted password 34**. For v2: **220 / 49**.
If the counts are wrong or fields are empty, the timestamp or extraction didn't
apply, so re-check the sourcetype.

## 3. Run each detection

Open `splunk/detections.spl`. Paste each search into Search & Reporting with
the time picker on **All time**. Expected results:

| Search | v1 (index=linux) | v2 (index=linux_v2) |
|---|---|---|
| `ssh_brute_force` | 203.0.113.45 / root at 14:02:34 | same, plus 10.0.5.20 / svc_report at 10:33:55, severity **low** |
| `password_spraying` | 198.51.100.23 at 15:35:02 | same, plus 198.51.100.77 at 17:14:27 (10.8.0.1 suppressed by the allowlist) |
| `long_window_brute_force` | 203.0.113.45 / root at 14:03:11, 192.0.2.77 / oracle at 16:25:04 | same, plus 10.0.5.20 / svc_report at 10:38:50, severity **low** |
| `success_after_failures` | nothing | 198.51.100.77 / sales 17:15:29, 203.0.113.200 / henry 19:20:22, 192.0.2.150 / deploy 20:46:27 |

Also run the `[comparison]` search at the bottom of the file. It is the report's
original `bucket _time span=5m` form. On this data it finds the same brute-force.
The README explains why it is still the weaker query.

## 4. Check Splunk against the validation (the step that makes this "verified")

Run the `[all_alerts]` search, then Export as **CSV** (keep all columns). Then:

```bash
python3 tools/check_splunk_export.py data/v1 ~/Downloads/all_alerts_v1.csv
python3 tools/check_splunk_export.py data/v2 ~/Downloads/all_alerts_v2.csv
```

`Splunk matches the validated results.` means the SIEM agrees with the
reference engine alert by alert, to the second. Save that terminal output.
It is Screenshot D.

### If the numbers differ

- **Every time is off by hours:** your Splunk time zone isn't UTC (step 1). The checker
  compares epoch seconds, so it isn't affected, but your screenshots will be.
- **One alert is off by one event:** the rolling window's edge. The engine counts an
  event exactly 300 s back as inside the window. If Splunk's `streamstats
  time_window` treats that edge as exclusive, an alert can move by one event. Note it
  in the write-up; that is a real finding about the platform, not a failure.
- **MISSING on everything:** wrong index, or the macro still points at the other dataset.

## 5. Dashboard and screenshots

Open the app (Apps menu, then SSH Brute-Force Lab), then **SSH Brute-Force Detection Lab**. Capture:

- **A:** "Failed vs successful logins over time": the 14:00 spike, the 15:30 plateau, the small 16:00 bumps.
- **B:** "Top source IPs by failed logins": 203.0.113.45 (87), 198.51.100.23 (30), 192.0.2.77 (16).
- **C:** "Detections fired": every alert with severity colour.
- **D:** the `check_splunk_export.py` terminal output from step 4.
- **E (new):** "Hunting: sources failing below the tier-1 rate": 192.0.2.77 appears here
  even with tier 2 switched off. That is the dashboard working as a safety net.

## 6. Live alert demo (trial licence only)

1. Settings, Searches, reports, and alerts: **enable** "SSH Lab - SSH Brute-Force (5 failures / account / 5m)". It runs every minute over the last 65 minutes.
2. Add a monitor input for `/var/log/lab/auth_live.log`: sourcetype `sshd:auth`, index `linux`.
3. Replay the brute-force with timestamps moved to now, in real time:
   ```bash
   sudo mkdir -p /var/log/lab && sudo chown $USER /var/log/lab
   python3 tools/replay.py data/v1/auth.log --from 14:01:30 --to 14:14:00 --out /var/log/lab/auth_live.log
   ```
4. Watch Activity, Triggered Alerts. The rule's own latency is the 5th failure, about 34 s after the first.
   Splunk adds up to 1 minute of schedule delay plus indexing lag. Record the
   **measured** gap between the first replayed event and the triggered alert. That
   number, not the 34 s, is the real end-to-end time-to-detect.
5. Disable the saved search afterwards.
