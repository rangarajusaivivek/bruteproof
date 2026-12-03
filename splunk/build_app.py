#!/usr/bin/env python3
"""Single source of truth for the SPL. Writes:
  splunk/detections.spl                                     (paste-into-search-bar copy)
  splunk/TA-ssh-bruteforce-lab/default/savedsearches.conf   (scheduled alerts)
  splunk/TA-ssh-bruteforce-lab/default/data/ui/views/ssh_bruteforce_lab.xml (dashboard)
  splunk/TA-ssh-bruteforce-lab.tgz                          (installable app)

Every detection uses a ROLLING window (sort ascending + streamstats time_window),
matching detection/engine.py, which is the logic scored against ground truth.
The report's original `bucket _time span=5m` form is kept only for comparison.
"""
import tarfile
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).parent
APP = HERE / "TA-ssh-bruteforce-lab"

INTERNAL = ('cidrmatch("10.0.0.0/8",src_ip) OR cidrmatch("172.16.0.0/12",src_ip) '
            'OR cidrmatch("192.168.0.0/16",src_ip)')

DETECTIONS = {
    "ssh_brute_force": dict(
        title="SSH Brute-Force (5 failures / account / 5m)", mitre="T1110.001", sev="high",
        spl=f'''`ssh_auth` EventType="Failed password"
| sort 0 _time
| streamstats time_window=5m count AS failures_5m BY src_ip, user
| where failures_5m >= 5
| stats min(_time) AS first_alert, count AS hits, max(failures_5m) AS peak BY src_ip, user
| eval rule="ssh_brute_force", severity=if({INTERNAL}, "low", "high"),
       detail=peak." failures for ".user." in 5m"
| `ssh_alert_fields`'''),
    "password_spraying": dict(
        title="SSH Password Spraying (10 distinct accounts / source / 10m)", mitre="T1110.003", sev="high",
        spl=f'''`ssh_auth` EventType="Failed password"
| sort 0 _time
| streamstats time_window=10m dc(user) AS distinct_users_10m BY src_ip
| where distinct_users_10m >= 10
| lookup known_egress src_ip OUTPUT egress_note
| where isnull(egress_note)
| stats min(_time) AS first_alert, count AS hits, max(distinct_users_10m) AS peak BY src_ip
| eval rule="password_spraying", user="*", severity=if({INTERNAL}, "low", "high"),
       detail=peak." distinct failed accounts in 10m"
| `ssh_alert_fields`'''),
    "long_window_brute_force": dict(
        title="SSH Low-and-Slow Brute-Force (10 failures / account / 60m)", mitre="T1110.001", sev="medium",
        spl=f'''`ssh_auth` EventType="Failed password"
| sort 0 _time
| streamstats time_window=60m count AS failures_60m BY src_ip, user
| where failures_60m >= 10
| stats min(_time) AS first_alert, count AS hits, max(failures_60m) AS peak BY src_ip, user
| eval rule="long_window_brute_force", severity=if({INTERNAL}, "low", "medium"),
       detail=peak." failures for ".user." in 60m"
| `ssh_alert_fields`'''),
    "success_after_failures": dict(
        title="SSH Success After Failures From External Source (3 failures / 60m, then login)",
        mitre="T1110 / T1078", sev="critical",
        spl=f'''`ssh_auth` (EventType="Failed password" OR EventType="Accepted password")
| sort 0 _time
| eval is_fail=if(EventType="Failed password", 1, 0)
| streamstats time_window=60m sum(is_fail) AS failures_60m BY src_ip
| where EventType="Accepted password" AND failures_60m >= 3 AND NOT ({INTERNAL})
| stats min(_time) AS first_alert, count AS hits, max(failures_60m) AS peak BY src_ip, user
| eval rule="success_after_failures", severity="critical",
       detail="login as ".user." after ".peak." failures from this source in 60m"
| `ssh_alert_fields`'''),
}

# First search, then each of the others as an append subsearch.
_parts = [d["spl"] for d in DETECTIONS.values()]
ALL_ALERTS = _parts[0] + "".join(f"\n| append [ search {p} ]" for p in _parts[1:]) + \
    "\n| sort 0 first_alert_epoch"

PANELS = {
    "Failed vs successful logins over time": '''`ssh_auth`
| timechart span=5m count(eval(action="failure")) AS failed_logins count(eval(action="success")) AS successful_logins''',
    "Top source IPs by failed logins": '''`ssh_auth` action=failure
| stats count AS failures, dc(user) AS distinct_accounts, min(_time) AS first_seen, max(_time) AS last_seen BY src_ip, src_scope
| eval first_seen=strftime(first_seen,"%H:%M:%S"), last_seen=strftime(last_seen,"%H:%M:%S")
| sort - failures | head 10''',
    "Top targeted accounts by failed logins": '''`ssh_auth` action=failure
| stats count AS failures, dc(src_ip) AS distinct_sources, values(invalid_user) AS invalid BY user
| eval account_exists=if(isnull(invalid),"yes","no") | fields - invalid
| sort - failures | head 10''',
    "Hunting: sources failing below the tier-1 rate": '''`ssh_auth` action=failure
| stats count AS failures, dc(user) AS accounts, min(_time) AS first, max(_time) AS last BY src_ip, src_scope
| where failures >= 3
| eval span_min=round((last-first)/60,1), rate_per_5m=round(failures/max(span_min/5,1),1)
| where rate_per_5m < 5 AND accounts < 10
| eval first=strftime(first,"%H:%M:%S"), last=strftime(last,"%H:%M:%S")
| sort - failures''',
}

# The report's original fixed-bucket SPL, kept for the side-by-side comparison.
ORIGINAL_BUCKETED = '''`ssh_auth` "Failed password"
| bucket _time span=5m
| stats count AS failures by _time, src_ip, user
| where failures >= 5
| sort - failures'''


def write_spl():
    out = ["``` SSH brute-force lab -- generated by splunk/build_app.py. Paste one search at a time. ```",
           "``` Requires the TA-ssh-bruteforce-lab app (macros `ssh_auth`, `ssh_alert_fields`, lookup known_egress). ```",
           "``` Set the time picker to All time (the lab data is dated 2026-12-03, UTC). ```", ""]
    for name, d in DETECTIONS.items():
        out += [f"``` [{name}] {d['title']} -- MITRE {d['mitre']} ```", d["spl"], ""]
    out += ["``` [all_alerts] every detection in one table -- export this as CSV for check_splunk_export.py ```",
            ALL_ALERTS, ""]
    for title, spl in PANELS.items():
        out += [f"``` [panel] {title} ```", spl, ""]
    out += ["``` [comparison] the report's original fixed-bucket brute-force search ```", ORIGINAL_BUCKETED, ""]
    (HERE / "detections.spl").write_text("\n".join(out))


def write_savedsearches():
    out = ["# Generated by splunk/build_app.py. Scheduled alerts need alerting, which Splunk",
           "# Free does not include -- use them inside the 60-day Enterprise trial, or run",
           "# them by hand as reports. For live alerting use tools/replay.py (see LAB.md).", ""]
    for name, d in DETECTIONS.items():
        conf_spl = d["spl"].replace("\n", " \\\n")
        out += [f"[SSH Lab - {d['title']}]",
                f"search = {conf_spl}",
                f"description = {name} | MITRE {d['mitre']} | rolling window, validated against ground truth",
                "enableSched = 1",
                "cron_schedule = * * * * *",
                "dispatch.earliest_time = -65m",
                "dispatch.latest_time = now",
                "counttype = number of events",
                "relation = greater than",
                "quantity = 0",
                "alert.track = 1",
                f"alert.severity = {dict(high=5, medium=4, critical=6)[d['sev']]}",
                "alert.suppress = 1",
                "alert.suppress.fields = rule,src_ip,user",
                "alert.suppress.period = 60m",
                "alert.digest_mode = 0",
                "disabled = 1",
                ""]
    (APP / "default" / "savedsearches.conf").write_text("\n".join(out))


def write_dashboard():
    def body(title, spl, viz="table", extra=""):
        q = escape(spl)
        if viz == "chart":
            out = (f'<chart><title>{escape(title)}</title><search><query>{q}</query>'
                    '<earliest>$tp.earliest$</earliest><latest>$tp.latest$</latest></search>'
                    '<option name="charting.chart">column</option>'
                    '<option name="charting.chart.stackMode">stacked</option>'
                    '<option name="charting.legend.placement">bottom</option></chart>')
        else:
            out = (f'<table><title>{escape(title)}</title><search><query>{q}</query>'
                    '<earliest>$tp.earliest$</earliest><latest>$tp.latest$</latest></search>'
                    f'<option name="count">15</option>{extra}</table>')
        return out

    def row(*bodies):
        return "<row>" + "".join(f"<panel>{b}</panel>" for b in bodies) + "</row>"

    sev_fmt = ('<format type="color" field="severity"><colorPalette type="map">'
               '{"critical":#B42318,"high":#D9480F,"medium":#B7791F,"low":#5F6B7A}</colorPalette></format>')
    titles = list(PANELS)
    xml = ['<form version="1.1" theme="dark">',
           "<label>SSH Brute-Force Detection Lab</label>",
           "<description>Rolling-window detections (T1110.001 / T1110.003) on the synthetic auth.log. "
           "Times are shown in your Splunk user time zone; the data is UTC.</description>",
           '<fieldset submitButton="false"><input type="time" token="tp"><label>Time range</label>'
           "<default><earliest>0</earliest><latest></latest></default></input></fieldset>",
           row(body("Detections fired (all four rules)", ALL_ALERTS, extra=sev_fmt)),
           row(body(titles[0], PANELS[titles[0]], viz="chart")),
           row(body(titles[1], PANELS[titles[1]]), body(titles[2], PANELS[titles[2]])),
           row(body(titles[3], PANELS[titles[3]])),
           "</form>"]
    (APP / "default" / "data" / "ui" / "views" / "ssh_bruteforce_lab.xml").write_text("\n".join(xml))


def package():
    with tarfile.open(HERE / "TA-ssh-bruteforce-lab.tgz", "w:gz") as t:
        t.add(APP, arcname=APP.name)


if __name__ == "__main__":
    write_spl()
    write_savedsearches()
    write_dashboard()
    package()
    print("wrote detections.spl, savedsearches.conf, dashboard XML, TA-ssh-bruteforce-lab.tgz")
