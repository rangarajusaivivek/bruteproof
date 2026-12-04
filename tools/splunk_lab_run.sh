#!/usr/bin/env bash
# Run the whole Splunk validation in one go, on a machine where Splunk Enterprise
# (trial or Free, 8.0+) is installed and running. See LAB.md.
#
#   export SPLUNK_HOME=/opt/splunk SPLUNK_USER=admin SPLUNK_PASS='...'
#   bash tools/splunk_lab_run.sh
#
# It: installs the TA-ssh-bruteforce-lab app, creates one index per dataset, loads
# v1/v2/v3 (once: it refuses to double-load), then for each dataset points the
# `ssh_auth` macro at that index, runs the event-count sanity search and the
# [all_alerts] search through Splunk's REST search API, saves the CSVs under
# results/splunk/, and runs tools/check_splunk_export.py against each.
# Exit code 0 only if Splunk matches the reference engine on every dataset.
#
# Lab use only: the password travels in curl/CLI arguments on this machine.
set -euo pipefail

: "${SPLUNK_HOME:=/opt/splunk}"
: "${SPLUNK_USER:?set SPLUNK_USER}"
: "${SPLUNK_PASS:?set SPLUNK_PASS}"
: "${SPLUNK_MGMT:=https://localhost:8089}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${SPLUNK_LAB_OUT:-$ROOT/results/splunk}"   # tests point this at a temp dir
APP="TA-ssh-bruteforce-lab"
SPLUNK="${SPLUNK_CLI:-$SPLUNK_HOME/bin/splunk}"
mkdir -p "$OUT"

declare -A INDEX=([v1]=linux [v2]=linux_v2 [v3]=linux_v3)
declare -A EXPECT=([v1]=179 [v2]=269 [v3]=424)

rest() {  # rest <path> [curl -d args...]
  local path="$1"; shift
  curl -sS -k -u "$SPLUNK_USER:$SPLUNK_PASS" "$SPLUNK_MGMT$path" "$@"
}

search_csv() {  # search_csv <spl> -> CSV on stdout (all time)
  rest /services/search/jobs/export --data-urlencode "search=search $1" \
       -d output_mode=csv -d earliest_time=0 -d latest_time=now
}

event_count() {  # event_count <index>
  search_csv "index=$1 sourcetype=\"sshd:auth\" | stats count" | tail -n1 | tr -d '"\r'
}

echo "[1/4] build + install the app"
python3 "$ROOT/splunk/build_app.py" >/dev/null
"$SPLUNK" install app "$ROOT/splunk/$APP.tgz" -update 1 -auth "$SPLUNK_USER:$SPLUNK_PASS" >/dev/null
for ds in v2 v3; do  # 'linux' comes with the app
  "$SPLUNK" add index "${INDEX[$ds]}" -auth "$SPLUNK_USER:$SPLUNK_PASS" >/dev/null 2>&1 || true
done
"$SPLUNK" restart >/dev/null
for _ in $(seq 60); do rest /services/server/info -o /dev/null -w '%{http_code}' 2>/dev/null | grep -q 200 && break; sleep 5; done

echo "[2/4] load datasets (once)"
for ds in v1 v2 v3; do
  have="$(event_count "${INDEX[$ds]}")"; have="${have:-0}"
  if [[ "$have" == "0" ]]; then
    "$SPLUNK" add oneshot "$ROOT/data/$ds/auth.log" -index "${INDEX[$ds]}" -sourcetype sshd:auth \
      -host srv-app01 -auth "$SPLUNK_USER:$SPLUNK_PASS" >/dev/null
  elif [[ "$have" != "${EXPECT[$ds]}" ]]; then
    echo "  ${INDEX[$ds]} holds $have events, expected ${EXPECT[$ds]} or 0. Clean it first:"
    echo "  $SPLUNK stop && $SPLUNK clean eventdata -index ${INDEX[$ds]} -f && $SPLUNK start"
    exit 2
  fi
done
for ds in v1 v2 v3; do  # wait until indexing finished
  for _ in $(seq 60); do [[ "$(event_count "${INDEX[$ds]}")" == "${EXPECT[$ds]}" ]] && break; sleep 5; done
  n="$(event_count "${INDEX[$ds]}")"
  echo "  ${INDEX[$ds]}: $n events (expected ${EXPECT[$ds]})"
  [[ "$n" == "${EXPECT[$ds]}" ]] || { echo "  indexing incomplete or wrong; see LAB.md step 2"; exit 2; }
done

echo "[3/4] extract the [all_alerts] search from splunk/detections.spl"
ALL_ALERTS="$(python3 - "$ROOT/splunk/detections.spl" <<'PY'
import sys
text = open(sys.argv[1]).read().split("\n")
start = next(i for i, l in enumerate(text) if l.startswith("``` [all_alerts]"))
body = []
for line in text[start + 1:]:
    if not line.strip():
        break
    body.append(line)
print(" ".join(body))
PY
)"

echo "[4/4] run every dataset through Splunk and compare with the reference engine"
status=0
for ds in v1 v2 v3; do
  rest "/servicesNS/nobody/$APP/configs/conf-macros/ssh_auth" \
       --data-urlencode "definition=index=${INDEX[$ds]} sourcetype=\"sshd:auth\"" -o /dev/null
  search_csv "\`ssh_auth\` | stats count by EventType" > "$OUT/eventtype_counts_$ds.csv"
  search_csv "$ALL_ALERTS" > "$OUT/all_alerts_$ds.csv"
  echo "--- $ds"
  if python3 "$ROOT/tools/check_splunk_export.py" "$ROOT/data/$ds" "$OUT/all_alerts_$ds.csv" \
       | tee "$OUT/check_$ds.txt" | tail -n 2; then :; else status=1; fi
done
# leave the macro on v3, the dataset the dashboard screenshots should show
rest "/servicesNS/nobody/$APP/configs/conf-macros/ssh_auth" \
     --data-urlencode "definition=index=linux_v3 sourcetype=\"sshd:auth\"" -o /dev/null
"$SPLUNK" version > "$OUT/splunk_version.txt" 2>&1 || true
echo
[[ $status == 0 ]] && echo "PASS: Splunk matches the reference engine on v1, v2 and v3. Outputs in results/splunk/." \
                   || echo "FAIL on at least one dataset: read results/splunk/check_*.txt and LAB.md 'If the numbers differ'."
exit $status
