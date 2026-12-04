#!/usr/bin/env bash
# Pull the honeypot's JSON logs to this machine and score them.
#   bash deploy/honeypot/collect.sh <user>@<vm-ip> [admin-port]
set -euo pipefail
host="$1"; port="${2:-22222}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
dest="$root/data/honeypot/$(date -u +%Y%m%d)"
mkdir -p "$dest"
scp -P "$port" "$host:/home/cowrie/cowrie/var/log/cowrie/cowrie.json*" "$dest/"
cat "$dest"/cowrie.json* > "$dest/all.json"
echo "collected $(grep -c 'cowrie.login' "$dest/all.json") login events into $dest"
python3 "$root/benchmark/real_data.py" "$dest/all.json::honeypot"
python3 "$root/tools/build_blocklist.py" "$dest/all.json" --holdout 0.5 --min-sources 2
