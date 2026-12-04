#!/usr/bin/env bash
# Fetch the real SSH logs used by benchmark/real_data.py from Loghub.
# They are NOT redistributed in this repo. Loghub licence: "freely available for
# research or academic work ... refer to the loghub repository URL
# (https://github.com/logpai/loghub) and cite the loghub paper":
#   Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large
#   Collection of System Log Datasets for AI-driven Log Analytics. ISSRE, 2023.
set -euo pipefail
dest="$(cd "$(dirname "$0")/.." && pwd)/data/real"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/logpai/loghub.git "$tmp/loghub"
git -C "$tmp/loghub" sparse-checkout set OpenSSH Linux
mkdir -p "$dest"
cp "$tmp/loghub/OpenSSH/OpenSSH_2k.log" "$dest/loghub_openssh_2k.log"   # lab OpenSSH server, Dec 10 (year not logged)
cp "$tmp/loghub/Linux/Linux_2k.log"     "$dest/loghub_linux_2k.log"     # Linux server, Jun-Jul 2005
cp "$tmp/loghub/LICENSE"                "$dest/LOGHUB_LICENSE"
echo "fetched into $dest"
