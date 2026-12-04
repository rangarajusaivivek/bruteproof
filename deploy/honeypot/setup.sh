#!/usr/bin/env bash
# One-time setup of a reject-all Cowrie SSH honeypot on a fresh Ubuntu 22.04/24.04
# or Debian 12 cloud VM. Read docs/honeypot.md first. Run as root:
#   sudo ADMIN_PORT=22222 bash setup.sh
#
# What it does:
#   1. Moves YOUR admin sshd to $ADMIN_PORT, key-only (it refuses to continue
#      unless you already have an authorized key, so you can't lock yourself out).
#   2. Installs Cowrie (pinned release) as an unprivileged user.
#   3. Writes a userdb that accepts nothing, so no attacker ever gets a shell.
#   4. Redirects port 22 -> 2222 and starts Cowrie under systemd.
set -euo pipefail
ADMIN_PORT="${ADMIN_PORT:-22222}"
COWRIE_TAG="${COWRIE_TAG:-v3.1.10}"
HERE="$(cd "$(dirname "$0")" && pwd)"

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)"; exit 1; }
admin_user="${SUDO_USER:-}"
[[ -n "$admin_user" && -s "/home/$admin_user/.ssh/authorized_keys" ]] || {
  echo "refusing: no ~/.ssh/authorized_keys for the sudo user. Set up key login first."; exit 1; }

echo "[1/4] admin sshd -> port $ADMIN_PORT, keys only"
cat > /etc/ssh/sshd_config.d/00-admin.conf <<CFG
Port $ADMIN_PORT
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
CFG
sshd -t
if systemctl list-unit-files | grep -q '^ssh.socket'; then   # Ubuntu 22.10+ socket activation
  mkdir -p /etc/systemd/system/ssh.socket.d
  printf "[Socket]\nListenStream=\nListenStream=%s\n" "$ADMIN_PORT" > /etc/systemd/system/ssh.socket.d/port.conf
  systemctl daemon-reload && systemctl restart ssh.socket
fi
systemctl restart ssh || systemctl restart sshd
echo "    >>> In a SECOND terminal, confirm: ssh -p $ADMIN_PORT $admin_user@<this-ip>"
read -r -p "    Admin login on port $ADMIN_PORT works? [yes/no] " ok
[[ "$ok" == "yes" ]] || { echo "stopping here; fix admin access first"; exit 1; }

echo "[2/4] install Cowrie $COWRIE_TAG"
apt-get update -qq && apt-get install -y -qq git python3-venv python3-dev libssl-dev libffi-dev build-essential iptables
id cowrie &>/dev/null || adduser --disabled-password --gecos "" cowrie
sudo -u cowrie bash -c "
  cd ~ && [ -d cowrie ] || git clone -q --branch $COWRIE_TAG --depth 1 https://github.com/cowrie/cowrie.git
  cd cowrie && python3 -m venv ../cowrie-env && ../cowrie-env/bin/pip -q install --upgrade pip && ../cowrie-env/bin/pip -q install -e ."

echo "[3/4] reject-all config"
install -o cowrie -g cowrie -m 0644 "$HERE/cowrie.cfg" /home/cowrie/cowrie/etc/cowrie.cfg
pw="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf "# reject-all: no guess can match\nnot-a-real-account:x:%s\n" "$pw" > /home/cowrie/cowrie/etc/userdb.txt
chown cowrie:cowrie /home/cowrie/cowrie/etc/userdb.txt

echo "[4/4] port 22 -> 2222, systemd"
iptables -t nat -C PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222 2>/dev/null ||
  iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables-persistent && netfilter-persistent save
cat > /etc/systemd/system/cowrie.service <<UNIT
[Unit]
Description=Cowrie SSH honeypot (reject-all)
After=network-online.target
[Service]
User=cowrie
WorkingDirectory=/home/cowrie/cowrie
Environment=PATH=/home/cowrie/cowrie-env/bin:/usr/bin:/bin
Environment=COWRIE_STDOUT=yes
ExecStart=/home/cowrie/cowrie-env/bin/cowrie start
Restart=on-failure
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable --now cowrie
sleep 5 && systemctl --no-pager status cowrie | head -5
echo "done. Logs: /home/cowrie/cowrie/var/log/cowrie/cowrie.json*  (collect with collect.sh)"
