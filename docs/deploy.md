# Running sshwatch on a real host

`sshwatch.py` runs the same eight validated rules live. It needs Python 3.11+
and nothing else. **It never blocks anything unless you pass `--enforce`.**

## 1. Watch only (start here, for a week)

```bash
# auth.log hosts
sudo python3 sshwatch.py --follow /var/log/auth.log --config sshwatch.json --out /var/log/sshwatch.jsonl

# journald-only hosts (Debian 12+, recent Kali/Ubuntu)
journalctl -fu ssh -o short-iso | sudo python3 sshwatch.py - --config sshwatch.json --out /var/log/sshwatch.jsonl
```

Leave it running in monitor mode for a week and read `/var/log/sshwatch.jsonl`.
Every alert you would not have wanted blocked is a tuning input. Add the source
to `never_block` or `spray_allowlist`, or the user's usual IPs to the known-sources
file. This is the "monitor-only first" step from the v1 report, made concrete.

## 2. Config

Copy `sshwatch.example.json` to `sshwatch.json` and set:

| Key | What to put there |
|---|---|
| `spray_allowlist` | Your VPN / NAT egress IPs. Many users behind one address look like a spray. |
| `never_block` | Every network you must never lock yourself out of: RFC 1918 and your admin IPs. |
| `deny_valid_usernames` | `["root"]` if `PermitRootLogin no`. Then any external root attempt is an attacker, on the first try. |
| `known_sources_file` | JSON `{"user": ["ip", ...]}` of each user's usual external IPs, from your VPN or IdP logs. Downgrades "login after failures" from those IPs to a ticket. |
| `strike` | Optional `{"failures": 3, "window_s": 3600}`: block an **external** source after 3 failures in an hour unless it is in the user's known history. Measured: closes the slow-compromise gap (0 of 3 compromises across 200 seeds, 0 legitimate logins denied). It depends on the history file: without one, a remote user who mistypes three times gets blocked. Leave it off until `known_sources_file` is populated. |
| `thresholds` | Any `RuleConfig` field. Defaults are the validated values. |

## 3. Enforce with nftables (optional)

```bash
sudo nft add table inet sshwatch
sudo nft add set inet sshwatch blocklist '{ type ipv4_addr; flags timeout; timeout 24h; }'
sudo nft add chain inet sshwatch input '{ type filter hook input priority -10; }'
sudo nft add rule inet sshwatch input tcp dport 22 ip saddr @blocklist drop

sudo python3 sshwatch.py --follow /var/log/auth.log --config sshwatch.json \
  --block-cmd "nft add element inet sshwatch blocklist { {ip} }" --enforce
```

Safety properties (unit-tested in `tests/test_v3.py`):
- The command runs without a shell, so `{ip}` is substituted into argv, never into a shell string.
- Anything that doesn't parse as an IP address is refused, so `1.2.3.4;rm -rf /` never reaches the command.
- Internal, allowlisted and `never_block` addresses are never blocked.
- Only per-source rules trigger a block. The distributed rules (botnet, proxy spray) alert,
  because blocking one proxy IP out of thousands does nothing.
  The fix for those is turning off password auth for external sources (step 4).

## 4. The control that makes most of this moot

The strongest response to every attack in this repo is `PasswordAuthentication no`
for external sources (keys or certificates only), with MFA on the VPN. Brute-force
then can't succeed, whatever the rate. sshwatch remains useful as the detector that
tells you *who* is trying and *whether anything got in*: the success-after-failure
rules are about valid accounts, which outlive any password policy.

## systemd unit

```ini
# /etc/systemd/system/sshwatch.service
[Unit]
Description=sshwatch SSH brute-force detection
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/sshwatch/sshwatch.py --follow /var/log/auth.log --config /opt/sshwatch/sshwatch.json --out /var/log/sshwatch.jsonl
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log/sshwatch.jsonl

[Install]
WantedBy=multi-user.target
```

State is in memory. A restart forgets the open windows, which costs at most one
window's worth of detection.
