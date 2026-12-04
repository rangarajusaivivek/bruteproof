# One-week SSH honeypot: score the rules on attacks nobody designed

The synthetic datasets prove the logic; they can't prove the rules work on attackers
the generator never imagined. This runbook puts a **reject-all Cowrie honeypot** on a
small cloud VM for a week and scores every rule on what arrives.

## Why "reject-all" (found by testing, not assumed)

Cowrie's default user database accepts almost any password. Tested locally: only
`root/root` and `root/123456` failed; `root/admin`, `admin/admin`, `ubnt/ubnt` and every
later guess succeeded. Bots that get in on their first or second try stop guessing, so a
default honeypot records post-login behaviour and very little brute-force.

`setup.sh` installs a userdb that accepts **nothing** (one non-existent account with a
random 43-character password). The honeypot then behaves like a hardened server:
campaigns run their full course, and every attempt is a failed login. Because nobody
ever reaches the fake shell, Cowrie never fetches attackers' malware, which removes the
main operational risk of running a honeypot. Tested locally with Cowrie 3.1.10: every
guess fails, JSON logging works in systemd foreground mode, and `sshwatch.py` parses the
output and fires.

## Before you start

- **Use a separate cloud account or project** with nothing else in it and no credentials on
  the VM. Treat the VM as hostile from day one.
- **Check your provider's acceptable-use policy** for honeypots. Most allow them, but it is
  your account.
- **Restrict the admin port** (22222) to your own IP in the provider's firewall or security
  group. Leave port 22 open to the world: that's the point.
- **The data is sensitive.** Attacker IPs and the passwords they tried can identify
  compromised machines and people. Keep the raw logs private. Publish counts and rates,
  as `benchmark/real_data.py` does, never raw IPs.
- Smallest VM size is plenty (Cowrie uses well under 512 MB). Ubuntu 22.04/24.04 or Debian 12.

## Steps

```bash
# on the VM, as your sudo user, with key login already working on port 22
git clone <your repo> && cd brute-force-detection
sudo ADMIN_PORT=22222 bash deploy/honeypot/setup.sh
#   -> moves YOUR sshd to 22222 (key-only) and waits until you confirm you can log in there
#   -> installs Cowrie v3.1.10 as user 'cowrie', reject-all userdb, port 22 -> 2222, systemd

# from your laptop, any time (daily is good)
bash deploy/honeypot/collect.sh you@<vm-ip> 22222
```

`collect.sh` copies the JSON logs into `data/honeypot/<date>/` (git-ignored), then runs:
- `benchmark/real_data.py <file>::honeypot`: every rule set and every defence (fail2ban default/strict,
  this project, +strike-3) scored on the week, with every source counted as an attacker.
- `tools/build_blocklist.py --holdout 0.5`: learns attacker usernames from the first half of the
  week and measures coverage on the second half. That is the honest way to grow the dictionary list.

## What to look for after a week

| Question | Where | Why it matters |
|---|---|---|
| What share of sources stay under 5 attempts? | `attempts_per_attacker_source` | the per-IP blind spot, measured on your own traffic |
| Does v3 flag more sources than v1? | `detection` | the main claim of the project, tested on undesigned attacks |
| Do the distributed rules fire, and on what? | `alerts_by_rule` | botnets vs many unrelated bots hitting `root` at once: read the alerts and decide which it is |
| How much of the dictionary does the shipped list cover? | `dictionary_rule` | 64% on the 2015 Loghub server; a week of your own data should raise it |
| fail2ban vs this project, attempts blocked | `response` | the headline comparison, on real traffic |

What a honeypot can't tell you: false positives. Nobody legitimate logs in to a honeypot,
so false-positive rates still come from the synthetic benign scenarios and from running
`sshwatch.py` in monitor mode on a real server (`docs/deploy.md`).

## Shutting down

```bash
sudo systemctl disable --now cowrie
# then destroy the VM; don't keep a honeypot running unattended
```
