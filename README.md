# Linux Server Automation Toolkit

[![CI](https://github.com/akshayan2004/linux-server-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/akshayan2004/linux-server-automation/actions/workflows/ci.yml)

Ansible roles and scripts that take a fresh Ubuntu 24.04 server to a hardened, backed-up,
monitored state in one run, and can safely run again any number of times. A separate
verify playbook checks the result on the live server, and CI rebuilds a 3-server lab
and runs everything on every push.

**Headline:** setting up one fresh server took **8 min 45 s by hand** following a written
runbook, and **77-123 s with Ansible** (about 4-7x faster). Re-running it on a configured
server takes about 25 s and changes nothing. Both setups pass the same 41-check verify playbook.

## What it sets up

| Role | What it does |
|---|---|
| `common` | Base packages, timezone, NTP, rsyslog, journald size cap, unattended security upgrades |
| `users` | Admin accounts, SSH keys and sudo from a list in the inventory |
| `ssh_hardening` | sshd drop-in: no root login, keys only (no passwords), limited auth tries and grace time, verbose logging. Validated with `sshd -t` before reload, and the effective config is checked after |
| `firewall` | ufw: deny incoming, allow and rate-limit SSH. Web servers open 80/443; the database server allows PostgreSQL (5432) only from the web servers |
| `fail2ban` | sshd jail in aggressive mode, bans that get longer for repeat offenders, trusted admin addresses ignored |
| `backup` | `scripts/backup.sh` run nightly by cron: tar + gzip, SHA-256 checksum, rotation, lock against overlapping runs, weekly verify of every backup |
| `logscan` | `scripts/logscan.py` run hourly by cron: failed SSH logins and port scans per IP, disk space and inode use. Nagios-style exit codes (0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN) and warnings in syslog |

Role order matters: admin keys go in before passwords are turned off, and SSH is
allowed before the firewall turns on, so a run doesn't lock the admin out.

## Results

Measured on 2026-12-08 on the same fresh lab server (`web3`, see
[docs/manual-setup.md](docs/manual-setup.md)):

| Setup of one fresh server | Time |
|---|---|
| By hand, following the runbook, until verify passes | 8 min 45 s (1 verify run) |
| Ansible `make apply`, two fresh trials | 77 s and 123 s (34 changes, 0 failures) |
| Ansible re-run on the configured server | 24-29 s, 0 changes |
| `make verify` | 15 s, 0 failures |

Most of the Ansible time is `apt` downloading packages, which is why the two trials differ.
The full lab (3 servers in parallel) has applied in 1 min 16 s to 2 min 15 s.

Other checks:
- **44 unit tests** (pytest) for the two scripts, built from real sshd log lines from the lab.
- **ansible-lint** production profile and **shellcheck** pass with no warnings.
- **Idempotence:** `make idempotence` re-runs the playbook and fails, listing the tasks,
  if anything changes.
- **Drift:** after breaking a server on purpose (firewall disabled, an unknown SSH key
  added, fail2ban stopped, backup folder opened up, a config file that turns passwords back
  on), verify caught each one with a clear message and the next apply fixed it. The
  password case makes the apply fail on purpose, so it can't be missed.
- **Security behaviour tested from other containers:** wrong key, password and root logins
  are all refused; the database port is closed to everything but the web servers; the
  6th SSH connection in 30 s is refused; fail2ban bans after 3 failed connections, and
  logscan reports the same 3.

## The test lab

Instead of VMs, the "servers" are Docker containers running systemd and sshd, built to look
like a fresh cloud VM (default `ubuntu` user, passwordless sudo, SSH key injected). They reset
in seconds and run the same way in GitHub Actions.

```
web1  127.0.0.1:2221   172.30.0.11
web2  127.0.0.1:2222   172.30.0.12
db1   127.0.0.1:2223   172.30.0.21
```

Problems found along the way: privileged containers share the host's kernel, so a few
things a server normally does reach the host instead.
- `timedatectl set-timezone` pushed the timezone into the kernel and shifted the host clock
  by 6 hours. The `common` role sets the timezone by file instead.
- `systemd-binfmt` cleared every binfmt_misc entry when a container stopped, which broke
  running Windows programs from WSL. The lab image masks it, and `systemd-sysctl` too.
- rsyslog was reading the host's kernel log. It is turned off in containers only.

## How to run

Requires Linux or WSL 2 (Ubuntu 24.04 tested), Docker, Python 3.10+ and `make`.

```bash
python3 -m venv ~/.venvs/ansible
~/.venvs/ansible/bin/pip install -r requirements.txt

make up            # make the lab SSH keys, build and start web1, web2, db1
make apply         # configure every server (LIMIT=web1 for one host or group)
make idempotence   # apply again, fail if anything changed
make verify        # check the end state, changes nothing
make test          # shellcheck + pytest for scripts/
make lint          # ansible-lint
make down          # remove the lab
```

On Windows with Docker Desktop, the Makefile uses `docker.exe` when plain `docker` isn't
available in WSL.

To use it on real servers, write an inventory with your hosts in the `web` and `db` groups
(each with `lab_ip`, its private address, used for the database firewall rule), put your admins and their public keys in `users_list` and your admin IPs in `admin_sources`
(`inventory/group_vars/all.yml`), then run `ansible-playbook -i your-inventory.yml
playbooks/site.yml`. Test it on a throwaway server first.

## Manual setup runbook

[docs/manual-setup.md](docs/manual-setup.md) does everything the playbook does to one web
server as plain shell commands, then checks the server with the same verify playbook. It
is how the manual time above was measured, and it shows what each role does by hand.

## What's in the repo

```
playbooks/       site.yml (apply), verify.yml (check the end state)
roles/           common, users, ssh_hardening, firewall, fail2ban, backup, logscan
                 each with tasks/verify.yml, the checks for that role
scripts/         backup.sh, logscan.py (installed on the servers by their roles)
tests/           pytest for both scripts, idempotence.sh
inventory/       dev.yml (the 3-server lab), manual.yml (web3, for the timing), group_vars
targets/         Dockerfile for the lab servers
docs/            manual-setup.md
.github/         CI: lint and tests, then build the lab, apply, idempotence, verify
```

## Limitations

- Accounts or firewall rules removed from the lists are not removed from the server;
  they have to be marked absent.
- The default `ubuntu` user keeps passwordless sudo.
- Backups stay on the same disk; there is no off-site copy.
- Tested on Ubuntu 24.04 only.
