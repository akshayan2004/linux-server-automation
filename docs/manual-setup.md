# Manual setup runbook (one server, by hand)

Everything `playbooks/site.yml` does to one web server, written as shell commands.
It is used to measure how long the same setup takes by hand versus with Ansible.
When it's done, the server is checked with the **same** verify playbook the
automated servers must pass, so both setups are held to the same standard.

The target is `web3`, a fresh lab server (same image as web1/web2/db1) at
`127.0.0.1:2224`, lab address `172.30.0.13`.

## 0. Before the timer (not timed)

From WSL, in the repo folder:

```bash
make up                                   # builds the image + lab network (web1, web2, db1)
docker.exe rm -f lsa-web3 2>/dev/null     # start from a fresh server
docker.exe run -d --name lsa-web3 --hostname web3 --privileged \
  --tmpfs /run --tmpfs /run/lock --network lsa_lab --ip 172.30.0.13 \
  -p 2224:22 lsa-target:24.04

O="-o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR"
until ssh $O -i ~/.ssh/lsa_dev -p 2224 ubuntu@127.0.0.1 true; do sleep 1; done
```

Open a second WSL terminal in the repo folder and run the `O=...` line there too.
Rules while timing: follow the steps in order, fix your own mistakes (they count),
and write down anything that went wrong.

---

**Start the timer now.**

## 1. Copy the scripts and the admin's public key to the server

Terminal 2 (WSL):

```bash
scp $O -i ~/.ssh/lsa_dev -P 2224 scripts/backup.sh scripts/logscan.py \
  ~/.ssh/lsa_admin.pub ubuntu@127.0.0.1:/tmp/
```

Terminal 1, log in to the server (stay logged in for steps 2-8):

```bash
ssh $O -i ~/.ssh/lsa_dev -p 2224 ubuntu@127.0.0.1
```

## 2. Base packages, timezone, logging, automatic updates

```bash
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl git htop \
  jq less lsof tmux unzip vim cron logrotate tzdata rsyslog systemd-timesyncd unattended-upgrades
```

Timezone. **Do not use `timedatectl` here:** the lab shares the host's kernel, and
timedatectl would shift the host's clock (see the project notes). Set it by file:

```bash
sudo ln -sf /usr/share/zoneinfo/America/Regina /etc/localtime
echo America/Regina | sudo tee /etc/timezone
```

Stop rsyslog reading the host's kernel log (container only), then services:

```bash
sudo sed -i 's/^module(load="imklog"/#&/' /etc/rsyslog.conf
sudo systemctl restart rsyslog
sudo systemctl enable --now cron rsyslog
sudo systemctl enable systemd-timesyncd     # won't start in a container, by design
```

Persistent journal, capped at 200 MB:

```bash
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=persistent\nSystemMaxUse=200M\n' \
  | sudo tee /etc/systemd/journald.conf.d/50-size-cap.conf
sudo systemctl restart systemd-journald
```

Daily security updates, no automatic reboot:

```bash
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
sudo tee /etc/apt/apt.conf.d/52unattended-upgrades-local >/dev/null <<'EOF'
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-Time "03:30";
Unattended-Upgrade::SyslogEnable "true";
EOF
```

## 3. Admin account with SSH key and sudo

```bash
sudo groupadd admins
echo '%admins ALL=(ALL:ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/admins
sudo chmod 0440 /etc/sudoers.d/admins
sudo visudo -cf /etc/sudoers.d/admins            # must say "parsed OK"

sudo useradd -m -s /bin/bash -c "Akshayan Manoharan" -G admins akshayan
sudo passwd -l akshayan                          # no password: key login only
sudo install -d -m 0700 -o akshayan -g akshayan /home/akshayan/.ssh
sudo install -m 0600 -o akshayan -g akshayan /tmp/lsa_admin.pub /home/akshayan/.ssh/authorized_keys
```

Test it **before** turning passwords off. Terminal 2, must print `root`:

```bash
ssh $O -i ~/.ssh/lsa_admin -p 2224 akshayan@127.0.0.1 sudo -n whoami
```

## 4. SSH hardening

```bash
sudo tee /etc/ssh/sshd_config.d/10-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
LogLevel VERBOSE
EOF
sudo sshd -t && sudo systemctl reload ssh       # check the config, then reload
sudo sshd -T | grep -E '^(permitrootlogin|passwordauthentication|maxauthtries|loglevel) '
```

Terminal 2, the admin login still works (prints `root`):

```bash
ssh $O -i ~/.ssh/lsa_admin -p 2224 akshayan@127.0.0.1 sudo -n whoami
```

## 5. Firewall (ufw)

Trusted SSH rule first (all lab traffic arrives from the Docker gateway), then the
rest, and only then turn the firewall on:

```bash
sudo apt-get install -y ufw
sudo ufw allow from 172.30.0.1 to any port 22 proto tcp comment 'ssh trusted'
sudo ufw limit 22/tcp comment ssh
sudo ufw allow 80/tcp comment http
sudo ufw allow 443/tcp comment https
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw default deny routed
sudo ufw logging low
sudo ufw --force enable
sudo ufw status verbose
```

## 6. fail2ban

```bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban nftables
sudo systemctl disable nftables          # its config flushes every rule, ufw's included

sudo tee /etc/fail2ban/jail.d/hardening.local >/dev/null <<'EOF'
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 172.30.0.1
maxretry = 5
findtime = 10m
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w

[sshd]
enabled = true
mode = aggressive
EOF
printf '[Definition]\nallowipv6 = auto\n' | sudo tee /etc/fail2ban/fail2ban.d/allowipv6.local

sudo fail2ban-client --test              # must end with "OK: configuration test is successful"
sudo systemctl enable fail2ban
sudo systemctl restart fail2ban
sudo fail2ban-client status sshd
```

## 7. Nightly backups

```bash
sudo install -o root -g root -m 0755 /tmp/backup.sh /usr/local/sbin/server-backup
sudo install -d -o root -g root -m 0700 /var/backups/server-backup

sudo tee /etc/cron.d/server-backup >/dev/null <<'EOF'
38 2 * * * root /usr/local/sbin/server-backup -l -d /var/backups/server-backup -k 7 /etc /home /root >/dev/null 2>&1
38 3 * * 0 root /usr/local/sbin/server-backup -l -V -d /var/backups/server-backup >/dev/null 2>&1
EOF
sudo chmod 0644 /etc/cron.d/server-backup
```

(Minute 38 is the one Ansible picks for `web3`; verify checks it.)

## 8. Hourly log scan

```bash
sudo install -o root -g root -m 0755 /tmp/logscan.py /usr/local/sbin/logscan

sudo tee /etc/cron.d/logscan >/dev/null <<'EOF'
44 * * * * root /usr/local/sbin/logscan --since 60m --syslog --max-failures 10 --disk-warn 80 --disk-crit 90 --mount / >/dev/null 2>&1
EOF
sudo chmod 0644 /etc/cron.d/logscan
sudo /usr/local/sbin/logscan            # one run by hand: prints a report
```

Log out of the server (`exit`).

## 9. Check with the verify playbook

Terminal 2:

```bash
ANSIBLE_INVENTORY=inventory/manual.yml make verify
```

If a check fails, fix it on the server and run verify again.

**Stop the timer when verify passes.**

---

## Results

| | |
|---|---|
| Date | 2026-12-08 |
| Total time, start to verify passing | 8 min 45 s |
| Verify runs needed | 1 (`ok=51 failed=0`) |
| Mistakes made and fixed (what) | Ran `fail2ban-client status sshd` before fail2ban had created its socket, fixed by waiting a few seconds and running it again |
| Ansible on the same fresh server | `make apply` 77 s and 123 s (two fresh trials, `changed=34 failed=0`); re-run 24-29 s `changed=0`; verify 15 s |

The comparison number (Ansible on the same fresh server) is measured after this, with
`docker.exe rm -f lsa-web3`, the `docker.exe run` line from step 0, and
`ANSIBLE_INVENTORY=inventory/manual.yml make apply`.
