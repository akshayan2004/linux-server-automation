#!/usr/bin/env python3
"""logscan: flag SSH brute-force attempts and filling disks, with an alerting exit code.

Reads sshd lines from the auth log, groups them by sshd process (one process =
one connection), and counts per source IP:
  - failed logins: connections that tried a user name and never got in
  - scans: connections that closed before trying any user (port scanners)
It also checks space and inode use on each mount point, the same way `df` does.

Exit codes follow the Nagios plugin convention, so any monitoring tool can use them:
  0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (could not read a log or mount point)

Standard library only: runs on the python3 every Ubuntu server already has.
"""

from __future__ import annotations

import argparse
import gzip
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta

OK, WARNING, CRITICAL, UNKNOWN = 0, 1, 2, 3
STATUS_NAMES = {OK: "OK", WARNING: "WARNING", CRITICAL: "CRITICAL", UNKNOWN: "UNKNOWN"}
AUTH_LOG = "/var/log/auth.log"
ROTATED_AUTH_LOG = "/var/log/auth.log.1"  # read first (older) when it exists

# rsyslog on Ubuntu 24.04 writes RFC 3339 time stamps; older setups use "Dec  6 00:52:49".
_TAIL = r"\s+(?P<host>\S+)\s+(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
RFC3339_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))" + _TAIL
)
CLASSIC_LINE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)" + _TAIL)
# OpenSSH 9.8+ logs connections from "sshd-session" instead of "sshd".
SSHD_PROGS = {"sshd", "sshd-session"}

IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
NEW_CONNECTION = re.compile(rf"^Connection from {IP} port \d+")
ACCEPTED = re.compile(rf"^Accepted \S+ for (?P<user>\S+) from {IP} port")
# Each of these means the client tried to log in as a user.
LOGIN_TRIED = [
    re.compile(rf"^Invalid user (?P<user>\S*) from {IP} port"),
    re.compile(rf"^Failed \S+ for (?:invalid user )?(?P<user>\S*) from {IP} port"),
    re.compile(rf"(?:invalid|authenticating) user (?P<user>\S*) {IP} port"),
    re.compile(rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S*) from {IP}"),
]
# After a login, sshd hands the session to a child process with a NEW pid, so the
# logout lines arrive without the login before them. They are not scans.
AFTER_LOGIN = re.compile(
    r"^(?:Disconnected from user |Starting session: |Close session: "
    r"|Received disconnect from (?!.*\[preauth\]$))"
)
# Any other line naming the client, e.g. "Connection closed by IP port N".
ANY_IP = re.compile(rf"(?:from|by) {IP} port \d+")


@dataclass
class Connection:
    ip: str | None = None
    users: set[str] = field(default_factory=set)
    accepted_user: str | None = None
    logged_in: bool = False  # saw lines that only a logged-in session writes


@dataclass
class SshReport:
    accepted: Counter = field(default_factory=Counter)  # user -> logins
    failed: Counter = field(default_factory=Counter)  # ip -> failed connections
    failed_users: dict[str, set[str]] = field(default_factory=dict)  # ip -> users tried
    scans: Counter = field(default_factory=Counter)  # ip -> connections with no user tried
    lines: int = 0  # sshd lines inside the window


def parse_line(line: str, now: datetime):
    """Return (timestamp, prog, pid, message), or None if it isn't a syslog line."""
    m = RFC3339_LINE.match(line)
    if m:
        try:
            ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        m = CLASSIC_LINE.match(line)
        if not m:
            return None
        try:
            ts = datetime.strptime(f"{now.year} {m['ts']}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        ts = ts.replace(tzinfo=now.tzinfo)
        if ts > now + timedelta(days=1):  # no year in the line: "Dec 31" read in January
            ts = ts.replace(year=now.year - 1)
    return ts, m["prog"], m["pid"], m["msg"]


def scan_ssh(lines, since: datetime, now: datetime) -> SshReport:
    """Group sshd lines by process (= one connection) and classify each connection."""
    report = SshReport()
    conns: dict[str | None, Connection] = {}
    order: list[Connection] = []
    for line in lines:
        parsed = parse_line(line.rstrip("\n"), now)
        if not parsed:
            continue
        ts, prog, pid, msg = parsed
        if prog not in SSHD_PROGS or ts < since:
            continue
        report.lines += 1
        new = NEW_CONNECTION.match(msg)
        if new or pid not in conns:  # "Connection from" also covers a reused pid
            conns[pid] = Connection()
            order.append(conns[pid])
        conn = conns[pid]
        if new:
            conn.ip = new["ip"]
        elif ok := ACCEPTED.match(msg):
            conn.ip, conn.accepted_user = ok["ip"], ok["user"]
        elif AFTER_LOGIN.match(msg):
            conn.logged_in = True
        elif tried := next((m for p in LOGIN_TRIED if (m := p.search(msg))), None):
            conn.ip = tried["ip"]
            conn.users.add(tried["user"] or "(empty)")
        elif other := ANY_IP.search(msg):
            conn.ip = other["ip"]

    for conn in order:
        if conn.ip is None or (conn.logged_in and not conn.accepted_user):
            continue
        if conn.accepted_user:
            report.accepted[conn.accepted_user] += 1
        elif conn.users:
            report.failed[conn.ip] += 1
            report.failed_users.setdefault(conn.ip, set()).update(conn.users)
        else:
            report.scans[conn.ip] += 1
    return report


def read_lines(paths):
    """Yield the lines of each log in order; .gz logs are read compressed."""
    for path in paths:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            yield from f


def pct(used: int, avail: int) -> int:
    """Percent used, rounded up, like df (blocks reserved for root don't count as free)."""
    total = used + avail
    return math.ceil(used * 100 / total) if total else 0


def check_disk(mount: str) -> dict:
    st = os.statvfs(mount)
    space = pct((st.f_blocks - st.f_bfree) * st.f_frsize, st.f_bavail * st.f_frsize)
    # Some filesystems (btrfs) have no inode limit and report f_files = 0.
    inodes = pct(st.f_files - st.f_ffree, st.f_favail) if st.f_files else None
    return {"mount": mount, "space_pct": space, "inodes_pct": inodes}


def parse_window(text: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([smhd])", text)
    if not m or int(m[1]) == 0:
        raise argparse.ArgumentTypeError("use a number and a unit, like 30m, 1h or 7d")
    unit = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[m[2]]
    return timedelta(**{unit: int(m[1])})


def window_name(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    for size, unit in ((86400, "d"), (3600, "h"), (60, "m")):
        if secs % size == 0:
            return f"{secs // size}{unit}"
    return f"{secs}s"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse exits 2 on bad arguments, which would read as CRITICAL. Use UNKNOWN.
        self.print_usage(sys.stderr)
        self.exit(UNKNOWN, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    p = Parser(description=__doc__.split("\n")[0])
    p.add_argument("--log", action="append", metavar="PATH",
                   help=f"auth log to read, repeatable (default {AUTH_LOG}, "
                        "plus auth.log.1 when present)")
    p.add_argument("--since", type=parse_window, default=parse_window("60m"), metavar="WINDOW",
                   help="only look at the last WINDOW, e.g. 60m or 24h (default 60m)")
    p.add_argument("--max-failures", type=int, default=10, metavar="N",
                   help="WARNING when one IP has N or more failed logins (default 10)")
    p.add_argument("--mount", action="append", metavar="PATH",
                   help="mount point to check, repeatable (default /)")
    p.add_argument("--disk-warn", type=int, default=80, metavar="PCT",
                   help="WARNING at this %% of space or inodes used (default 80)")
    p.add_argument("--disk-crit", type=int, default=90, metavar="PCT",
                   help="CRITICAL at this %% (default 90)")
    p.add_argument("--top", type=int, default=10, metavar="N", help="IPs to list (default 10)")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--syslog", action="store_true",
                   help="also log the result to syslog with a matching priority (for cron)")
    return p


def evaluate(ssh: SshReport | None, disks: list[dict], args) -> tuple[int, list[str]]:
    """Overall status, and one line per problem found."""
    status, problems = OK, []
    if ssh is not None:
        for ip, n in ssh.failed.most_common():
            if n >= args.max_failures:
                status = max(status, WARNING)
                problems.append(f"{ip} had {n} failed SSH logins")
    for d in disks:
        for what in ("space", "inodes"):
            used = d[f"{what}_pct"]
            if used is None:
                continue
            if used >= args.disk_crit:
                level = CRITICAL
            elif used >= args.disk_warn:
                level = WARNING
            else:
                continue
            status = max(status, level)
            problems.append(f"{d['mount']} {what} {used}% used")
    return status, problems


def render_text(status, problems, ssh, disks, args) -> str:
    out = [f"LOGSCAN {STATUS_NAMES[status]} - " + ("; ".join(problems) or "no problems")]
    if ssh is not None:
        accepted = ", ".join(f"{u} {n}" for u, n in ssh.accepted.most_common()) or "none"
        out.append(f"SSH, last {window_name(args.since)} ({ssh.lines} sshd lines):")
        out.append(f"  accepted logins: {sum(ssh.accepted.values())} ({accepted})")
        out.append(f"  failed logins:   {sum(ssh.failed.values())} from {len(ssh.failed)} IPs")
        for ip, n in ssh.failed.most_common(args.top):
            flag = "  <-- over the limit" if n >= args.max_failures else ""
            users = ",".join(sorted(ssh.failed_users[ip]))
            out.append(f"    {ip:<20} {n:>5}  users: {users}{flag}")
        out.append(f"  scans (no login tried): {sum(ssh.scans.values())} from {len(ssh.scans)} IPs")
    out.append(f"Disk (warn {args.disk_warn}%, crit {args.disk_crit}%):")
    for d in disks:
        inodes = "n/a" if d["inodes_pct"] is None else f"{d['inodes_pct']}%"
        out.append(f"  {d['mount']:<20} space {d['space_pct']}%  inodes {inodes}")
    return "\n".join(out)


def render_json(status, problems, ssh, disks) -> str:
    data: dict = {"status": STATUS_NAMES[status], "problems": problems, "disks": disks}
    if ssh is not None:
        data["ssh"] = {
            "lines": ssh.lines,
            "accepted": dict(ssh.accepted),
            "failed": {ip: {"connections": n, "users": sorted(ssh.failed_users[ip])}
                       for ip, n in ssh.failed.most_common()},
            "scans": dict(ssh.scans),
        }
    return json.dumps(data, indent=2)


def to_syslog(status: int, summary: str) -> None:
    import syslog  # Unix only; imported here so everything else runs anywhere

    priority = {OK: syslog.LOG_INFO, WARNING: syslog.LOG_WARNING,
                CRITICAL: syslog.LOG_CRIT, UNKNOWN: syslog.LOG_ERR}[status]
    syslog.openlog("logscan", 0, syslog.LOG_DAEMON)
    syslog.syslog(priority, summary)
    syslog.closelog()


def main(argv=None, now: datetime | None = None) -> int:
    args = build_parser().parse_args(argv)
    now = now or datetime.now().astimezone()
    errors = []

    if args.log:
        logs = args.log
    else:
        logs = ([ROTATED_AUTH_LOG] if os.path.exists(ROTATED_AUTH_LOG) else []) + [AUTH_LOG]
    ssh = None
    try:
        ssh = scan_ssh(read_lines(logs), now - args.since, now)
    except OSError as e:
        errors.append(f"cannot read {e.filename}: {e.strerror}")

    disks = []
    for mount in args.mount or ["/"]:
        try:
            disks.append(check_disk(mount))
        except OSError as e:
            errors.append(f"cannot check {mount}: {e.strerror}")

    status, problems = evaluate(ssh, disks, args)
    if errors:
        status, problems = UNKNOWN, errors + problems

    print(render_json(status, problems, ssh, disks) if args.json
          else render_text(status, problems, ssh, disks, args))
    if args.syslog:
        to_syslog(status, f"{STATUS_NAMES[status]}: " + ("; ".join(problems) or "no problems"))
    return status


if __name__ == "__main__":
    sys.exit(main())
