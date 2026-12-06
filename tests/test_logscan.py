"""Tests for scripts/logscan.py."""

import gzip
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "logscan.py"
spec = importlib.util.spec_from_file_location("logscan", SCRIPT)
logscan = importlib.util.module_from_spec(spec)
sys.modules["logscan"] = logscan  # dataclasses look the module up while it loads
spec.loader.exec_module(logscan)

NOW = datetime.fromisoformat("2026-12-06T15:30:00-06:00")

# Real lines from the lab (web1, OpenSSH 9.6, LogLevel VERBOSE), one block per case.
LAB_LOG = """\
2026-12-06T15:23:48.075658-06:00 web1 sshd[3101]: Connection from 172.30.0.91 port 39992 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:48.175051-06:00 web1 sshd[3101]: Invalid user baduser from 172.30.0.91 port 39992
2026-12-06T15:23:48.177000-06:00 web1 sshd[3101]: Connection closed by invalid user baduser 172.30.0.91 port 39992 [preauth]
2026-12-06T15:23:48.591636-06:00 web1 sshd[3103]: Connection from 172.30.0.92 port 58188 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:48.691906-06:00 web1 sshd[3103]: Failed publickey for akshayan from 172.30.0.92 port 58188 ssh2: ED25519 SHA256:IjyEGm987nay4nu3xZO2HKumEvv6lHOi76LsIqPrE8w
2026-12-06T15:23:48.696496-06:00 web1 sshd[3103]: Connection closed by authenticating user akshayan 172.30.0.92 port 58188 [preauth]
2026-12-06T15:23:49.107208-06:00 web1 sshd[3105]: Connection from 172.30.0.93 port 39030 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:49.214631-06:00 web1 sshd[3105]: Failed publickey for root from 172.30.0.93 port 39030 ssh2: ED25519 SHA256:3drxasNf2wvTT7c7LRTH9WazBskeoJt2VbpTMdQx3/g
2026-12-06T15:23:49.218897-06:00 web1 sshd[3105]: Connection closed by authenticating user root 172.30.0.93 port 39030 [preauth]
2026-12-06T15:23:49.607951-06:00 web1 sshd[3107]: Connection from 172.30.0.94 port 52998 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:49.708352-06:00 web1 sshd[3107]: Connection closed by authenticating user akshayan 172.30.0.94 port 52998 [preauth]
2026-12-06T15:23:50.139081-06:00 web1 sshd[3109]: Connection from 172.30.0.95 port 56590 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:50.139353-06:00 web1 sshd[3109]: Connection closed by 172.30.0.95 port 56590
2026-12-06T15:23:51.609609-06:00 web1 sshd[3110]: Connection from 172.30.0.96 port 58938 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:51.609865-06:00 web1 sshd[3110]: banner exchange: Connection from 172.30.0.96 port 58938: invalid format
2026-12-06T15:23:53.080970-06:00 web1 sshd[3111]: Connection from 172.30.0.90 port 60272 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:53.184581-06:00 web1 sshd[3111]: Failed publickey for akshayan from 172.30.0.90 port 60272 ssh2: ED25519 SHA256:jexDs/hfcwjI2QUE9xuEbPT1Or0t+R7ewHVVEUM5690
2026-12-06T15:23:53.189119-06:00 web1 sshd[3111]: Failed publickey for akshayan from 172.30.0.90 port 60272 ssh2: ED25519 SHA256:BUCaR+cm726UBh3vhB0ckvKoCZ7oUtAdCrpeXM9A1TA
2026-12-06T15:23:53.194429-06:00 web1 sshd[3111]: Failed publickey for akshayan from 172.30.0.90 port 60272 ssh2: ED25519 SHA256:YfCVbgZ1QOlDaIQWwV7w2ARr3u6XNk/ziunqk87I/lc
2026-12-06T15:23:53.199531-06:00 web1 sshd[3111]: error: maximum authentication attempts exceeded for akshayan from 172.30.0.90 port 60272 ssh2 [preauth]
2026-12-06T15:23:53.199792-06:00 web1 sshd[3111]: Disconnecting authenticating user akshayan 172.30.0.90 port 60272: Too many authentication failures [preauth]
2026-12-06T15:23:53.441366-06:00 web1 sshd[3113]: Accepted key ED25519 SHA256:uebg02pdxL00dhV+TXmgwf+czPmW+8wVRAgznAxKFBU found at /home/akshayan/.ssh/authorized_keys:1
2026-12-06T15:23:53.445598-06:00 web1 sshd[3113]: Accepted key ED25519 SHA256:uebg02pdxL00dhV+TXmgwf+czPmW+8wVRAgznAxKFBU found at /home/akshayan/.ssh/authorized_keys:1
2026-12-06T15:23:53.450983-06:00 web1 sshd[3113]: Accepted publickey for akshayan from 172.30.0.1 port 40432 ssh2: ED25519 SHA256:uebg02pdxL00dhV+TXmgwf+czPmW+8wVRAgznAxKFBU
2026-12-06T15:24:00.000000-06:00 web1 CRON[3120]: (root) CMD (/usr/local/sbin/server-backup -l -d /var/backups/server-backup)
"""


def invalid_user_lines(ip, count, start=NOW - timedelta(minutes=10), pid=5000):
    out = []
    for i in range(count):
        ts = (start + timedelta(seconds=i)).isoformat()
        out.append(f"{ts} web1 sshd[{pid + i}]: Invalid user admin{i} from {ip} port {40000 + i}")
        out.append(f"{ts} web1 sshd[{pid + i}]: Connection closed by invalid user admin{i} {ip} port {40000 + i} [preauth]")
    return out


def scan(text, now=NOW, window=timedelta(hours=1)):
    return logscan.scan_ssh(text.splitlines(), now - window, now)


class FakeStatvfs:
    def __init__(self, used_pct=10, inode_pct=10, files=1000):
        self.f_frsize, self.f_blocks = 4096, 1000
        self.f_bfree = self.f_bavail = 1000 - used_pct * 10
        self.f_files = files
        self.f_ffree = self.f_favail = files - inode_pct * files // 100


@pytest.fixture
def disk(monkeypatch):
    """Make every mount report the given use; call disk(used, inodes)."""
    def set_use(used=10, inodes=10, files=1000):
        monkeypatch.setattr(logscan.os, "statvfs", lambda m: FakeStatvfs(used, inodes, files))
    set_use()
    return set_use


def run_main(tmp_path, log_text, *args):
    log = tmp_path / "auth.log"
    log.write_text(log_text)
    return logscan.main(["--log", str(log), *map(str, args)], now=NOW)


# --- SSH parsing -------------------------------------------------------------

def test_lab_log_counts_connections_not_lines():
    r = scan(LAB_LOG)
    # .90 wrote 6 lines (3 failed keys) but it is one failed connection.
    assert r.failed == {f"172.30.0.{n}": 1 for n in (90, 91, 92, 93, 94)}
    assert r.failed_users["172.30.0.91"] == {"baduser"}
    assert r.failed_users["172.30.0.93"] == {"root"}
    assert r.scans == {"172.30.0.95": 1, "172.30.0.96": 1}
    assert r.accepted == {"akshayan": 1}
    assert r.lines == 24  # the CRON line is not counted


def test_logout_lines_from_the_session_child_are_not_scans():
    # Real lab lines: after "Accepted", sshd moves the session to a child with a new pid
    # (3113 -> 3125). pid 88's login was before the window. Neither is a scan.
    text = """\
2026-12-06T15:23:53.341270-06:00 web1 sshd[3113]: Connection from 172.30.0.1 port 40432 on 172.30.0.11 port 22 rdomain ""
2026-12-06T15:23:53.445536-06:00 web1 sshd[3113]: Postponed publickey for akshayan from 172.30.0.1 port 40432 ssh2 [preauth]
2026-12-06T15:23:53.450983-06:00 web1 sshd[3113]: Accepted publickey for akshayan from 172.30.0.1 port 40432 ssh2: ED25519 SHA256:uebg02pdxL00dhV+TXmgwf+czPmW+8wVRAgznAxKFBU
2026-12-06T15:23:53.535221-06:00 web1 sshd[3125]: Received disconnect from 172.30.0.1 port 40432:11: disconnected by user
2026-12-06T15:23:53.535264-06:00 web1 sshd[3125]: Disconnected from user akshayan 172.30.0.1 port 40432
2026-12-06T15:24:55.146278-06:00 web1 sshd[88]: Received disconnect from 172.30.0.1 port 56750:11: disconnected by user
2026-12-06T15:24:55.146442-06:00 web1 sshd[88]: Disconnected from user ubuntu 172.30.0.1 port 56750
2026-12-06T15:29:14.349042-06:00 web1 sshd[3154]: Starting session: command for ubuntu from 172.30.0.1 port 37714 id 0
2026-12-06T15:29:14.476894-06:00 web1 sshd[3154]: Close session: user ubuntu from 172.30.0.1 port 37714 id 0
"""
    r = scan(text)
    assert r.accepted == {"akshayan": 1}
    assert not r.scans and not r.failed


def test_preauth_disconnect_is_still_a_scan():
    text = "2026-12-06T15:00:00-06:00 h sshd[5]: Received disconnect from 192.0.2.50 port 9:11: Bye Bye [preauth]\n"
    assert scan(text).scans == {"192.0.2.50": 1}


def test_time_window():
    old = invalid_user_lines("10.0.0.1", 3, start=NOW - timedelta(hours=2))
    new = invalid_user_lines("10.0.0.2", 2, pid=6000)
    r = scan("\n".join(old + new))
    assert r.failed == {"10.0.0.2": 2}


def test_password_failures_ipv6_and_sshd_session():
    text = "\n".join([
        "2026-12-06T15:00:00-06:00 h sshd-session[7]: Failed password for invalid user oracle from 2001:db8::5 port 1 ssh2",
        "2026-12-06T15:00:01-06:00 h sshd-session[7]: Failed password for invalid user oracle from 2001:db8::5 port 1 ssh2",
        "2026-12-06T15:00:02-06:00 h sshd-session[7]: Connection closed by invalid user oracle 2001:db8::5 port 1 [preauth]",
        "2026-12-06T15:00:03-06:00 h sshd[8]: Failed password for root from 203.0.113.9 port 2 ssh2",
    ])
    r = scan(text)
    assert r.failed == {"2001:db8::5": 1, "203.0.113.9": 1}
    assert r.failed_users["2001:db8::5"] == {"oracle"}


def test_classic_timestamps_and_new_year():
    now = datetime.fromisoformat("2027-01-01T00:20:00-06:00")
    text = "\n".join([
        "Dec 31 23:50:00 h sshd[9]: Invalid user test from 198.51.100.7 port 3",
        "Dec 30 10:00:00 h sshd[10]: Invalid user old from 198.51.100.8 port 4",  # outside 1h
    ])
    r = scan(text, now=now)
    assert r.failed == {"198.51.100.7": 1}


def test_reused_pid_is_a_new_connection():
    text = "\n".join([
        '2026-12-06T15:00:00-06:00 h sshd[42]: Connection from 192.0.2.1 port 5 on 10.0.0.1 port 22 rdomain ""',
        "2026-12-06T15:00:01-06:00 h sshd[42]: Invalid user a from 192.0.2.1 port 5",
        '2026-12-06T15:10:00-06:00 h sshd[42]: Connection from 192.0.2.1 port 6 on 10.0.0.1 port 22 rdomain ""',
        "2026-12-06T15:10:01-06:00 h sshd[42]: Invalid user b from 192.0.2.1 port 6",
    ])
    assert scan(text).failed == {"192.0.2.1": 2}


def test_garbage_lines_are_ignored():
    r = scan("not a log line\n\n2026-13-45T99:00:00-06:00 h sshd[1]: Invalid user x from 1.2.3.4 port 1\n")
    assert r.lines == 0 and not r.failed


# --- thresholds and exit codes ------------------------------------------------

def test_ok_below_threshold(tmp_path, disk, capsys):
    assert run_main(tmp_path, "\n".join(invalid_user_lines("10.9.9.9", 9))) == logscan.OK
    assert capsys.readouterr().out.startswith("LOGSCAN OK - no problems")


def test_warning_at_threshold(tmp_path, disk, capsys):
    assert run_main(tmp_path, "\n".join(invalid_user_lines("10.9.9.9", 10))) == logscan.WARNING
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "LOGSCAN WARNING - 10.9.9.9 had 10 failed SSH logins"
    assert "<-- over the limit" in out


def test_max_failures_option(tmp_path, disk):
    assert run_main(tmp_path, LAB_LOG, "--max-failures", "1") == logscan.WARNING


@pytest.mark.parametrize("used, expected", [(79, logscan.OK), (80, logscan.WARNING),
                                            (89, logscan.WARNING), (90, logscan.CRITICAL)])
def test_disk_space_levels(tmp_path, disk, used, expected):
    disk(used=used)
    assert run_main(tmp_path, "") == expected


def test_inodes_count_too(tmp_path, disk, capsys):
    disk(used=10, inodes=95)
    assert run_main(tmp_path, "") == logscan.CRITICAL
    assert "/ inodes 95% used" in capsys.readouterr().out


def test_no_inode_limit_is_not_a_problem(tmp_path, disk, capsys):
    disk(used=10, files=0)
    assert run_main(tmp_path, "") == logscan.OK
    assert "inodes n/a" in capsys.readouterr().out


def test_worst_status_wins(tmp_path, disk):
    disk(used=95)
    assert run_main(tmp_path, LAB_LOG, "--max-failures", "1") == logscan.CRITICAL


def test_percent_rounds_up_like_df():
    assert logscan.pct(1, 199) == 1    # 0.5% shows as 1%
    assert logscan.pct(0, 100) == 0
    assert logscan.pct(0, 0) == 0


def test_unreadable_log_is_unknown(tmp_path, disk, capsys):
    rc = logscan.main(["--log", str(tmp_path / "missing.log")], now=NOW)
    assert rc == logscan.UNKNOWN
    assert "cannot read" in capsys.readouterr().out


def test_missing_mount_is_unknown(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("")
    rc = logscan.main(["--log", str(log), "--mount", str(tmp_path / "nope")], now=NOW)
    assert rc == logscan.UNKNOWN


@pytest.mark.parametrize("args", [["--since", "5x"], ["--since", "0m"], ["--bogus"]])
def test_bad_arguments_are_unknown_not_critical(args):
    with pytest.raises(SystemExit) as e:
        logscan.main(args, now=NOW)
    assert e.value.code == logscan.UNKNOWN


def test_reads_rotated_gz_logs_in_order(tmp_path, disk, capsys):
    old = tmp_path / "auth.log.2.gz"
    with gzip.open(old, "wt") as f:
        f.write("\n".join(invalid_user_lines("10.1.1.1", 4)) + "\n")
    cur = tmp_path / "auth.log"
    cur.write_text("\n".join(invalid_user_lines("10.1.1.1", 6, pid=7000)) + "\n")
    rc = logscan.main(["--log", str(old), "--log", str(cur)], now=NOW)
    assert rc == logscan.WARNING  # 4 + 6 = 10


def test_json_output(tmp_path, disk, capsys):
    assert run_main(tmp_path, LAB_LOG, "--json") == logscan.OK
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "OK"
    assert data["ssh"]["failed"]["172.30.0.90"] == {"connections": 1, "users": ["akshayan"]}
    assert data["ssh"]["accepted"] == {"akshayan": 1}
    assert data["disks"][0]["mount"] == "/"


# --- the real command ----------------------------------------------------------

def test_command_line_exit_code(tmp_path):
    """Runs the script as cron would (real clock, real disk)."""
    recent = datetime.now().astimezone() - timedelta(minutes=5)
    log = tmp_path / "auth.log"
    log.write_text("\n".join(invalid_user_lines("10.2.2.2", 3, start=recent)) + "\n")
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--log", str(log), "--mount", str(tmp_path),
         "--max-failures", "3", "--disk-warn", "100", "--disk-crit", "101"],
        capture_output=True, text=True,
    )
    assert r.returncode == logscan.WARNING, r.stdout + r.stderr
    assert r.stdout.startswith("LOGSCAN WARNING - 10.2.2.2 had 3 failed SSH logins")

