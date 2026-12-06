"""Tests for scripts/backup.sh. Each test runs the real script on temp folders."""

import fcntl
import hashlib
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "backup.sh"
OLD = ["20240101T000000Z", "20240102T000000Z", "20240103T000000Z", "20240104T000000Z"]


def run(*args):
    return subprocess.run(
        ["bash", str(SCRIPT), *map(str, args)], capture_output=True, text=True
    )


def backups(dest, name="t"):
    return sorted(p.name for p in dest.glob(f"{name}-*.tar.gz"))


def members(archive):
    with tarfile.open(archive) as tar:
        return {m.name for m in tar.getmembers()}


@pytest.fixture
def src(tmp_path):
    root = tmp_path / "src"
    (root / "sub").mkdir(parents=True)
    (root / "a.txt").write_text("alpha\n")
    (root / "sub" / "b.txt").write_text("beta\n")
    (root / "sub" / "skip.tmp").write_text("scratch\n")
    return root


@pytest.fixture
def dest(tmp_path):
    return tmp_path / "backups"


def fake_old_backups(dest, name="t", stamps=OLD):
    dest.mkdir(parents=True, exist_ok=True)
    for s in stamps:
        (dest / f"{name}-{s}.tar.gz").write_bytes(b"old")
        (dest / f"{name}-{s}.tar.gz.sha256").write_text("x\n")


def test_backup_has_the_files_and_a_valid_checksum(src, dest):
    r = run("-d", dest, "-n", "t", src)
    assert r.returncode == 0, r.stderr
    [archive] = backups(dest)
    rel = str(src).lstrip("/")
    assert {f"{rel}/a.txt", f"{rel}/sub/b.txt"} <= members(dest / archive)
    assert not any(m.startswith("/") for m in members(dest / archive))
    digest, fname = (dest / f"{archive}.sha256").read_text().split()
    assert fname == archive
    assert digest == hashlib.sha256((dest / archive).read_bytes()).hexdigest()
    assert not list(dest.glob("*.part*"))


def test_excludes(src, dest):
    assert run("-d", dest, "-n", "t", "-x", "*.tmp", src).returncode == 0
    names = members(dest / backups(dest)[0])
    assert not any(n.endswith(".tmp") for n in names)
    assert any(n.endswith("b.txt") for n in names)


def test_exclude_by_absolute_path(src, dest):
    assert run("-d", dest, "-n", "t", "-x", src / "sub", src).returncode == 0
    names = members(dest / backups(dest)[0])
    assert not any("/sub" in n for n in names)
    assert any(n.endswith("a.txt") for n in names)


def test_dest_inside_source_is_not_backed_up(src):
    dest = src / "backups"
    assert run("-d", dest, "-n", "t", src).returncode == 0
    names = members(dest / backups(dest)[0])
    assert not any("/backups" in n for n in names)


def test_rotation_keeps_newest_and_ignores_other_files(src, dest):
    fake_old_backups(dest)
    fake_old_backups(dest, name="other")        # another backup set
    (dest / "t-manual.tar.gz").write_bytes(b"x")  # not a timestamped backup
    r = run("-d", dest, "-n", "t", "-k", "3", src)
    assert r.returncode == 0, r.stderr
    kept = backups(dest)
    assert len(kept) == 4  # 3 rotated + t-manual
    assert "t-manual.tar.gz" in kept
    assert f"t-{OLD[1]}.tar.gz" not in kept and f"t-{OLD[2]}.tar.gz" in kept
    assert not (dest / f"t-{OLD[0]}.tar.gz.sha256").exists()  # checksum goes too
    assert len(backups(dest, "other")) == len(OLD)


def test_failed_run_writes_nothing_and_deletes_nothing(src, dest):
    fake_old_backups(dest)
    locked = src / "sub" / "secret"
    locked.write_text("no read\n")
    locked.chmod(0)
    try:
        r = run("-d", dest, "-n", "t", "-k", "1", src)
    finally:
        locked.chmod(0o600)
    assert r.returncode == 1
    assert "tar failed" in r.stderr
    assert backups(dest) == [f"t-{s}.tar.gz" for s in OLD]  # no rotation
    assert not list(dest.glob("*.part*"))


def test_second_run_while_locked_exits_3(src, dest):
    dest.mkdir()
    with open(dest / ".t.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = run("-d", dest, "-n", "t", src)
    assert r.returncode == 3
    assert backups(dest) == []


def test_verify_finds_a_corrupted_backup(src, dest):
    assert run("-d", dest, "-n", "t", src).returncode == 0
    assert run("-V", "-d", dest, "-n", "t").returncode == 0
    archive = dest / backups(dest)[0]
    data = bytearray(archive.read_bytes())
    data[len(data) // 2] ^= 0xFF
    archive.write_bytes(bytes(data))
    r = run("-V", "-d", dest, "-n", "t")
    assert r.returncode == 1
    assert f"BAD {archive.name}" in r.stderr


def test_verify_reports_a_missing_checksum(src, dest):
    assert run("-d", dest, "-n", "t", src).returncode == 0
    (dest / f"{backups(dest)[0]}.sha256").unlink()
    r = run("-V", "-d", dest, "-n", "t")
    assert r.returncode == 1 and "MISSING checksum" in r.stderr


@pytest.mark.parametrize(
    "args",
    [
        [],                           # no dest
        ["-d", "D"],                  # no source
        ["-d", "D", "-k", "0", "S"],  # keep must be >= 1
        ["-d", "D", "-k", "x", "S"],
        ["-d", "D", "-n", "a/b", "S"],
        ["-d", "D", "-q", "S"],       # unknown option
    ],
)
def test_usage_errors_exit_2(args, tmp_path):
    args = [str(tmp_path / a) if a in ("D", "S") else a for a in args]
    assert run(*args).returncode == 2


def test_missing_source_fails(dest, tmp_path):
    r = run("-d", dest, "-n", "t", tmp_path / "nope")
    assert r.returncode == 1 and "source not found" in r.stderr


def test_refuses_whole_root(dest):
    r = run("-d", dest, "-n", "t", "/")
    assert r.returncode == 1 and "refusing" in r.stderr
