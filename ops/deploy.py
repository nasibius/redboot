"""Local, root-owned deployment controller. Never run checkout code as root."""

import fcntl
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = "https://github.com/nasibius/redboot.git"
UNIT = "redboot.service"
BASE = Path("/opt/redboot")
CURRENT = BASE / "current"
RELEASES = BASE / "releases"
DATA = Path("/var/lib/redboot")
STATE = Path("/var/lib/redboot-deploy")
PENDING = STATE / "pending"
FAILED = STATE / "failed"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def head():
    result = run(
        "git",
        "ls-remote",
        "--exit-code",
        REPO,
        "refs/heads/main",
        user="redboot-build",
        group="redboot-build",
        extra_groups=[],
        env={"HOME": "/nonexistent", "GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=30,
        cwd="/",
    )
    sha, ref = result.stdout.split()
    if ref != "refs/heads/main" or not re.fullmatch("[a-f0-9]{40}", sha):
        raise ValueError("Unexpected GitHub ref")
    return sha


def build(sha):
    folder = Path(tempfile.mkdtemp(prefix=f"{sha}-", dir=RELEASES))
    try:
        shutil.chown(folder, user="redboot-build", group="redboot-build")
        folder.chmod(0o755)
        run(
            "systemd-run",
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--uid=redboot-build",
            "--gid=redboot-build",
            f"--working-directory={folder}",
            "-p",
            "ProtectHome=true",
            "-p",
            "ProtectSystem=strict",
            "-p",
            f"ReadWritePaths={folder}",
            "-p",
            "PrivateTmp=true",
            "-p",
            "PrivateDevices=true",
            "-p",
            "NoNewPrivileges=true",
            "-p",
            "RestrictSUIDSGID=true",
            "-p",
            "RuntimeMaxSec=480",
            "-p",
            "MemoryMax=400M",
            "-p",
            "TasksMax=64",
            "-p",
            "CPUQuota=70%",
            "/bin/bash",
            "/usr/local/lib/redboot/build-release.sh",
            REPO,
            sha,
        )
    except BaseException:
        shutil.rmtree(folder)
        raise
    return folder


def point_to(folder):
    link = BASE / ".next"
    link.unlink(missing_ok=True)
    link.symlink_to(folder)
    link.replace(CURRENT)


def write_state(path, value):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(value)
    tmp.replace(path)


def snapshot(path):
    # Read SQLite as the worker account. Include committed WAL pages in the snapshot.
    with path.open("xb") as out:
        run(
            "/usr/bin/python3",
            "-I",
            "-c",
            """import sqlite3,sys
db=sqlite3.connect('file:subscribers.db?mode=ro',uri=True)
if db.execute('pragma quick_check').fetchone()!=('ok',):
    raise RuntimeError('SQLite integrity check failed')
db.execute('select count(*) from subscribers').fetchone()
sys.stdout.buffer.write(db.serialize())
""",
            cwd=DATA,
            user="redboot",
            group="redboot",
            extra_groups=[],
            stdout=out,
            timeout=30,
        )
        out.flush()
        os.fsync(out.fileno())


def restore(backup):
    with tempfile.NamedTemporaryFile(dir=DATA, delete=False) as tmp, backup.open("rb") as src:
        shutil.copyfileobj(src, tmp)
        tmp.flush()
        os.fsync(tmp.fileno())
        shutil.chown(tmp.name, user="redboot", group="redboot")
    for suffix in ("-shm", "-wal", "-journal"):
        (DATA / ("subscribers.db" + suffix)).unlink(missing_ok=True)
    os.replace(tmp.name, DATA / "subscribers.db")


def start_worker():
    run("systemctl", "reset-failed", UNIT)
    run("systemctl", "start", UNIT)  # Type=notify waits for Telegram polling
    pid = run(
        "systemctl", "show", "-p", "MainPID", "--value", UNIT, capture_output=True, text=True
    ).stdout.strip()
    time.sleep(5)
    run("systemctl", "is-active", "--quiet", UNIT)
    if pid == "0" or os.readlink(f"/proc/{pid}/cwd") != str(CURRENT.readlink()):
        raise RuntimeError("Worker did not stay up on the selected release")


def recover():
    old, name = PENDING.read_text().splitlines()
    print("Recovering previous release", old)
    run("systemctl", "stop", UNIT)
    if name:
        point_to(RELEASES / old)
        restore(STATE / name)
    start_worker()
    PENDING.unlink()


def activate(folder):
    old = CURRENT.readlink().name
    backup = STATE / f"snapshot-{time.time_ns()}.db"
    write_state(PENDING, old + "\n\n")
    try:
        run("systemctl", "stop", UNIT)
        snapshot(backup)
        write_state(PENDING, old + "\n" + backup.name + "\n")
        point_to(folder)
        start_worker()
        PENDING.unlink()
    except BaseException:
        recover()
        raise


def prune():
    for path in sorted(STATE.glob("snapshot-*.db"), reverse=True)[7:]:
        path.unlink()
    inactive = [d for d in RELEASES.iterdir() if d != CURRENT.readlink()]
    for path in sorted(inactive, key=lambda d: d.stat().st_mtime, reverse=True)[2:]:
        shutil.rmtree(path)


def deploy(bootstrap=False):
    if PENDING.exists():
        recover()
    if bootstrap != (not CURRENT.is_symlink()):
        raise RuntimeError("Use --prepare only for initial provisioning")
    sha = head()
    if not bootstrap and CURRENT.readlink().name.startswith(sha + "-"):
        return
    if FAILED.exists() and FAILED.read_text() == sha and time.time() - FAILED.stat().st_mtime < 900:
        print("Waiting before retrying", sha)
        return
    print("Building", sha)
    folder = None
    try:
        folder = build(sha)
        if head() != sha:
            print("Superseded before activation", sha)
            shutil.rmtree(folder)
            return
        if bootstrap:
            point_to(folder)
        else:
            activate(folder)
    except BaseException:
        write_state(FAILED, sha)
        if (
            folder
            and not PENDING.exists()
            and CURRENT.is_symlink()
            and folder != CURRENT.readlink()
        ):
            shutil.rmtree(folder)
        raise
    FAILED.unlink(missing_ok=True)
    print("Prepared" if bootstrap else "Activated", sha)
    prune()


if __name__ == "__main__":
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy(sys.argv[1:] == ["--prepare"])
