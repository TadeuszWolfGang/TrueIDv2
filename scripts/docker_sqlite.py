"""Runs inside the disposable SQLite container. No network, secrets or host bind mounts."""
from collections import namedtuple
from contextlib import closing
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import time

DATA = Path("/data")
DB = DATA / "net-identity.db"
APP_USER = 65532  # distroless nonroot, same as the image's /app/data
FileIdentity = namedtuple("FileIdentity", "device inode size mtime_ns ctime_ns")


def identity(info):
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("Unsafe SQLite database or sidecar")
    return FileIdentity(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def file_set(path):
    files = {}
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            files[suffix] = identity(os.lstat(str(path) + suffix))
        except FileNotFoundError:
            pass
    return files


def copy_stopped_file(source, target, expected, deadline):
    # Refuse a replaced file and never chase a growing journal.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src, open(target, "xb") as dst:
        if identity(os.fstat(fd)) != expected:
            raise RuntimeError("Offline source changed during backup")
        remaining = expected.size
        while remaining:
            if time.monotonic() > deadline:
                raise TimeoutError("SQLite backup did not finish in five minutes")
            chunk = src.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise RuntimeError("Offline source changed during backup")
            dst.write(chunk)
            remaining -= len(chunk)


def copy_stopped(source, target, before, deadline):
    # Recover in place in the private snapshot. SQLite rebuilds the WAL
    # index there even if the read-only source lost its -shm in a crash.
    # Allow for checkpointing the journal into the main file.
    files = {suffix: info for suffix, info in before.items() if suffix != "-shm" and info.size}
    if "-wal" in files and "-journal" in files:
        raise RuntimeError("Conflicting SQLite journals")
    required = sum(info.size * (2 if suffix else 1) for suffix, info in files.items())
    if shutil.disk_usage(target.parent).free < required:
        raise RuntimeError("Insufficient space for offline SQLite backup")
    for suffix, info in files.items():
        copy_stopped_file(str(source) + suffix, str(target) + suffix, info, deadline)
    if file_set(source) != before:
        raise RuntimeError("Offline source changed during backup")


def backup(source, target, output, *, offline=False):
    # Do not use immutable=1 on the live source. Committed rows may be in WAL.
    before = file_set(source)
    if "" not in before or not before[""].size:
        raise RuntimeError("Missing or empty TrueID database")
    if file_set(target):
        raise RuntimeError("Expected an unused snapshot path")
    deadline = time.monotonic() + 300

    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise TimeoutError("SQLite backup did not finish in five minutes")

    if offline:
        copy_stopped(source, target, before, deadline)
    else:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(target)) as dst:
                src.backup(dst, pages=512, progress=progress)
    # SQLite copies the WAL flag. Publish a portable single-file snapshot
    # that does not need to create sidecars on read-only storage.
    with closing(sqlite3.connect(target)) as dst:
        dst.execute("PRAGMA user_version").fetchone()  # Recover any hot journal first.
        if dst.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
            raise RuntimeError("Cannot create standalone SQLite snapshot")
    # Some VFS implementations retain an unused shared-memory index in
    # scratch storage. Never stream any sidecars to the host.
    if file_set(target).keys() & {"-wal", "-journal"}:
        raise RuntimeError("Snapshot still has a journal")
    with target.open("rb") as stream:
        shutil.copyfileobj(stream, output)


def restore(expected_digest):
    if any(DATA.iterdir()):
        raise RuntimeError("Recovery volume is not empty")
    candidate = DATA / ".restoring"
    with candidate.open("xb") as stream:
        shutil.copyfileobj(sys.stdin.buffer, stream)
        stream.flush()
        os.fsync(stream.fileno())
    with candidate.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected_digest:
            raise RuntimeError("Recovery transfer checksum mismatch")
    with closing(sqlite3.connect(candidate.as_uri() + "?immutable=1", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("Recovery integrity check failed")
    candidate.rename(DB)
    os.chown(DB, APP_USER, APP_USER)
    os.chown(DATA, APP_USER, APP_USER)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] in (["backup"], ["backup-offline"]):
        backup(DB, Path("/tmp/snapshot.db"), sys.stdout.buffer, offline=sys.argv[1] == "backup-offline")
    elif len(sys.argv) == 3 and sys.argv[1] == "restore":
        restore(sys.argv[2])
    else:
        sys.exit("Invalid maintenance command")
