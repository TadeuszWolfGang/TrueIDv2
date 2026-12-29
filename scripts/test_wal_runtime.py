"""Exercise the engine's default SQLite journal on disposable Linux fixtures."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc_exercise as rc


SEED = 32
WRITERS = 4
PER_WRITER = 96
BATCH = WRITERS * PER_WRITER
TOTAL = SEED + 2 * BATCH
# These ties exposed different UTC index keys in older backup readers.
TIES = [(46, 230500, "231"), (0, 19500, "020"), (7, 500, "001"), (59, 999500, "999")]


def verify(server, frames, count):
    rc.verify(server, count, count)
    integrity = server.sql("PRAGMA integrity_check")
    assert integrity == [("ok",)], (sqlite3.sqlite_version, integrity[:10])
    rows = server.sql("SELECT CAST(windows_record_id AS INTEGER), agent_delivery_id, ip, user "
                      "FROM events ORDER BY 1")
    assert rows == [(i, frames[i][1], rc.address(i), f"user{i}") for i in range(1, count + 1)]
    keys = server.sql("SELECT timestamp, timestamp_utc FROM events WHERE "
                      "CAST(windows_record_id AS INTEGER) BETWEEN 1 AND 4 ORDER BY CAST(windows_record_id AS INTEGER)")
    assert len(keys) == len(TIES)
    for (raw, key), (second, micros, millis) in zip(keys, TIES):
        stamp = datetime.fromisoformat(raw)
        assert (stamp.second, stamp.microsecond) == (second, micros)
        assert key == f"{stamp:%Y-%m-%dT%H:%M:%S}.{millis}Z", (raw, key)
    rc.page(server, count, 1)


def wait_for_publication(server):
    rc.fixture.eventually(lambda: not server.sql("SELECT 1 FROM publication_outbox LIMIT 1"), timeout=60)


def checkpoint(server):
    wal = Path(f"{server.db}-wal")
    wait_for_publication(server)

    def truncated():
        return (server.sql("PRAGMA wal_checkpoint(TRUNCATE)") == [(0, 0, 0)]
                and (not wal.exists() or wal.stat().st_size == 0))

    rc.fixture.eventually(truncated, timeout=15)


def concurrent_snapshot(server, frames, snapshot):
    """Keep the original read transaction open while two batches commit."""
    gate = Barrier(WRITERS + 1, timeout=30)

    def writer(index):
        with rc.feed() as send:
            for base in (SEED, SEED + BATCH):
                gate.wait()
                for i in range(base + 1 + index, base + BATCH + 1, WRITERS):
                    send(i, i, saved=frames[i])
                gate.wait()

    totals = []

    def probe(base):
        page = server.api("/api/v1/mappings?active=true&per_page=20&page=1")
        assert base <= page["total"] <= base + BATCH and len(page["data"]) == 20
        assert all(rc.address(int(row["selected_user"].removeprefix("user"))) == row["ip"]
                   for row in page["data"])
        totals.append(page["total"])

    def progress(_status, remaining, _pages):
        if remaining and not totals:
            # The first batch must commit between the first and last backup steps.
            gate.wait()
            probe(SEED)
            gate.wait()
            gate.wait()  # Start the second batch while the copy continues.

    with closing(sqlite3.connect(server.db.as_uri() + "?mode=ro", uri=True)) as reader:
        reader.execute("BEGIN")
        query = "SELECT count(*) FROM events"
        assert reader.execute(query).fetchone() == (SEED,)
        with ThreadPoolExecutor(max_workers=WRITERS) as pool:
            jobs = [pool.submit(writer, index) for index in range(WRITERS)]
            try:
                with closing(sqlite3.connect(snapshot)) as target:
                    reader.backup(target, pages=8, progress=progress)
                assert totals, "backup finished without an intermediate step"
                probe(SEED + BATCH)
                gate.wait()
                for job in jobs:
                    job.result(timeout=30)
            finally:
                gate.abort()
        assert reader.execute(query).fetchone() == (SEED,)
        assert server.sql(query) == [(TOTAL,)]
        busy, pages, copied = server.sql("PRAGMA wal_checkpoint(PASSIVE)")[0]
        assert busy == 0 and pages > copied, (busy, pages, copied)
        retained = Path(f"{server.db}-wal").stat().st_size
        assert retained > 32
    # The pinned reader is gone, but publishing the last batch can still
    # hold a transaction. Measure reuse only after those writes have drained.
    # Do not force any checkpoint or change journal settings here.
    wal = Path(f"{server.db}-wal")
    pending = server.sql("SELECT count(*) FROM publication_outbox")[0][0]
    wait_for_publication(server)
    drained = wal.stat().st_size
    for attempt in range(1, 4):
        server.cookies.clear()
        server.api("/api/auth/login", {"username": "admin", "password": server.password})
        if wal.stat().st_size <= 16 * 1024**2:
            break
        time.sleep(0.25)
    reused = wal.stat().st_size
    rc.report("wal_reuse", pinned_wal_bytes=retained, pending_at_release=pending,
              drained_wal_bytes=drained, writes_after_drain=attempt, reused_wal_bytes=reused)
    assert reused <= 16 * 1024**2, reused
    checkpoint(server)
    rc.report("wal_snapshot", writers=WRITERS, api_totals=totals, receipts=TOTAL,
              backup_rows=SEED, pinned_wal_bytes=retained, uncheckpointed_pages=pages - copied,
              truncated_wal_bytes=0)


def crash_after_ack(server, frames):
    """Crash the only service with the database open, immediately after an ACK."""
    with subprocess.Popen([rc.fixture.ROOT / "bin/trueid-engine"], cwd=server.path, env=server.env) as proc:
        try:
            rc.fixture.eventually(lambda: server.request("/engine/metrics", port=8080)[0] == 200)
            checkpoint(server)
            i = TOTAL + 1
            with rc.feed() as send:
                send(i, i, saved=frames[i])
                proc.kill()
                assert proc.wait(timeout=10) == -signal.SIGKILL
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)

    wal_bytes = Path(f"{server.db}-wal").stat().st_size
    assert wal_bytes > 32
    # Negative control only. With every service stopped, prove the last ACK
    # is missing from a main-file-only copy. Restart from the untouched pair.
    incomplete = server.path / "missing-wal.db"
    shutil.copyfile(server.db, incomplete)
    with closing(sqlite3.connect(incomplete)) as db:
        assert db.execute("SELECT count(*) FROM events").fetchone() == (TOTAL,)
    return wal_bytes


def exercise(path):
    server = rc.Trial(path)
    server.env.pop("TRUEID_SQLITE_JOURNAL_MODE", None)
    frames = {i: rc.observation(i, i) for i in range(1, TOTAL + 3)}
    minute = datetime.now(timezone.utc) - timedelta(minutes=1)
    for i, (second, micros, _) in enumerate(TIES, 1):
        frames[i] = rc.observation(i, i, minute.replace(second=second, microsecond=micros).isoformat())
    backup = path / "snapshot.db"
    assert not server.db.exists()
    with server.start():
        assert server.sql("PRAGMA journal_mode") == [("wal",)]
        with rc.feed() as send:
            for i in range(1, SEED + 1):
                send(i, i, saved=frames[i])
        concurrent_snapshot(server, frames, backup)
        verify(server, frames, TOTAL)

    server.cookies.clear()
    crash_bytes = crash_after_ack(server, frames)
    with server.start():
        assert server.sql("PRAGMA journal_mode") == [("wal",)]
        verify(server, frames, TOTAL + 1)  # Must survive before the first retry.
        with rc.feed() as send:
            for i in (TOTAL + 1, TOTAL + 2):  # Exact replay, then a new delivery.
                send(i, i, saved=frames[i])
        verify(server, frames, TOTAL + 2)
        checkpoint(server)

    # Boot both binaries on the independent online backup without bootstrap credentials.
    server.cookies.clear()
    server.db = backup
    server.env.update(DATABASE_URL=f"sqlite://{backup}?mode=rw")
    server.env.pop("TRUEID_ADMIN_PASS")
    with server.start():
        assert server.sql("PRAGMA journal_mode") == [("wal",)]
        verify(server, frames, SEED)
        checkpoint(server)
    # The operator can opt out with both services stopped. Switching the
    # same file back to the default must preserve the recovered snapshot.
    for expected in ("delete", "wal"):
        server.cookies.clear()
        if expected == "delete":
            server.env["TRUEID_SQLITE_JOURNAL_MODE"] = expected
        else:
            server.env.pop("TRUEID_SQLITE_JOURNAL_MODE")
        with server.start():
            assert server.sql("PRAGMA journal_mode") == [(expected,)]
            verify(server, frames, SEED)
    invalid = subprocess.run(
        [rc.fixture.ROOT / "bin/trueid-engine"], cwd=path, timeout=12, capture_output=True,
        env=dict(server.env, TRUEID_SQLITE_JOURNAL_MODE="off"))
    assert invalid.returncode != 0 and b"TRUEID_SQLITE_JOURNAL_MODE" in invalid.stderr + invalid.stdout
    assert server.sql("PRAGMA journal_mode") == [("wal",)]
    return dict(journal="wal", offline_roundtrip=True, invalid_mode_rejected=True,
                crash_wal_bytes=crash_bytes, restored=SEED,
                recovered_before_replay=TOTAL + 1, after_replay_and_new=TOTAL + 2)


def deadline(_signal, _frame):
    raise TimeoutError("WAL runtime drill exceeded its deadline")


if __name__ == "__main__":
    if not __debug__ or not rc.REVISION or not rc.REPORT.is_dir() or (rc.REPORT / "status.json").exists():
        raise SystemExit("use a fresh /report, TEST_REVISION and enabled assertions")
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(240)
    start = time.monotonic()
    rc.report("starting", case="wal_runtime")
    try:
        with TemporaryDirectory() as work:
            result = exercise(Path(work))
    except BaseException as exc:
        rc.report("failed", case="wal_runtime", reason=type(exc).__name__)
        raise
    finally:
        signal.alarm(0)
    rc.report("wal_runtime_pass", elapsed_s=round(time.monotonic() - start, 3), **result)
