"""Run packaged TrueID on synthetic data inside a network-isolated Linux container."""
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
import argparse
import hashlib
import json
import math
import os
import secrets
import signal
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_audit as fixture

REPORT = Path("/report")
PREVIOUS = Path("/previous")
CLOCK = time.monotonic
REVISION = os.environ.get("TEST_REVISION")


def report(stage, **fields):
    data = dict(stage=stage, utc=datetime.now(timezone.utc).isoformat(),
                revision=REVISION, **fields)
    line = json.dumps(data, sort_keys=True)
    with (REPORT / "measurements.jsonl").open("a") as out:
        print(line, file=out)
    tmp = REPORT / "status.tmp"
    tmp.write_text(line + "\n")
    tmp.replace(REPORT / "status.json")
    print(line, flush=True)


def pct(ms, p):
    return round(sorted(ms)[math.ceil(len(ms) * p / 100) - 1], 3)


def usage(pid):
    parts = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    rss = int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    return (int(parts[11]) + int(parts[12])) / os.sysconf("SC_CLK_TCK"), rss


def database_bytes(db):
    size = db.stat().st_size
    for sidecar in db.parent.glob(db.name + "-*"):
        try:
            size += sidecar.stat().st_size
        except FileNotFoundError:
            pass  # The writer removes its journal at commit.
    return size


@contextmanager
def observe(server):
    stop = threading.Event()
    pids = server.pids
    before = [usage(pid)[0] for pid in pids]
    start = CLOCK()
    values = {}
    peak = 0

    def sample():
        nonlocal peak
        while not stop.is_set():
            peak = max(peak, sum(usage(pid)[1] for pid in pids))
            stop.wait(0.1)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    try:
        yield values
    finally:
        stop.set()
        sampler.join()
        seconds = CLOCK() - start
        after = [usage(pid) for pid in pids]
        cpu = sum(row[0] - first for row, first in zip(after, before))
        values.update(duration_s=round(seconds, 3), cpu_pct_one_core=round(cpu*100/seconds, 2),
                      peak_rss_mib=round(max(peak,sum(x[1] for x in after))/2**20, 2), end_rss_mib=round(sum(x[1] for x in after)/2**20, 2),
                      sqlite_mib=round(database_bytes(server.db)/2**20, 2))


class Trial(fixture.Server):
    def __init__(self, path):
        super().__init__(path)
        self.env["RUST_LOG"] = "warn"
        self.pids = []

    @contextmanager
    def process(self, name):
        with super().process(name) as process:
            self.pids.append(process.pid)
            try:
                yield process
            finally:
                self.pids.remove(process.pid)


def address(i):
    return f"10.80.{i // 256}.{i % 256}"


def observation(i, seq, source_time=None):
    token = secrets.token_hex(16)
    obs = dict(agent="release-fixture", kind="ad", event_id=4624, record_id=seq,
               user=f"user{i}", ip=address(i), source_time=source_time or datetime.now(timezone.utc).isoformat())
    event = json.dumps(dict(outcome="success", observation=obs))
    payload = f"TrueID-Agent: DELIVERY1 {token} TrueID-Agent: WINDOWS {event}".encode()
    return payload, token


@contextmanager
def feed():
    ctx = ssl.create_default_context(cafile=fixture.TLS / "ca.pem")
    ctx.load_cert_chain(fixture.TLS / "client.pem", fixture.TLS / "client-key.pem")
    with socket.create_connection((fixture.LOCAL, 5615), timeout=30) as raw:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(raw, server_hostname="trueid.example.test") as sock, sock.makefile("rb") as stream:
            def write(i, seq, saved=None):
                payload, token = saved or observation(i, seq)
                start = CLOCK()
                sock.sendall(str(len(payload)).encode() + b" " + payload + b"\n")
                reply = stream.readline(64)
                if not reply:
                    raise EOFError(f"no receipt for {seq}")
                if reply != f"ACK {token}\n".encode():
                    raise RuntimeError(f"unconfirmed record {seq}")
                return (CLOCK() - start) * 1000
            yield write
            sock.settimeout(4)
            try:
                sock.unwrap().close()
            except OSError:
                # Record peer shutdown separately from already acknowledged writes.
                print("TLS peer closed without a final close notification", file=sys.stderr)


def verify(server, size, total):
    rows = server.sql("SELECT ip,user FROM mappings WHERE is_active=1")
    assert len(rows) == size and dict(rows) == {address(n): f"user{n}" for n in range(1, size+1)}
    assert server.sql("SELECT count(*) FROM ip_sessions WHERE is_active=1") == [(size,)]
    assert server.sql("SELECT count(*), count(DISTINCT agent_delivery_id), "
                      "count(DISTINCT cast(windows_record_id AS INTEGER)), "
                      "min(cast(windows_record_id AS INTEGER)), max(cast(windows_record_id AS INTEGER)) "
                      "FROM events WHERE agent='release-fixture'") == [(total, total, total, 1, total)]
    assert server.sql("PRAGMA quick_check") == [("ok",)]
    assert not server.sql("PRAGMA foreign_key_check")


def page(server, size, index):
    start = CLOCK()
    result = server.api(f"/api/v1/mappings?active=true&sort=ip&order=asc&per_page=200&page={index}")
    elapsed = (CLOCK() - start) * 1000
    assert result["total"] == size and len(result["data"]) == min(200, size - (index-1)*200)
    for row in result["data"]:
        owner = row["selected_user"]
        assert owner.startswith("user") and address(int(owner[4:])) == row["ip"]
    return elapsed


def scale(server, size, journal):
    # The unqualified test must exercise the binary's default on a fresh DB.
    server.env.pop("TRUEID_SQLITE_JOURNAL_MODE", None)
    if journal is not None:
        assert journal in ("wal", "delete")
        server.env["TRUEID_SQLITE_JOURNAL_MODE"] = journal
        # Older packages only support selecting the mode on the fixture itself.
        assert server.sql("PRAGMA journal_mode=" + journal) == [(journal,)]
    else:
        journal = "wal"
    with server.start():
        assert server.sql("PRAGMA journal_mode") == [(journal,)]
        server.sql("UPDATE config SET value='60' WHERE key='stale_ttl_minutes'")
        retries = 0
        latency = []
        peak_queue = 0
        next_read = CLOCK() + 15
        with observe(server) as resources:
            with ExitStack() as stack:
                send = stack.enter_context(feed())
                for i in range(1, size+1):
                    payload, token = observation(i, i)
                    start = CLOCK()
                    for attempt in range(5):
                        try:
                            if send is None:
                                send = stack.enter_context(feed())
                            send(i, i, saved=(payload, token))
                            break
                        except (OSError, EOFError):
                            retries += 1
                            print(f"retry {i} attempt {attempt+1}", flush=True)
                            if attempt == 4:
                                raise
                            stack.close()
                            send = None
                            time.sleep(2**attempt)
                    latency.append((CLOCK() - start)*1000)
                    if i % 1000 == 0 or CLOCK() >= next_read:
                        backlog = server.sql("SELECT count(*) FROM publication_outbox")[0][0]
                        peak_queue = max(peak_queue, backlog)
                        report("progress", journal=journal, users=size, receipts=i, retries=retries, pending=backlog)
                        next_read = CLOCK()+15
        verify(server, size, size)
        server.cookies.clear()
        server.api("/api/auth/login", {"username": "admin", "password": server.password})
        with observe(server) as reads:
            pages = [page(server, size, i) for _ in range(10)
                     for i in (1, math.ceil(size/400), math.ceil(size/200))]
        then = CLOCK()
        fixture.eventually(lambda: not server.sql("SELECT 1 FROM publication_outbox LIMIT 1"), timeout=600)
        report("scale", journal=journal, users=size, receipts=len(latency), ingest=resources, read=reads,
               retries=retries, sampled_peak_queue=peak_queue, drain_s=round(CLOCK()-then, 3), pending=0,
               writes_per_sec=round(size/resources["duration_s"], 1), ack_p50_ms=pct(latency, 50),
               ack_p95_ms=pct(latency, 95), ack_p99_ms=pct(latency, 99),
               page_p95_ms=pct(pages, 95), page_p50_ms=pct(pages, 50), pages=len(pages))


def soak(server, seconds):
    users, rate = 1000, 5
    for name in ("ca", "server", "client"):
        subprocess.run(["openssl", "x509", "-in", str(fixture.TLS / (name+".pem")),
                        "-checkend", str(seconds + 3600), "-noout"], check=True)
    with server.start(), feed() as send:
        for i in range(1, users+1):
            send(i, i)
        verify(server, users, users)
        start = CLOCK()
        count = 0
        maximum = 0
        last_id = server.sql("SELECT max(id) FROM events")[0][0]
        report("running", duration_target_s=seconds, users=users, rate=rate, elapsed_s=0)
        while count < seconds * rate:
            latency = []
            with observe(server) as resources:
                for _ in range(min(rate * 60, seconds * rate - count)):
                    due = start + (count + 1)/rate
                    time.sleep(max(0, due - CLOCK()))
                    delay = CLOCK() - due
                    maximum = max(maximum, delay)
                    if delay > 30:
                        raise RuntimeError("load interrupted for over 30 seconds")
                    latency.append(send(1+(count % users), users+count+1))
                    count += 1
                server.cookies.clear()
                server.api("/api/auth/login", {"username": "admin", "password": server.password})
                assert server.request("/ready")[0] == 200
                read_ms = page(server, users, 1)
                high, delta = server.sql("SELECT max(id), count(*) FROM events "
                                         "WHERE id>? AND agent='release-fixture'", (last_id,))[0]
                assert delta == len(latency)
                last_id = high
                backlog = server.sql("SELECT count(*) FROM publication_outbox")[0][0]
                free_mib = shutil.disk_usage(server.path).free // 2**20
                if free_mib < 2048:
                    raise RuntimeError("low space on the test volume")
            report("running", users=users, elapsed_s=round(CLOCK()-start, 1), duration_target_s=seconds,
                   receipts=users+count, ack_p95_ms=pct(latency, 95), page_ms=round(read_ms, 2),
                   max_lag_s=round(maximum, 3), outbox=backlog, free_mib=free_mib, **resources)
        verify(server, users, count+users)
        fixture.eventually(lambda: not server.sql("SELECT 1 FROM publication_outbox LIMIT 1"))
        assert CLOCK()-start >= seconds
    report("soak_pass", users=users, receipts=users+count, elapsed_s=round(CLOCK()-start, 1),
           max_lag_s=round(maximum, 3), duration_target_s=seconds)

def migrate(server):
    expected_schema = len(list((fixture.ROOT / "migrations").glob("*.sql")))
    saved = server.path / "pre-upgrade.db"

    @contextmanager
    def old_engine():
        # v31 listens for Ctrl+C only. A SIGTERM would skip its graceful shutdown.
        with subprocess.Popen([PREVIOUS/"bin/trueid-engine"], cwd=server.path, env=server.env) as proc:
            try:
                yield
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                    try:
                        proc.wait(timeout=40)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        raise
                assert proc.returncode == 0

    @contextmanager
    def old():
        root = fixture.ROOT
        fixture.ROOT = PREVIOUS
        previous = server.env.copy()
        server.env.update(TRUEID_MIGRATIONS_DIR=str(PREVIOUS/"migrations"), ASSETS_DIR=str(PREVIOUS/"assets"))
        server.cookies.clear()
        try:
            with old_engine():
                fixture.eventually(lambda: server.db.exists() and server.db.stat().st_size > 0)
                fixture.eventually(lambda: len(server.sql("SELECT 1 FROM sqlite_master WHERE name='_sqlx_migrations'")) > 0)
                fixture.eventually(lambda: schema() == 31)
                with server.process("web"):
                    fixture.eventually(lambda: server.request("/api/v1/mappings")[0] in (200, 401, 403))
                    server.api("/api/auth/login", {"username": "admin", "password": server.password})
                    yield
        finally:
            fixture.ROOT = root
            server.env = previous
            server.cookies.clear()

    def schema():
        return server.sql("SELECT max(version) FROM _sqlx_migrations WHERE success=1")[0][0]

    def snapshot():
        return [server.sql("SELECT username,role,password_hash FROM users ORDER BY id"),
                server.sql("SELECT ip,user,source,last_seen FROM mappings ORDER BY ip"),
                server.sql("SELECT ip,user,source,last_seen,is_active FROM ip_sessions ORDER BY ip,user"),
                server.sql("SELECT id,ip,user,source,timestamp,raw_data FROM events ORDER BY id")]

    with old():
        assert schema() == 31
        rows = [dict(ip=address(i), user=f"user{i}", source="Manual") for i in range(1, 21)]
        assert server.api("/api/v2/import/events", {"events": rows})["imported"] == len(rows)
        # Reproduce two valid v31 states: a late observation winning by arrival
        # and a deleted mapping with a still-active session.
        server.sql("INSERT OR REPLACE INTO ip_sessions(ip,user,source,session_start,last_seen) "
                   "VALUES('192.0.2.1','newer','Radius',datetime('now'),datetime('now')),"
                   "('192.0.2.1','late','Radius',datetime('now','-30 seconds'),datetime('now','-30 seconds')),"
                   "('192.0.2.2','deleted','Radius',datetime('now'),datetime('now'))")
        server.sql("INSERT INTO mappings(ip,user,source,last_seen,confidence) "
                   "VALUES('192.0.2.1','late','Radius',datetime('now','-30 seconds'),90)")
        initial = snapshot()
        assert len(initial[1]) == 21 and len(initial[3]) == 20
    with closing(sqlite3.connect(server.db)) as db, closing(sqlite3.connect(saved)) as target:
        db.backup(target)
        assert target.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    sha = hashlib.sha256(saved.read_bytes()).hexdigest()
    server.env.pop("TRUEID_ADMIN_PASS")
    server.env.pop("TRUEID_ADMIN_USER")
    upgrade = CLOCK()
    for _ in range(2):
        server.cookies.clear()
        with server.start():
            assert schema() == expected_schema
            current = snapshot()
            assert current[0] == initial[0] and current[3] == initial[3]
            assert server.sql("SELECT user FROM mappings WHERE ip='192.0.2.1'") == [("newer",)]
            assert server.sql("SELECT is_active FROM ip_sessions WHERE ip='192.0.2.2'") == [(0,)]
            assert server.sql("PRAGMA integrity_check") == [("ok",)] and not server.sql("PRAGMA foreign_key_check")
            mappings = server.api("/api/v1/mappings?active=true&per_page=100")
            assert {row["ip"]: row["selected_user"] for row in mappings["data"]} == {
                **{row["ip"]: row["user"] for row in rows}, "192.0.2.1": "newer"}
            if not _:
                upgraded_in = CLOCK()-upgrade
    # Roll back into a fresh path. Never expose the upgraded database to old code.
    restored = server.path / "rollback.db"
    rollback = CLOCK()
    assert hashlib.sha256(saved.read_bytes()).hexdigest() == sha
    with closing(sqlite3.connect(saved)) as db, closing(sqlite3.connect(restored)) as target:
        db.backup(target)
    server.db = restored
    server.env["DATABASE_URL"] = f"sqlite://{restored}?mode=rw"
    with old():
        assert schema() == 31 and snapshot() == initial
        assert server.sql("PRAGMA integrity_check") == [("ok",)] and not server.sql("PRAGMA foreign_key_check")
        assert len(server.api("/api/v1/mappings?per_page=100")["data"]) == 21
        restored_in = CLOCK()-rollback
    report("upgrade_pass", original=31, upgraded=expected_schema, restored=31, logins=4,
           events=len(initial[3]), mappings=len(initial[1]), upgraded_s=round(upgraded_in, 3),
           restored_s=round(restored_in, 3), snapshot_sha256=sha)


def bootstrap(server):
    with server.process("engine"):
        fixture.eventually(lambda: server.request("/engine/metrics", port=8080)[0] == 200)
        for missing in (True, False):
            env = server.env.copy()
            if missing:
                env.pop("TRUEID_ADMIN_PASS")
            else:
                server.sql("CREATE TRIGGER reject_account BEFORE INSERT ON users BEGIN SELECT RAISE(ABORT,'forced'); END")
            result = subprocess.run([fixture.ROOT/"bin/trueid-web"], cwd=server.path, timeout=15,
                                    env=env, capture_output=True)
            assert result.returncode != 0
            assert server.sql("SELECT count(*) FROM users") == [(0,)]
        server.sql("DROP TRIGGER reject_account")
    with server.start():
        assert server.sql("SELECT force_password_change FROM users") == [(1,)]
    server.env.pop("TRUEID_ADMIN_PASS")
    server.cookies.clear()
    with server.start():
        assert server.sql("SELECT count(*) FROM users") == [(1,)]
    report("bootstrap_pass")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=["scale", "soak", "upgrade", "bootstrap"])
    parser.add_argument("--journal", choices=["delete", "wal"], help="override journal for scale (default checks native WAL)")
    parser.add_argument("--seconds", type=int, default=48*3600)
    parser.add_argument("--sizes", type=int, nargs="+", default=[1000, 5000, 10000, 50000])
    args = parser.parse_args()
    if not __debug__ or not REVISION or not REPORT.is_dir() or args.seconds < 1:
        raise SystemExit("use a dedicated fixture with assertions and revision enabled")
    if any(not 1 <= size <= 65000 for size in args.sizes):
        raise SystemExit("invalid test population")
    report("starting", case=args.case)
    try:
        for size in args.sizes if args.case == "scale" else [0]:
            with tempfile.TemporaryDirectory() as work:
                server = Trial(Path(work))
                if args.case == "scale":
                    scale(server, size, args.journal)
                elif args.case == "soak":
                    soak(server, args.seconds)
                elif args.case == "bootstrap":
                    bootstrap(server)
                else:
                    migrate(server)
        if args.case == "scale":
            report("scale_pass", sizes=args.sizes)
    except BaseException as exc:
        report("failed", case=args.case, reason=type(exc).__name__)
        raise


if __name__ == "__main__":
    main()
