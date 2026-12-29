"""Acceptance on synthetic data and a real engine and web server (test-audit.sh)."""
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = Path("/fixture/trueid-systemd/runtime")
TLS = Path("/fixture/tls")
LOCAL = "127.0.0.1"


def eventually(check, timeout=15):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            if check():
                return
        except ConnectionRefusedError:
            pass
        time.sleep(0.03)
    raise AssertionError("fixture condition not met")


class Server:
    def __init__(self, path):
        self.path = path
        self.db = path / "audit.db"
        self.cookies = SimpleCookie()
        self.password = secrets.token_hex(24)
        self.env = dict(os.environ, RUST_LOG="error,trueid_password_work=debug", NO_COLOR="1",
                        DATABASE_URL=f"sqlite://{self.db}?mode=rwc", TRUEID_MIGRATIONS_DIR=str(ROOT / "migrations"),
                        HTTP_BIND=f"{LOCAL}:3000", ADMIN_HTTP_BIND=f"{LOCAL}:8080", ENGINE_API_URL=f"http://{LOCAL}:8080",
                        AD_TLS_BIND=f"{LOCAL}:5615", DHCP_TLS_BIND=f"{LOCAL}:5617", ASSETS_DIR=str(ROOT / "assets"),
                        TLS_CA_CERT=str(TLS / "ca.pem"), TLS_SERVER_CERT=str(TLS / "server.pem"),
                        TLS_SERVER_KEY=str(TLS / "server-key.pem"), ENGINE_SERVICE_TOKEN=secrets.token_hex(32),
                        RADIUS_SECRET=secrets.token_hex(32), CONFIG_ENCRYPTION_KEY=secrets.token_hex(32),
                        TRUEID_ADMIN_USER="admin", TRUEID_ADMIN_PASS=self.password, JWT_SECRET=secrets.token_hex(32))

    @contextmanager
    def process(self, name):
        with subprocess.Popen([ROOT / "bin" / ("trueid-" + name)], cwd=self.path, env=self.env) as proc:
            try:
                yield proc
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT if name == "web" else signal.SIGTERM)
                    try:
                        proc.wait(40)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        raise
                assert proc.returncode == 0, (name, proc.returncode)

    def request(self, path, body=None, method=None, port=3000):
        with closing(HTTPConnection(LOCAL, port, timeout=20)) as http:
            headers = {"Content-Type": "application/json", "User-Agent": "TrueID local audit"}
            if self.cookies:
                headers["Cookie"] = self.cookies.output(header="", sep="; ").strip()
                headers["X-CSRF-Token"] = self.cookies["trueid_csrf_token"].value
            http.request(method or ("POST" if body else "GET"), path, json.dumps(body) if body else None, headers)
            r = http.getresponse()
            for k, v in r.getheaders():
                if k.lower() == "set-cookie":
                    self.cookies.load(v)
            return r.status, dict(r.getheaders()), r.read()

    def api(self, path, *args):
        status, _, data = self.request(path, *args)
        assert status == 200, (path, status)
        return json.loads(data)

    def sql(self, sql, args=()):
        with closing(sqlite3.connect(self.db, timeout=10)) as db, db:
            return db.execute(sql, args).fetchall()

    @contextmanager
    def start(self):
        with self.process("engine"):
            eventually(lambda: self.request("/engine/metrics", port=8080)[0] == 200)
            with self.process("web") as web:
                self.web_pid = web.pid
                eventually(lambda: self.request("/ready")[0] == 200)
                self.api("/api/auth/login", {"username": "admin", "password": self.password})
                yield self

    def send(self, dhcp, records):
        ctx = ssl.create_default_context(cafile=TLS / "ca.pem")
        ctx.load_cert_chain(TLS / "client.pem", TLS / "client-key.pem")
        with socket.create_connection((LOCAL, 5617 if dhcp else 5615), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="trueid.example.test") as sock:
                for record in records:
                    payload = ("TrueID-Agent: " + record).encode()
                    sock.sendall(str(len(payload)).encode() + b" " + payload)
                eventually(lambda: self.sql("SELECT count(*) FROM events WHERE raw_data=?", (payload.decode(),))[0][0])


def windows(server):
    def message(event, outcome, status=None):
        dhcp = event < 100
        obs = dict(agent="fixture", kind="dhcp" if dhcp else "ad", event_id=event, record_id=10000+event,
                   user="desk" if dhcp else "alice" if event == 4624 else "not-granted", ip="192.0.2.1",
                   mac="02:00:00:00:00:01" if dhcp else None, status=status,
                   source_time=datetime.now(timezone.utc).isoformat())
        return "WINDOWS " + json.dumps(dict(outcome=outcome, observation=obs))

    def active():
        return {r[0] for r in server.sql("SELECT user FROM ip_sessions WHERE is_active=1")}

    server.send(False, [message(4625, "denied"), message(4768, "denied", "0x18"),
                        message(4769, "unknown"), "AD_LOGON user=legacy ip=192.0.2.1"])
    server.send(True, [message(15, "denied"), "DHCP_LEASE hostname=legacy ip=192.0.2.1"])
    assert not active() and not server.api("/api/v1/mappings?active=true")["data"]
    server.send(False, [message(4624, "success")])
    assert active() == {"alice"}
    server.send(True, [message(10, "success"), message(11, "success")])
    assert active() == {"alice", "desk"}
    server.send(True, [message(12, "released")])
    assert active() == {"alice"}
    history = server.api("/api/v1/events")
    assert len(history) == 10 and sum(e["outcome"] == "success" for e in history) == 3
    assert {e["windows_event_id"] for e in history if "source_time" in e} == {4624, 4625, 4768, 4769, 10, 11, 12, 15}
    assert [row["selected_user"] for row in server.api("/api/v1/mappings?active=true")["data"]] == ["alice"]
    print("05 PASS mTLS, API, 10 observations, legacy and denial history, matching lease release")


def agent_receipts(server):
    """Use a fresh database and restart the engine between write and retry."""
    ctx = ssl.create_default_context(cafile=TLS / "ca.pem")
    ctx.load_cert_chain(TLS / "client.pem", TLS / "client-key.pem")
    token = secrets.token_hex(16)
    observation = dict(agent="ack-fixture", kind="ad", event_id=4624, record_id=73,
                       user="fixture", ip="192.0.2.77", source_time=datetime.now(timezone.utc).isoformat())

    def send(mode):
        body = "TrueID-Agent: WINDOWS " + json.dumps(dict(outcome="success", observation=observation))
        data = f"TrueID-Agent: DELIVERY1 {token} {body}".encode()
        with socket.create_connection((LOCAL, 5615), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="trueid.example.test") as sock:
                sock.sendall(str(len(data)).encode() + b" " + data + b"\n")
                if mode == "disconnect":
                    return
                with sock.makefile("rb") as stream:
                    response = stream.readline(64)
                if mode == "reject":
                    assert response == b"", response
                else:
                    assert response == f"ACK {token}\n".encode(), response

    def rows():
        return server.sql("SELECT id, agent_delivery_id, user FROM events ORDER BY id")

    with server.process("engine"):
        eventually(lambda: server.request("/engine/metrics", port=8080)[0] == 200)
        server.sql("""CREATE TRIGGER fail_write BEFORE UPDATE OF agent_delivery_id ON events
                      BEGIN SELECT RAISE(ABORT, 'fixture failed commit'); END""")
        send("reject")
        assert not rows() and not server.sql("SELECT 1 FROM ip_sessions")
        server.sql("DROP TRIGGER fail_write")
        send("disconnect")
        eventually(rows)
        first = rows()
        assert len(first) == 1 and first[0][1:] == (token, "fixture")
    with server.process("engine"):
        eventually(lambda: server.request("/engine/metrics", port=8080)[0] == 200)
        send("ack")
        assert rows() == first
        observation["user"] = "different"
        send("reject")
        assert rows() == first
        token = secrets.token_hex(16)
        send("ack")
        assert len(rows()) == 2 and rows()[1][1:] == (token, "different")
    print("11 PASS mTLS, rollback without receipt, lost reply, dedup across engine restart, ID conflict")


def mappings(server):
    owners = {f"192.0.2.{i}": f"owner{i}" for i in range(1, 202)}
    with closing(sqlite3.connect(server.db)) as db, db:
        db.executemany("INSERT INTO mappings(ip,user,source,last_seen,confidence,is_active) "
                       "VALUES(?,?,'Radius',strftime('%Y-%m-%dT%H:%M:%SZ','now'),90,?)",
                       [(ip, user, 1) for ip, user in owners.items()] + [("198.51.100.1", "former", 0)])
        db.executemany("INSERT INTO ip_sessions(ip,user,source) VALUES('192.0.2.1',?,'Radius')",
                       [("owner1",), ("other",)])
    url = "/api/v1/mappings?active=true&sort=ip&order=asc&per_page=200&page="
    first, last = (server.api(url + str(n)) for n in (1, 2))
    assert first["snapshot"] == last["snapshot"] and first["total"] == last["total"] == 201
    assert len(first["data"]) == 200 and len(last["data"]) == 1
    assert first["data"][0]["current_users"] == ["other", "owner1"]
    assert {row["ip"]: row["selected_user"] for row in first["data"] + last["data"]} == owners
    server.sql("UPDATE mappings SET ip='203.0.113.1' WHERE ip='192.0.2.1'")
    changed = server.api(url + "2")
    assert changed["total"] == 201 and changed["snapshot"] != first["snapshot"]
    print("201 owners matched, changed address with same count detected")


def p95(values):
    return round(sorted(values)[(95 * len(values) - 1) // 100] * 1000, 2)


def ldap(server):
    groups = ["Finance, West", "Ops", "ops", "Łódź"]
    members = [(f"U{i}", group) for i in range(5000) for group in groups]
    def sync():
        start = time.monotonic()
        with closing(sqlite3.connect(server.db, timeout=10)) as db, db:
            db.executemany("INSERT INTO user_groups(username, group_name) VALUES(?,?) "
                           "ON CONFLICT(username,group_name) DO UPDATE SET synced_at=datetime('now')", members)
        return round((time.monotonic() - start) * 1000, 2)
    sync()
    with closing(sqlite3.connect(server.db)) as db, db:
        db.executemany("INSERT INTO mappings(ip,user,source,last_seen,confidence,is_active) "
                       "VALUES(?,?,'Radius',strftime('%Y-%m-%dT%H:%M:%SZ','now'),90,1)",
                       [(f"192.0.2.{i+1}", f"u{i}") for i in range(200)])
        assert db.execute("SELECT lower('ŁA')=lower('ła'),lower('ŁA')=lower('Ła')").fetchone() == (0, 1)
    index = "idx_user_groups_fold_group"
    ddl = server.sql("SELECT sql FROM sqlite_master WHERE name=?", (index,))[0][0]
    server.sql("DROP INDEX " + index)
    for indexed in (False, True):
        if indexed:
            server.sql(ddl)
        plan = server.sql("EXPLAIN QUERY PLAN SELECT json_group_array(DISTINCT group_name) FROM user_groups "
                          "WHERE lower(username)=lower(?)", ("u1",))
        assert any(index in r[-1] and "SEARCH" in r[-1] for r in plan) == indexed, plan
        for size in (50, 200):
            times = []
            with ThreadPoolExecutor(1) as pool:
                for n in range(21):
                    if n == 1:
                        writer = pool.submit(sync)
                    start = time.monotonic()
                    result = server.api(f"/api/v1/mappings?active=true&per_page={size}")
                    times.append(time.monotonic() - start)
                    assert len(result["data"]) == size and result["total"] == 200
                    assert all(sorted(row["groups"]) == sorted(groups) for row in result["data"])
                print("LDAP", indexed, size, "read_p95_ms", p95(times[1:]), "write_ms", writer.result(), plan)


def logins(server):
    old, new = ("Aa1!" + secrets.token_hex(14) for _ in range(2))
    user = "test-audit-account"
    assert server.request("/api/v1/users", {"username": user, "password": old, "role": "Viewer"})[0] == 201
    viewer = Server(server.path)
    viewer.api("/api/auth/login", {"username": user, "password": old})
    for _ in range(5):
        server.sql("INSERT INTO password_history(user_id,password_hash) "
                   "SELECT id,password_hash FROM users WHERE username=?", (user,))
    def submit(client, path, body, expected):
        then = time.monotonic()
        status = client.request(path, body)[0]
        assert status == expected, (status, expected)
        return round((time.monotonic() - then) * 1000, 2)
    tasks, reads = [], []
    with ThreadPoolExecutor(7) as pool:
        for name, password, code in [("admin", server.password, 200), ("missing", old, 401),
                                     ("admin", old, 401)] * 2:
            tasks.append(pool.submit(submit, Server(server.path), "/api/auth/login",
                                     {"username": name, "password": password}, code))
        tasks.append(pool.submit(submit, viewer, "/api/auth/change-password",
                                 {"current_password": old, "new_password": new}, 200))
        while len(reads) < 20 or not all(task.done() for task in tasks):
            then = time.monotonic()
            server.api("/api/v1/mappings")
            reads.append(time.monotonic() - then)
            time.sleep(.025)
    times = [job.result() for job in tasks]
    viewer.api("/api/auth/login", {"username": user, "password": new})
    status, _, body = viewer.request("/api/auth/change-password",
                                     {"current_password": new, "new_password": old})
    assert status == 400 and b"last" in body
    rss = next(line for line in Path(f"/proc/{server.web_pid}/status").read_text().splitlines()
               if line.startswith("VmHWM"))
    print("AUTH login_ms", times[:-1], "change_ms", times[-1], "read_p95_ms", p95(reads), rss)


def receipts(server):
    server.sql("WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<1004)"
               "INSERT INTO events(ip,user,source,timestamp,raw_data) "
               "SELECT '192.0.2.1','local','Radius',CASE WHEN n=1004 THEN '2024-01-01T00:00:00Z' "
               "ELSE '2026-05-01T12:00:00.123456Z' END,'' FROM seq")
    base = "/api/v1/events?limit=1000&after_id="
    first, last = (server.api(base + n) for n in ("0", "1000"))
    assert [r["id"] for r in first["data"] + last["data"]] == list(range(1, 1005))
    assert last["anchor"] == first["data"][-1]["receipt"] and last["high_water"] == 1004
    assert server.request(base + "1005")[0] == 409
    server.sql("DELETE FROM events WHERE id=1002")
    assert server.request(base + "1000")[0] == 409
    print("1004 receipts in order, rollback and lost history rejected")


def exports(server):
    import csv
    code, _, data = server.request("/api/v1/api-keys", {"description": "local export test", "role": "Admin"})
    assert code == 201, code
    env = dict(os.environ, TRUEID_URL="http://127.0.0.1:3000", TRUEID_API_KEY=json.loads(data)["key"])
    sample = 'comma, "quoted"\nline'
    for kind in ("events", "mappings"):
        field = "ip" if kind == "mappings" else "id"
        for size in (99999, 100000, 100001):
            sequence = ("WITH RECURSIVE seq(n) AS (SELECT ? UNION ALL SELECT n+1 FROM seq WHERE n<?) ")
            values = (1 if size == 99999 else size, size, sample)
            if kind == "events":
                server.sql(sequence + "INSERT INTO events(ip,user,source,timestamp,raw_data) "
                           "SELECT '192.0.2.1','local','Manual',datetime('now'),? FROM seq", values)
            else:
                server.sql(sequence + "INSERT INTO mappings(ip,user,source,last_seen,confidence,is_active) "
                           "SELECT printf('10.%d.%d.%d',n/65536,n/256%256,n%256),?,'Manual',datetime('now'),90,1 FROM seq", values)
            for complete in ([False, True] if size > 100000 else [False]):
                args = [ROOT / "bin" / "trueid", "export", kind, "--format", "csv"]
                if complete:
                    args.append("--all")
                partial = size > 100000 and not complete
                output = server.path / "results.csv"
                peak = 0
                with output.open("wb") as file, subprocess.Popen(args, env=env, stdout=file, stderr=subprocess.PIPE) as proc:
                    deadline = time.monotonic() + 180
                    while proc.poll() is None:
                        if time.monotonic() >= deadline:
                            proc.kill()
                            raise TimeoutError("CLI export stalled")
                        try:
                            for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                                if line.startswith("VmHWM"):
                                    peak = max(peak, int(line.split()[1]))
                        except (ProcessLookupError, FileNotFoundError):
                            pass
                        time.sleep(.02)
                    diagnostics = proc.stderr.read()
                assert proc.returncode == int(partial), (kind, proc.returncode, diagnostics[:160])
                assert (b"Partial" in diagnostics) == partial
                ids = set()
                with output.open(encoding="utf-8", newline="") as file:
                    for row in csv.DictReader(file):
                        assert None not in row and row["user" if kind == "mappings" else "raw_data"] == sample
                        assert row[field] not in ids
                        ids.add(row[field])
                assert len(ids) == (100000 if partial else size)
                if not partial:
                    assert ids == {str(r[0]) for r in server.sql(f"SELECT {field} FROM {kind}")}
                rss = next(line for line in Path(f"/proc/{server.web_pid}/status").read_text().splitlines()
                           if line.startswith("VmHWM"))
                print("EXPORT", kind, size, "rows", len(ids), "exit", proc.returncode,
                      "web", rss, "cli_max_kib", peak)
        url = f"/api/v2/export/{kind}?format=json"
        status, headers, body = server.request(url)
        assert status == 200 and headers.get("x-trueid-truncated") == "true" and "partial" in headers["content-disposition"]
        cursor = headers["x-trueid-next"]
        continuation = url + "&cursor=" + cursor
        last = server.api(continuation)
        assert len(last) == 1 and len({row[field] for row in json.loads(body) + last}) == 100001
        assert server.request(continuation + "&q=other")[0] == 409
        with (server.path / "result.json").open("w+b") as output:
            subprocess.run([ROOT / "bin" / "trueid", "export", kind, "--all"], env=env, stdout=output,
                           timeout=180, check=True)
            output.seek(0)
            merged = json.load(output)
            assert len(merged) == 100001 and len({row[field] for row in merged}) == 100001
            del merged
        server.sql(f"UPDATE {kind} SET user='changed' WHERE rowid=(SELECT min(rowid) FROM {kind})")
        assert server.request(continuation)[0] == 409
        server.sql(f"DELETE FROM {kind}")


def recovery(server):
    import hashlib
    import threading
    migration = (ROOT / "migrations/0001_create_mappings.sql").read_bytes()
    with closing(sqlite3.connect(server.db)) as db, db:
        db.executescript(migration.decode())
        db.execute("CREATE TABLE _sqlx_migrations(version BIGINT PRIMARY KEY,description TEXT NOT NULL,"
                   "installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,success BOOLEAN NOT NULL,"
                   "checksum BLOB NOT NULL,execution_time BIGINT NOT NULL)")
        db.execute("INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time)"
                   " VALUES(1,'create mappings',1,?,1)", (hashlib.sha384(migration).digest(),))
        db.execute("INSERT INTO mappings VALUES('192.0.2.1','legacy','Manual',datetime('now'),70)")
    original_mode = server.sql("PRAGMA journal_mode")
    with server.process("web"):
        eventually(lambda: server.request("/ready")[0] == 503)
        assert server.sql("SELECT count(*) FROM _sqlx_migrations") == [(1,)]
        assert server.sql("PRAGMA journal_mode") == original_mode
    with server.start():
        assert server.sql("PRAGMA journal_mode") == [("wal",)]
        schema = server.sql("SELECT version,checksum FROM _sqlx_migrations ORDER BY version")
        assert len(schema) == len(list((ROOT / "migrations").glob("*.sql")))
        assert server.sql("SELECT user FROM mappings") == [("legacy",)]
    server.cookies.clear()
    saved = server.path / "recovery.db"
    stamp, waits, errors = {}, [], []
    stop = threading.Event()
    def writer():
        with closing(sqlite3.connect(server.db, timeout=1)) as db:
            while not stop.is_set():
                then = time.monotonic()
                try:
                    record = db.execute("INSERT INTO events(ip,user,source,timestamp,raw_data) "
                                        "VALUES('192.0.2.1','load','Manual',datetime('now'),'')")
                    db.commit()
                    stamp[record.lastrowid] = time.monotonic()
                    waits.append(time.monotonic() - then)
                except sqlite3.OperationalError as exc:
                    errors.append(exc.sqlite_errorcode)
                    db.rollback()
                stop.wait(.01)
    with server.start():
        assert schema == server.sql("SELECT version,checksum FROM _sqlx_migrations ORDER BY version")
        journal = server.sql("PRAGMA journal_mode")[0][0]
        assert journal == "wal"
        with ThreadPoolExecutor(1) as pool:
            writes = pool.submit(writer)
            try:
                eventually(lambda: len(stamp) >= 20)
                with closing(sqlite3.connect(server.db)) as source, closing(sqlite3.connect(saved)) as target:
                    source.backup(target, pages=64, sleep=.01)
                    last = target.execute("SELECT max(id) FROM events").fetchone()[0]
                for _ in range(10):
                    server.api("/api/v1/mappings")
                eventually(lambda: max(stamp) >= last + 10)
            finally:
                stop.set()
            writes.result()
        outage = time.monotonic()
    server.db = saved
    server.env["DATABASE_URL"] = f"sqlite://{saved}?mode=rw"
    server.cookies.clear()
    with server.start():
        assert server.sql("PRAGMA journal_mode") == [("wal",)]
        assert server.api("/api/v1/events?after_id=0")["high_water"] == last
        elapsed = time.monotonic() - outage
        assert server.sql("PRAGMA integrity_check") == [("ok",)]
        print("RECOVERY schema", len(schema), journal, "RTO_s", round(elapsed, 3), "RPO_s",
              round(outage - stamp[last], 3), "last", last, "before", max(stamp),
              "write_p95_ms", p95(waits), "max_ms", round(max(waits)*1000, 3), "errors", errors)
        assert not errors


CASES = {"25": recovery, "21": receipts, "05": windows, "11": agent_receipts, "09": mappings, "17": ldap, "20": logins}
if __name__ == "__main__":
    if "24" in sys.argv[1:]:
        CASES["24"] = exports
    for case in sys.argv[1:] or CASES:
        with TemporaryDirectory() as work:
            server = Server(Path(work))
            if case in ("25", "11"):
                CASES[case](server)
            else:
                with server.start():
                    CASES[case](server)
