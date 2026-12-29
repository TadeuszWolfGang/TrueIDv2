"""Linux process test for scripts/test-shutdown.sh. Uses only synthetic data."""
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time

RUNTIME = Path("/fixture/trueid-systemd/runtime")
TLS = Path("/fixture/tls")
LOCAL = "127.0.0.1"
CAPACITY = 1024
AD_COUNT = CAPACITY + 2  # one in SQLite and one waiting for a slot
ADMITTED = AD_COUNT + 1  # a second waiting sender on DHCP


def verify_upgrade():
    # This backup reader used to disagree with the engine about index
    # entries in the final half millisecond of a second. Seed an old DB.
    with closing(sqlite3.connect(":memory:")) as conn:
        for path in sorted((RUNTIME / "migrations").glob("*.sql")):
            if path.name.startswith("0036_"):
                break
            conn.executescript(path.read_text())
        samples = [
            ("2026-12-12T21:26:58.999647981+01:00", "2026-12-12T20:26:58.999Z"),
            ("2026-12-12T21:26:46.230500-01:30", "2026-12-12T22:56:46.231Z"),
            ("2026-12-12T21:26:46.230499999Z", "2026-12-12T21:26:46.230Z"),
            ("2026-12-12T21:26:07.0005Z", "2026-12-12T21:26:07.001Z"),
            ("2026-12-12T21:26:00.019500Z", "2026-12-12T21:26:00.020Z"),
            ("2026-12-12 21:26:00", "2026-12-12T21:26:00.000Z"),
        ]
        conn.executemany("INSERT INTO conflicts(conflict_type,source,detected_at) VALUES ('test','fixture',?)",
                         [(raw,) for raw, _ in samples])
        for path in sorted((RUNTIME / "migrations").glob("*.sql")):
            if path.name >= "0036_":
                conn.executescript(path.read_text())
        assert conn.execute("SELECT detected_at, detected_at_utc FROM conflicts ORDER BY rowid").fetchall() == samples
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        print(f"SQLite {sqlite3.sqlite_version}: upgraded from 0035, source precision and UTC indexes OK")


def frame(message):
    data = ("TrueID-Agent: " + message).encode()
    return str(len(data)).encode() + b" " + data


def windows_frame(i, dhcp=False):
    obs = dict(agent="fixture", kind="dhcp" if dhcp else "ad", event_id=10 if dhcp else 4624, record_id=i,
               user="client" if dhcp else f"u{i}", ip="192.0.2.2" if dhcp else "192.0.2.1",
               mac="02:00:00:00:00:01" if dhcp else None, source_time=datetime.now(timezone.utc).isoformat())
    return frame("WINDOWS " + json.dumps(dict(outcome="success", observation=obs)))


def metrics():
    with closing(HTTPConnection(LOCAL, 8080, timeout=1)) as http:
        http.request("GET", "/engine/metrics")
        response = http.getresponse()
        assert response.status == 200
        return {key.removeprefix("trueid_intake_"): int(value)
                for key, value in re.findall(r"^(trueid_intake_\w+|trueid_engine_tasks) (\d+)$",
                                             response.read().decode(), re.M)}


def wait_for(proc, condition, seconds=3):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        assert proc.poll() is None, "premature engine exit"
        if condition():
            return
        time.sleep(0.01)
    raise TimeoutError("engine condition not met")


def exercise(proc, db, log, sockets, sig, token, storage, budget, blocked):
    def started():
        try:
            return "received_total" in metrics()
        except ConnectionRefusedError:
            return False

    wait_for(proc, started, 20)
    http = sockets.enter_context(closing(HTTPConnection(LOCAL, 8080, timeout=2)))
    http.request("GET", "/engine/events/stream", headers={"x-service-token": token})
    stream = sockets.enter_context(http.getresponse())
    assert stream.status == 200 and stream.getheader("Content-Type").startswith("text/event-stream")
    ctx = ssl.create_default_context(cafile=TLS / "ca.pem")
    ctx.load_cert_chain(TLS / "client.pem", TLS / "client-key.pem")

    def connect(port, tls=True):
        raw = sockets.enter_context(socket.create_connection((LOCAL, port), timeout=2))
        if not tls:
            return raw
        return sockets.enter_context(ctx.wrap_socket(raw, server_hostname="trueid.example.test"))

    ad, dhcp = connect(5615), connect(5617)
    connect(5615)  # idle TLS client
    connect(5615).sendall(b"80 partial")
    connect(5617, tls=False)  # pending handshake
    connect(5514, tls=False).sendall(b"partial AD line")
    ad.sendall(frame("HEARTBEAT hostname=fixture uptime=1"))
    wait_for(proc, lambda: metrics()["heartbeat_saved_total"] == 1)
    baseline = metrics()["trueid_engine_tasks"]
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        ad.sendall(b"".join(windows_frame(i) for i in range(AD_COUNT)))
        # Compare the cumulative count. A gauge can be sampled halfway through a send.
        wait_for(proc, lambda: metrics()["received_total"] == AD_COUNT)
        dhcp.sendall(windows_frame(AD_COUNT, dhcp=True))
        wait_for(proc, lambda: metrics()["received_total"] == ADMITTED)
        # Bytes beyond this boundary must stay in the transport, even on a busy stream.
        ad.sendall(frame("AD_LOGON user=unread ip=192.0.2.3") * 4096)
        tasks = [baseline]
        for _ in range(5):
            time.sleep(0.02)
            sample = metrics()
            assert (sample["received_total"], sample["queued"], sample["in_flight"],
                    sample["waiting"]) == (ADMITTED, CAPACITY, 1, 2), sample
            tasks.append(sample["trueid_engine_tasks"])
        assert max(tasks) <= baseline + 5, tasks
        start = time.monotonic()
        proc.send_signal(sig)
        wait_for(proc, lambda: "Stopping engine input" in log.read_text(), 1)
        if not blocked:
            conn.rollback()
        # wait4 returns the kernel's peak RSS for this child, including the final drain.
        while True:
            pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                proc.returncode = os.waitstatus_to_exitcode(status)
                break
            assert time.monotonic() - start < budget / 1000 + 2, "shutdown hung"
            time.sleep(0.005)
        wall = round(1000 * (time.monotonic() - start))
        conn.rollback()
        text = re.sub(r"\x1b\[[\d;]*m", "", log.read_text())
        result, _ = json.JSONDecoder().raw_decode(text.rsplit("summary=", 1)[-1])
        print(f"{sig.name} storage={storage} budget_ms={budget} rc={proc.returncode} wall_ms={wall} "
              f"maxrss_KiB={usage.ru_maxrss} tasks={baseline}..{max(tasks)}", result)
        assert usage.ru_maxrss < 128 * 1024
        assert f"budget_ms={budget} " in text
        assert proc.returncode == int(result["timed_out"])
        assert result["elapsed_ms"] <= wall < budget + 1000
        assert result["signal"] == sig.name and result["task_errors"] == 0
        assert result["heartbeat_saved"] == 1
        assert result["heartbeat_failed"] == result["heartbeat_pending"] == result["failed"] == 0
        assert result["received"] == ADMITTED == result["committed"] + result["remaining"]
        assert result["remaining"] == result["queued"] + result["waiting"] + result["in_flight"]
        if blocked:
            assert result["timed_out"] and result["elapsed_ms"] >= budget
            assert (result["waiting"], result["queued"], result["in_flight"]) == (2, CAPACITY, 1)
        elif storage == "/tmp" and budget == 5000 and result["timed_out"]:
            # Disk latency varies. The shorter limit may expire mid-stream. Require
            # a real deadline and a precise accounting of the persisted prefix.
            assert result["elapsed_ms"] >= budget and result["committed"] > 0
        else:
            assert not result["timed_out"] and result["committed"] == ADMITTED
        integrity = conn.execute("PRAGMA integrity_check").fetchall()
        assert integrity == [("ok",)], integrity[:5]
        users = [row[0] for row in conn.execute("SELECT user FROM events ORDER BY id")]
        expected = [f"u{i}" for i in range(AD_COUNT)] + ["client"]
        assert users == expected[:len(users)], f"unexpected order, persisted {len(users)}"
        assert result["committed"] <= len(users) <= result["committed"] + result["in_flight"]
        if blocked:
            assert not users
        print(f"SQLite verified {len(users)} events in order")


def run(sig, storage, budget, blocked=False):
    with TemporaryDirectory(dir=storage) as work, ExitStack() as sockets:
        db = Path(work) / "net-identity.db"
        log = Path(work) / "engine.log"
        env = dict(os.environ, RUST_LOG="warn,trueid_engine::shutdown=info", NO_COLOR="1",
                   DATABASE_URL=f"sqlite://{db}?mode=rwc", TRUEID_MIGRATIONS_DIR=str(RUNTIME / "migrations"),
                   ADMIN_HTTP_BIND=f"{LOCAL}:8080", AD_TLS_BIND=f"{LOCAL}:5615", DHCP_TLS_BIND=f"{LOCAL}:5617",
                   TLS_CA_CERT=str(TLS / "ca.pem"), TLS_SERVER_CERT=str(TLS / "server.pem"),
                   TLS_SERVER_KEY=str(TLS / "server-key.pem"), ENGINE_SERVICE_TOKEN=secrets.token_hex(32),
                   RADIUS_SECRET=secrets.token_hex(32), CONFIG_ENCRYPTION_KEY=secrets.token_hex(32))
        if budget != 30000:
            env["ENGINE_DRAIN_TIMEOUT_MS"] = str(budget)
        with log.open("wb") as output, subprocess.Popen(
                [RUNTIME / "bin/trueid-engine"], cwd=work, env=env,
                stdout=output, stderr=subprocess.STDOUT) as proc:
            try:
                exercise(proc, db, log, sockets, sig, env["ENGINE_SERVICE_TOKEN"], storage, budget, blocked)
            except BaseException:
                if proc.poll() is None:
                    proc.kill()
                print(log.read_text()[-1600:])
                raise


if __name__ == "__main__":
    verify_upgrade()
    for stop in (signal.SIGTERM, signal.SIGINT):
        run(stop, "/fast", 30000)
        run(stop, "/tmp", 5000)
        run(stop, "/tmp", 30000)
        run(stop, "/tmp", 350, blocked=True)
