"""Run with the recovery example in an isolated Linux test container."""
from pathlib import Path
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time


def read_id(stream):
    prefix = stream.read(1)
    if not prefix:
        return None
    while prefix[-1:] != b" ":
        assert len(prefix) <= 5 and prefix.isdigit()
        byte = stream.read(1)
        assert byte
        prefix += byte
    size = int(prefix)
    assert 0 < size <= 65536
    payload = stream.read(size)
    assert len(payload) == size and stream.read(1) == b"\n"
    tag, delivery, body = payload.partition(b" DELIVERY1 ")
    assert delivery and tag == b"TrueID-Agent:"
    token, _, event = body.partition(b" ")
    assert len(token) == 32 and event.startswith(b"TrueID-Agent: WINDOWS ")
    return token, json.loads(event[len(b"TrueID-Agent: WINDOWS "):])["observation"]["record_id"], payload


def exercise(path, binary):
    from test_compose_profiles import certificates
    cert = path / "tls"
    certificates(cert, ["server", "client"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert / "server.pem", cert / "server-key.pem")
    ctx.load_verify_locations(cert / "ca.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.settimeout(20)
        received = []
        committed = {}
        with subprocess.Popen([binary, str(cert), str(port)], stdout=subprocess.PIPE, text=True) as proc:
            try:
                # The port is reserved but has no listener during the first attempts.
                time.sleep(2)
                listener.listen(1)
                for interrupt in (True, False):
                    raw, _ = listener.accept()
                    with raw, ctx.wrap_socket(raw, server_side=True) as channel:
                        channel.settimeout(10)
                        with channel.makefile("rb") as stream:
                            while (record := read_id(stream)) is not None:
                                token, value, _ = record
                                received.append(value)
                                assert committed.setdefault(token, value) == value
                                if interrupt and len(received) == 3:
                                    # Persisted, but the reply is lost. Expect the same ID again.
                                    break
                                channel.sendall(b"ACK " + token + b"\n")
                # This child writes one line. Collect its own peak, excluding key generation.
                line = proc.stdout.readline()
                _, status, usage = os.wait4(proc.pid, 0)
                proc.returncode = os.waitstatus_to_exitcode(status)
                assert proc.returncode == 0
                out = line
            finally:
                if proc.poll() is None:
                    proc.kill()
    total, sent, pending, dropped, retries, peak = map(int, out.split())
    assert total == 10000 == sent + pending + dropped
    assert (sent, pending, dropped, peak) == (10000, 0, 0, 256)
    assert retries >= 2 and received == [0, 1, 2] + list(range(2, 10000))
    assert list(committed.values()) == list(range(10000))
    print("accounted", out.strip(), "confirmed", len(committed),
          "replayed", len(received) - len(committed), "child max RSS KiB", usage.ru_maxrss)


    # Crash a fresh sender after two ACKs and one committed but unconfirmed
    # observation. The second process must replay that exact delivery first.
    queue = path / "recovery.queue.sqlite3"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(1)
        listener.settimeout(20)
        launch = [binary, str(cert), str(port), str(queue)]
        committed = {}
        for attempt in range(2):
            with subprocess.Popen(launch, stdout=subprocess.PIPE, text=True) as proc:
                try:
                    raw, _ = listener.accept()
                    with raw, ctx.wrap_socket(raw, server_side=True) as channel:
                        channel.settimeout(15)
                        with channel.makefile("rb") as stream:
                            ids = range(3) if attempt == 0 else range(2, 10000)
                            for expected in ids:
                                token, value, payload = read_id(stream)
                                assert value == expected
                                assert committed.setdefault(token, payload) == payload
                                if attempt == 0 and expected == 2:
                                    withheld = (token, payload)
                                    proc.kill()
                                    assert proc.wait(timeout=10) < 0
                                    break
                                if attempt == 1 and expected == 2:
                                    assert (token, payload) == withheld
                                channel.sendall(b"ACK " + token + b"\n")
                            if attempt == 1:
                                assert read_id(stream) is None
                    if attempt == 1:
                        line, _ = proc.communicate(timeout=10)
                        assert proc.returncode == 0
                        assert list(map(int, line.split()))[:4] == [9998, 9998, 0, 0]
                finally:
                    if proc.poll() is None:
                        proc.kill()
    assert len(committed) == 10000
    db = sqlite3.connect(queue.as_uri() + "?mode=ro", uri=True)
    try:
        assert db.execute("SELECT COUNT(*) FROM pending").fetchone() == (0,)
        assert db.execute("SELECT cursor FROM checkpoints").fetchone() == ((10000).to_bytes(8, "little"),)
    finally:
        db.close()
    print("restart confirmed", len(committed), "replayed identical frame, pending 0")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))
    with tempfile.TemporaryDirectory() as work:
        exercise(Path(work), os.path.abspath(sys.argv[1]))
