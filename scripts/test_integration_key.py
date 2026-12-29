"""Integration drill driven by test-integration-key.sh with disposable secrets."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from docker_db import IMAGE, KEY_FILE, SECRET, check_source, configuration
from test_docker_db import api_session, command, compose, ROOT

# The receiver shares only the isolated engine network namespace. Its only
# input besides one SMTP conversation is the test password digest via stdin.
RECEIVER = r"""
import base64, hashlib, socket, sys
from email import message_from_bytes, policy
expected = input()
with socket.create_server(("127.0.0.1",2525)) as server:
    server.settimeout(15)
    print("listening",flush=True)
    conn,_ = server.accept()
    conn.settimeout(10)
    with conn, conn.makefile("rb") as stream:
        def reply(line):
            conn.sendall(line + b"\r\n")
        reply(b"220 localhost")
        authenticated = False
        while True:
            line = stream.readline(4096)
            if not line:
                raise SystemExit(1)
            if line.startswith(b"EHLO "):
                reply(b"250-localhost\r\n250 AUTH PLAIN")
            elif line.startswith(b"AUTH PLAIN "):
                _,user,password = base64.b64decode(line.split()[2]).split(b"\x00")
                if user != b"fixture" or hashlib.sha256(password).hexdigest() != expected:
                    raise SystemExit(2)
                authenticated = True
                reply(b"235 OK")
            elif line.startswith((b"MAIL FROM:",b"RCPT TO:")) and authenticated:
                reply(b"250 OK")
            elif line.strip()==b"DATA" and authenticated:
                reply(b"354 OK")
                data = bytearray()
                while len(data) < 65536:
                    part=stream.readline(4096)
                    if part==b".\r\n": break
                    if not part: raise SystemExit(3)
                    data.extend(part)
                msg = message_from_bytes(data,policy=policy.default)
                if "TrueID Test" not in msg["Subject"] or msg["To"]!="test@example.test":
                    raise SystemExit(4)
                reply(b"250 accepted")
                print("delivered")
                break
            else:
                raise SystemExit(5)
"""


def deliver(api, channel_id, password):
    cid = compose("ps", "-q", "engine")
    cmd = ["docker", "run", "--rm", "-i", "--read-only", "--cap-drop=ALL", "--user", "65532:65532",
           "--security-opt", "no-new-privileges", "--network", "container:" + cid,
           "--label", "com.docker.compose.project=" + os.environ["COMPOSE_PROJECT_NAME"],
           "--label", "io.trueid.validation-run=" + os.environ["TRUEID_RUN_ID"],
           IMAGE, "python", "-IB", "-c", RECEIVER]
    with subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as smtp:
        smtp.stdin.write(hashlib.sha256(password.encode()).hexdigest() + "\n")
        smtp.stdin.flush()
        assert smtp.stdout.readline().strip() == "listening"
        result = api(f"/api/v2/notifications/channels/{channel_id}/test", "POST")
        assert result["success"] is True
        assert smtp.wait(timeout=15) == 0 and smtp.stdout.read().strip() == "delivered"


def drill(work, report):
    project = os.environ["COMPOSE_PROJECT_NAME"]
    assert __debug__ and re.fullmatch(r"trueid-key-[a-f0-9]{24}", project)
    assert os.environ["TRUEID_RUN_ID"] and report.name == project
    key = os.environ["CONFIG_ENCRYPTION_KEY"]
    wrong = secrets.token_hex(32)
    password = secrets.token_hex(32)
    original = os.environ["COMPOSE_FILE"]

    def safe(text):
        assert all(value not in text for value in (key, wrong, password)), "Secret disclosure"

    for extra in ("", "docker-compose.tls.yml", "docker-compose.https.yml", "docker-compose.agents.yml",
                  "docker-compose.validation.yml", "docker-compose.restore.yml"):
        env = dict(os.environ, COMPOSE_FILE=str(ROOT / "docker-compose.yml") +
                   (":" + str(ROOT / extra) if extra else ""), TRUEID_RESTORE_VOLUME="unused",
                   TRUEID_HOST="trueid.example.test", ACME_EMAIL="test@example.test")
        output = subprocess.check_output(["docker", "compose", "config", "--format", "json"],
                                         env=env, text=True, timeout=15)
        safe(output)
        config = json.loads(output)
        for service in ("web", "engine"):
            spec = config["services"][service]
            assert spec["environment"]["CONFIG_ENCRYPTION_KEY_FILE"] == KEY_FILE
            assert spec["secrets"][0]["source"] == SECRET
    check_source(*configuration())
    safe(command("docker", "inspect", *compose("ps", "-q").split()))
    print("Six Compose configurations and both mounted keys verified")

    def readiness(code):
        for _ in range(40):
            result = command("curl", "-qsS", "--max-time", "3", "-w", "\n%{http_code}",
                             os.environ["BASE_URL"] + "/ready")
            body, status = result.splitlines()
            if int(status) == code:
                assert json.loads(body) == {"status": "ready" if code == 200 else "not_ready"}
                return
            time.sleep(.25)
        raise AssertionError("Unexpected web readiness")

    def engine(value, expected, missing=False):
        override = work / "engine.yml"
        override.write_text("""services:
  engine:
    stop_grace_period: 1s
    healthcheck: {interval: 1s, start_period: 1s, retries: 2}
""" + ("    secrets: !override []\n" if missing else ""))
        env = dict(os.environ, COMPOSE_FILE=original + ":" + str(override),
                   CONFIG_ENCRYPTION_KEY=value)
        run = subprocess.run(["docker", "compose", "up", "--no-build", "--wait", "--wait-timeout",
                              "20", "--force-recreate", "--no-deps", "-d", "engine"],
                             env=env, capture_output=True, text=True, timeout=45)
        safe(run.stdout + run.stderr)
        assert (run.returncode == 0) == (expected == "healthy")
        assert compose("ps", "--format", "{{.Health}}", "engine") == expected
        readiness(200 if value == key and not missing else 503)
        safe(compose("logs", "--no-color"))

    # Empty database, no stored settings yet. Only web can detect the split.
    engine(wrong, "healthy")
    try:
        check_source(*configuration())
    except ValueError as error:
        assert str(error) == "Deployed configuration key differs from Compose"
    else:
        raise AssertionError("Backup accepted a mismatched engine key")
    engine(key, "healthy")
    print("Readiness and backup rejected different process keys before first channel")
    api = api_session()
    channel = api("/api/v2/notifications/channels", "POST", {
        "name": "local email", "channel_type": "email", "enabled": True,
        "config": {"smtp_host": "127.0.0.1", "smtp_port": 2525, "smtp_tls": False,
                   "smtp_user": "fixture", "smtp_pass": password,
                   "from_address": "trueid@example.test", "to_addresses": ["test@example.test"]}})
    safe(json.dumps(channel))
    cid = channel["id"]
    readiness(200)
    compose("restart", "-t", "1", "engine")
    readiness(200)
    deliver(api, cid, password)
    print("Authenticated SMTP message received after engine restart")
    for value, missing in ((wrong, False), (key, True)):
        engine(value, "unhealthy", missing)
        reply = api(f"/api/v2/notifications/channels/{cid}/test", "POST")
        safe(json.dumps(reply))
        assert reply["success"] is False
        logs = compose("logs", "--no-color")
        safe(logs)
        assert "Cannot read enabled notification settings" in logs
        engine(key, "healthy")
    deliver(api, cid, password)
    safe(compose("logs", "--no-color"))
    for entry in report.iterdir():
        if entry.is_file():
            safe(entry.read_text())
    print("Missing and mismatched keys rejected, delivery restored, logs and reports clean")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run the key drill without Python optimization")
    drill(Path(sys.argv[1]), Path(sys.argv[2]))
