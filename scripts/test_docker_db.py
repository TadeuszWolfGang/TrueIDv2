"""Integration drill driven by test-docker-db.sh with a private Compose project."""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
A, B = "198.51.100.11", "198.51.100.12"
SETTING = "/api/v1/admin/config/sycope"


def command(*args):
    return subprocess.check_output(args, text=True, timeout=160).strip()


def compose(*args):
    return command("docker", "compose", *args)


def api_session(totp_code=None):
    addr = compose("port", "web", "3000")
    assert re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]+", addr)
    # Match the existing Compose smoke tests' curl handling of loopback cookies.
    jar = Path(sys.argv[1]) / ("cookies-" + secrets.token_hex(6))

    def api(path, method="GET", body=None):
        cmd = ["curl", "--noproxy", "*", "-w", "\n%{http_code}", "--silent", "--show-error", "--max-time", "10",
               "--cookie-jar", str(jar), "-X", method, "http://" + addr + path]
        if jar.exists():
            cmd.extend(["--cookie", str(jar)])
            csrf = next(line.split("\t")[-1] for line in jar.read_text().splitlines()
                        if "\ttrueid_csrf_token\t" in line)
            cmd.extend(["-H", "X-CSRF-Token: " + csrf])
        if body:
            cmd.extend(["-H", "Content-Type: application/json", "--data-binary", "@-"])
        result = subprocess.run(cmd, text=True, input=json.dumps(body), stdout=subprocess.PIPE)
        if result.returncode:
            raise RuntimeError("Request failed: " + method + " " + path)
        payload, _, status = result.stdout.rpartition("\n")
        if status == "401":
            raise PermissionError("Rejected: " + path)
        if not status.startswith("2"):
            raise RuntimeError("HTTP " + status + " for " + path)
        return json.loads(payload) if payload else None
    credentials = {"username": "admin", "password": os.environ["TRUEID_ADMIN_PASS"]}
    if totp_code is not None:
        credentials["totp_code"] = totp_code
    assert api("/api/auth/login", "POST", credentials)["user"]["username"] == "admin"
    return api


def write(api, users, login):
    rows = [{"ip": ip, "user": user, "source": "Manual"} for ip, user in users.items()]
    assert api("/api/v2/import/events", "POST", {"events": rows})["imported"] == len(rows)
    assert api(SETTING, "PUT", {"enabled": False, "sycope_login": login})["sycope_login"] == login


def verify(api, expected, login):
    rows = api("/api/v1/mappings")["data"]
    assert {row["ip"]: row["current_users"] for row in rows} == expected
    assert api(SETTING)["sycope_login"] == login


def make(work, *args, failure=None, **options):
    result = subprocess.run(["make", *args], cwd=work, text=True, capture_output=True,
                            timeout=330, env={**os.environ, **options})
    if failure:
        assert result.returncode != 0 and "Verified" not in result.stdout, result.stdout
        assert failure in result.stderr, result.stderr
        print("Rejected:", failure, flush=True)
    elif result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout


def drill(work):
    project = os.environ["COMPOSE_PROJECT_NAME"]
    assert re.fullmatch("trueid-recovery-[0-9a-f]{24}", project)
    assert __debug__ and os.environ.get("TRUEID_RUN_ID")
    original_files = os.environ["COMPOSE_FILE"]
    api = api_session()
    login = "snapshot-" + secrets.token_hex(8)
    write(api, {A: "original"}, login)
    start = time.monotonic()
    make(work, "docker-backup")
    snapshot, = (work / "backups").iterdir()
    manifest = json.loads((snapshot / "manifest.json").read_text())
    assert manifest["source_volume"] == project + "_trueid-data"
    assert manifest["last_event_id"] == 1
    assert os.environ["CONFIG_ENCRYPTION_KEY"] not in str(manifest)
    with closing(sqlite3.connect((snapshot / "net-identity.db").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        stored = db.execute("SELECT value FROM config WHERE key='sycope_login'").fetchone()[0]
        assert stored.startswith("enc:") and login not in stored
    print("Verified online backup in %.2fs, last event ID 1, encrypted config" % (time.monotonic()-start))
    write(api, {A: "changed", B: "later"}, "changed")
    restore = ["docker-restore", "BACKUP=" + str(snapshot)]
    make(work, *restore, failure="Stop web and engine")
    compose("stop", "web")
    make(work, *restore, failure="Stop web and engine")
    compose("stop", "engine")
    damaged = work / "damaged"
    shutil.copytree(snapshot, damaged)
    (damaged / "net-identity.db").write_bytes(b"not-a-database")
    make(work, "docker-restore", "BACKUP=" + str(damaged), failure="file is not a database")
    make(work, *restore, failure="configuration key mismatch", CONFIG_ENCRYPTION_KEY=secrets.token_hex(32))
    make(work, "docker-backup", failure="Docker operation failed", COMPOSE_PROJECT_NAME=project+"-missing")
    assert list((work / "backups").iterdir()) == [snapshot]
    make(work, "docker-backup")
    cold, = [b for b in (work / "backups").iterdir() if b != snapshot]
    assert json.loads((cold / "manifest.json").read_text())["last_event_id"] == 3
    assert {file.name for file in cold.iterdir()} == {"manifest.json", "net-identity.db"}
    print("Verified stopped-stack backup after both services released the database")

    start = time.monotonic()
    output = make(work, *restore)
    volume = re.search(r"^TRUEID_RESTORE_VOLUME=(.*)$", output, re.M)[1]
    assert re.fullmatch(project + "-restore-[a-f0-9]{24}", volume)
    try:
        os.environ["TRUEID_RESTORE_VOLUME"] = volume
        os.environ["COMPOSE_FILE"] += ":" + str(ROOT / "docker-compose.restore.yml")
        compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "120")
        verify(api_session(), {A: ["original"]}, login)
        print("Recovered A, B absent, setting decrypted, login OK in %.2fs" % (time.monotonic()-start))
        make(work, "docker-backup")
        second, = [b for b in (work / "backups").iterdir() if b not in (snapshot, cold)]
        assert json.loads((second / "manifest.json").read_text())["source_volume"] == volume
        compose("stop", "web", "engine")
        os.environ["COMPOSE_FILE"] = original_files
        compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "120")
        api = api_session()
        assert api(SETTING)["sycope_login"] == "changed"
        assert {r["ip"] for r in api("/api/v1/mappings")["data"]} == {A, B}
        print("Rollback OK, original volume still contains the later changes")
    finally:
        if os.environ["COMPOSE_FILE"] != original_files:
            compose("rm", "--stop", "--force", "web", "engine")
        labels = json.loads(command("docker", "volume", "inspect", volume))[0]["Labels"]
        if labels["io.trueid.restore-project"] == project and volume.endswith(labels["io.trueid.restore-id"]):
            command("docker", "volume", "rm", volume)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run the recovery drill without Python optimization")
    drill(Path(sys.argv[1]))
