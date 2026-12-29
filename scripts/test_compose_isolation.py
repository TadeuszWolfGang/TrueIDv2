"""Opt-in Docker regression for both local validation entry points.

Run explicitly on a disposable Docker host. Compose, images, networks, volumes
and signal handling are real. Replace application binaries, HTTP and expensive
non-Compose tools in a temporary checkout. No scanners or Rust builds run.
"""
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
SCRIPTS = ("compose-e2e-validate.sh", "security-pipeline.sh")


def docker(*args):
    return subprocess.check_output([DOCKER, *args], text=True, timeout=60).strip()


def executable(path, body):
    path.write_text("#!/usr/bin/env bash\nset -eu\n" + body + "\n")
    path.chmod(0o755)


def fixture(root):
    scripts = root / "scripts"
    scripts.mkdir()
    for name in (*SCRIPTS, "compose-validation.sh", "check_readiness.py"):
        shutil.copy(ROOT / "scripts" / name, scripts)
    for name in ("smoke-test.sh", "repo-e2e-validate.sh"):
        executable(scripts / name, 'test "$1" = "$BASE_URL"')
    for name in ("Makefile", "docker-compose.validation.yml", "zap-baseline.conf", ".trivyignore"):
        shutil.copy(ROOT / name, root)
    base = (ROOT / "docker-compose.yml").read_text()
    (root / "docker-compose.yml").write_text(
        base.replace("interval: 30s", "interval: 200ms").replace("start_period: 10s", "start_period: 0s")
    )
    (root / "Dockerfile").write_text("""FROM ubuntu:24.04
COPY engine /usr/local/bin/trueid-engine
RUN ln -s /usr/bin/true /usr/local/bin/trueid-probe && \
    ln -s /usr/bin/true /usr/local/bin/trueid && \
    ln -s /usr/local/bin/trueid-engine /usr/local/bin/trueid-web
""")
    executable(root / "engine", """
if [ "${RADIUS_SECRET:-}" = fail-start ]; then exit 23; fi
exec sleep infinity""")
    (root / ".dockerignore").write_text("*\n!engine\n")
    tools = root / "tools"
    tools.mkdir()
    executable(tools / "cargo", "exit 0")
    executable(tools / "docker", r"""
case "$1" in
  pull|run) exit 0 ;;
  compose)
    # Never allow an unscoped call to touch the surrounding Docker host.
    [[ "$*" == *" -p trueid-"* && "$*" == *'docker-compose.validation.yml '* ]] || exit 91
    ;;
esac
exec "$REAL_DOCKER" "$@"
""")
    executable(tools / "python3", r"""
if [ "$1" = -m ] && [ "$2" = venv ]; then
  mkdir -p "$3/bin"
  printf '%s\n' '#!/bin/sh' 'if [ "$1" = -m ]; then exit 0; fi' 'exec "$REAL_PYTHON" "$@"' > "$3/bin/python"
  printf '%s\n' '#!/bin/sh' 'echo "Operations: 6 selected / 112 total"' 'echo "Tested: 6"' > "$3/bin/schemathesis"
  chmod +x "$3/bin/"*
elif [ "$1" = -I ] || [ "$1" = -c ] || [ "$1" = - ]; then
  exec "$REAL_PYTHON" "$@"
fi
""")
    executable(tools / "curl", r"""
[[ "$*" == *"$BASE_URL"* ]] || exit 92
# Synchronize on the first request after readiness. The deliberate pause
# can outlast the four-second timeout of the real readiness check.
if [[ "$*" != */ready ]] && [ "$SCENARIO" = pause ] && [ ! -e "$MARKER" ]; then
    echo "$BASE_URL" > "$MARKER"
    for i in {1..300}; do [ ! -e "$RELEASE" ] || break; sleep 0.1; done
fi
case "$*" in
  */ready) printf '{"status":"ready"}\n200' ;;
  */health*|*metrics?token=*) echo 200 ;;
  */api/v1/api-keys*) echo '{"key":"fixture"}' > "${HYPOTHESIS_STORAGE_DIRECTORY%/*}/api-key.json"; echo 201 ;;
  */api/auth/login*)
    if [[ "$*" == *cookies.txt* ]]; then
        echo 'a b c d e trueid_csrf_token fixture' > "${HYPOTHESIS_STORAGE_DIRECTORY%/*}/cookies.txt"
        echo 200
    else echo 429; fi ;;
  *) echo 401 ;;
esac
""")


@unittest.skipUnless(os.getenv("TRUEID_TEST_DOCKER") == "1", "requires disposable Docker host")
class Isolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="trueid compose ")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        fixture(cls.root)
        cls.control = "trueid-control-" + secrets.token_hex(12)
        cls.volume = cls.control + "_trueid-data"
        control_file = cls.root / "control.yml"
        control_file.write_text("""services:
  sentinel:
    image: ubuntu:24.04
    command: sleep infinity
    volumes: [trueid-data:/data]
volumes:
  trueid-data: {}
""")
        cls.args = ("compose", "--env-file", "/dev/null", "-p", cls.control, "-f", str(control_file))
        docker(*cls.args, "up", "-d")
        cls.addClassCleanup(cls.teardown_control)
        cls.cid = docker(*cls.args, "ps", "-q", "sentinel")
        cls.record = secrets.token_hex(16)
        with sqlite3.connect(cls.root / "control.db") as db:
            db.execute("CREATE TABLE sentinel(token TEXT)")
            db.execute("INSERT INTO sentinel VALUES (?)", (cls.record,))
        docker("cp", str(cls.root / "control.db"), cls.cid + ":/data/control.db")
        cls.identity = docker("volume", "inspect", cls.volume)
        (cls.root / ".env").write_text("COMPOSE_PROJECT_NAME=" + cls.control + "\nWEB_PORT=3000\n")
        (cls.root / "docker-compose.override.yml").write_text("invalid override: [\n")

    @classmethod
    def teardown_control(cls):
        if docker("volume", "inspect", "--format", '{{index .Labels "com.docker.compose.project"}}',
                  cls.volume) != cls.control:
            raise RuntimeError("foreign control volume")
        docker(*cls.args, "down", "--volumes", "--timeout", "1")

    def check_control(self):
        self.assertEqual(self.identity, docker("volume", "inspect", self.volume))
        self.assertEqual(self.cid, docker(*self.args, "ps", "-q", "sentinel"))
        copy = self.root / ("read-" + secrets.token_hex(6) + ".db")
        docker("cp", self.cid + ":/data/control.db", str(copy))
        with sqlite3.connect(copy) as db:
            self.assertEqual([(self.record,)], db.execute("SELECT token FROM sentinel").fetchall())

    def start(self, script, scenario, **options):
        self.check_control()
        marker = self.root / secrets.token_hex(8)
        env = dict(PATH=str(self.root / "tools") + os.pathsep + os.environ["PATH"],
                   HOME=os.environ["HOME"], REAL_DOCKER=DOCKER, REAL_PYTHON=sys.executable,
                   COMPOSE_PROJECT_NAME=self.control, COMPOSE_FILE=str(self.root / "control.yml"),
                   WEB_PORT="3000", SCENARIO=scenario, MARKER=str(marker), RELEASE=str(marker)+".go",
                   RADIUS_SECRET=scenario, TMPDIR=str(self.root), **options)
        for key in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            if key in os.environ:
                env[key] = os.environ[key]
        proc = subprocess.Popen(["bash", str(self.root / "scripts" / script)], env=env, cwd=self.root.parent,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        self.addCleanup(self.stop, proc)
        return proc, marker

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=30)
        proc.stdout.close()

    def running(self, run):
        proc, marker = run
        for _ in range(500):
            if marker.exists() and marker.read_text().strip():
                url = marker.read_text().strip()
                self.assertRegex(url, r"^http://127\.0\.0\.1:[1-9][0-9]+$")
                return url
            if proc.poll() is not None:
                self.fail(proc.communicate()[0])
            time.sleep(.1)
        self.fail("web endpoint was not reached")

    def project_name(self, output):
        match = re.search(r"Validation project: (trueid-(?:e2e|security)-[a-f0-9]{24})", output)
        self.assertIsNotNone(match, output[-1000:])
        return match[1]

    def finished(self, run, expected):
        proc, marker = run
        Path(str(marker)+".go").touch()
        output = proc.communicate(timeout=90)[0]
        self.assertEqual(proc.returncode, expected, output[-1500:])
        project = self.project_name(output)
        reports = next(self.root.glob("*-reports/" + project))
        cleanup = (reports / "cleanup.log").read_text()
        if expected == 1:
            self.assertFalse((reports / "web-url.txt").exists())
        self.assertIn(project + "_trueid-data", cleanup, output[-1000:])
        self.assertIn(project + "-engine:latest", cleanup)
        self.assertIn(project + "-web:latest", cleanup)
        for kind in ("container", "network", "volume"):
            flag = "-aq" if kind == "container" else "-q"
            self.assertEqual("", docker(kind, "ls", flag, "--filter", "label=com.docker.compose.project=" + project))
        self.assertEqual("", docker("image", "ls", "-q", "--filter", "reference=" + project + "-*:latest"))
        self.check_control()
        print(project, "exit", expected, "clean, control SQLite intact", flush=True)

    def test_keep_stack(self):
        proc, _ = self.start(SCRIPTS[0], "keep", TRUEID_E2E_KEEP_STACK="true")
        output = proc.communicate(timeout=90)[0]
        self.assertEqual(proc.returncode, 0, output[-1000:])
        project = self.project_name(output)
        self.assertIn("Kept project " + project, output)
        owner = docker("volume", "inspect", "--format", '{{index .Labels "io.trueid.validation-run"}}',
                       project + "_trueid-data")
        self.assertRegex(owner, r"^[a-f0-9]{32}$")
        try:
            ids = docker("container", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project)
            self.assertEqual(2, len(ids.splitlines()))
            self.check_control()
        finally:
            subprocess.run(
                ["bash", "-euc", 'source "$1"; PROJECT="$2"; TRUEID_RUN_ID="$3"; '
                 'for kind in container network volume image; do validation_remove "$kind"; done',
                 "test", str(self.root / "scripts/compose-validation.sh"), project, owner],
                check=True, stdout=subprocess.DEVNULL, timeout=30)

    def test_refuse_unowned_volume(self):
        # Even a matching Compose project label alone is insufficient.
        result = subprocess.run(
            ["bash", "-euc", 'source "$1"; PROJECT="$2"; TRUEID_RUN_ID="$3"; validation_remove volume',
             "test", str(self.root / "scripts/compose-validation.sh"), self.control, secrets.token_hex(16)],
            capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to remove unowned volume", result.stderr)
        self.check_control()

    def test_parallel_success(self):
        first, second = [self.start(script, "pause") for script in SCRIPTS]
        first_url, second_url = self.running(first), self.running(second)
        self.assertNotEqual(first_url, second_url)
        print("distinct bindings:", first_url, second_url, flush=True)
        self.finished(first, 0)
        self.assertIsNone(second[0].poll())
        self.finished(second, 0)

    def test_partial_start(self):
        for script in SCRIPTS:
            with self.subTest(script=script):
                self.finished(self.start(script, "fail-start"), 1)

    def test_interrupt(self):
        for script in SCRIPTS:
            with self.subTest(script=script):
                run = self.start(script, "pause")
                self.running(run)
                os.killpg(run[0].pid, signal.SIGTERM)
                self.finished(run, 143)


if __name__ == "__main__":
    unittest.main(verbosity=2)
