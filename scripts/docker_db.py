"""Host side of make docker-backup / docker-rotate-key / docker-restore. Never replaces a live volume."""
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

IMAGE = "python:3.11-slim@sha256:673719e071ecf27434fd2635bbd8d00f49f4fdd81f243143438a42ced8bedf60"
HELPER = Path(__file__).with_name("docker_sqlite.py")
DB = "net-identity.db"
VOLUME = "trueid-data"
SECRET = "config_encryption_key"
KEY_FILE = "/run/secrets/" + SECRET


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def key_id(value):
    if not value:
        return None
    require(re.fullmatch(r"[a-fA-F0-9]{64}", value), "Invalid CONFIG_ENCRYPTION_KEY")
    return hashlib.sha256(bytes.fromhex(value)).hexdigest()[:16]


def configuration():
    # Full Compose output contains secrets. Keep it in memory only.
    config = json.loads(docker("compose", "config", "--format", "json"))
    services = config["services"]
    require(config.get("secrets", {}).get(SECRET, {}).get("environment") == "CONFIG_ENCRYPTION_KEY",
            "Expected the shared Compose configuration secret")
    for service in ("web", "engine"):
        spec = services[service]
        mounts = [v for v in spec["volumes"] if v["target"] == "/app/data"]
        require(len(mounts) == 1 and mounts[0]["type"] == "volume" and mounts[0]["source"] == VOLUME,
                "Both services must use the named trueid-data volume")
        url = spec["environment"]["DATABASE_URL"].split("?")[0]
        require(url == "sqlite:///app/data/" + DB, "Unsupported database path")
        require(spec["environment"].get("CONFIG_ENCRYPTION_KEY_FILE") == KEY_FILE
                and "CONFIG_ENCRYPTION_KEY" not in spec["environment"]
                and any(s["source"] == SECRET and s.get("target", KEY_FILE) in (SECRET, KEY_FILE)
                        for s in spec.get("secrets", [])), "Missing shared service key")
    name = config["volumes"][VOLUME]["name"]
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+", name), "Invalid volume name")
    # Compose resolves the caller's environment and .env. Never persist or print this output.
    values = docker("compose", "config", "--environment").splitlines()
    keys = [line.partition("=")[2] for line in values if line.startswith("CONFIG_ENCRYPTION_KEY=")]
    require(len(keys) == 1 and keys[0], "Missing CONFIG_ENCRYPTION_KEY")
    return config["name"], name, key_id(keys[0])


def mounted_key_id(container_id):
    # Distroless containers have no shell. Read only the fixed secret file
    # from the identified container (also works while stopped), in memory.
    data = subprocess.check_output(["docker", "cp", container_id + ":" + KEY_FILE, "-"])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        entry = archive.next()
        require(entry and entry.isfile() and entry.name == SECRET and entry.size == 64,
                "Invalid mounted configuration key")
        raw = archive.extractfile(entry).read()
        require(re.fullmatch(rb"[0-9a-fA-F]{64}", raw), "Invalid mounted configuration key")
        return key_id(raw.decode("ascii"))


def check_source(project, volume, key):
    # A missing volume must not be silently created by docker run.
    labels = json.loads(docker("volume", "inspect", volume))[0]["Labels"] or {}
    require((labels.get("com.docker.compose.project") == project and
             labels.get("com.docker.compose.volume") == VOLUME) or
            labels.get("io.trueid.restore-project") == project,
            "Source volume does not belong to this TrueID project")
    ids = docker("compose", "ps", "-aq", "engine", "web").split()
    if not ids:
        return
    containers = json.loads(docker("inspect", *ids))
    # Only the previous two-service layout can legitimately lack an engine key.
    legacy_web = False
    missing_engine = False
    shared_secret = False
    for container in containers:
        mounted = [m.get("Name") for m in container["Mounts"] if m["Destination"] == "/app/data"]
        require(mounted == [volume], "Compose configuration and deployed data volume differ")
        cfg = container["Config"]
        service = cfg["Labels"]["com.docker.compose.service"]
        env = dict(item.split("=", 1) for item in cfg["Env"] if "=" in item)
        if "CONFIG_ENCRYPTION_KEY_FILE" in env:
            shared_secret = True
            require(env["CONFIG_ENCRYPTION_KEY_FILE"] == KEY_FILE and "CONFIG_ENCRYPTION_KEY" not in env,
                    "Invalid deployed key source")
            actual = mounted_key_id(container["Id"])
        else:
            # A pre-upgrade backup must still work with the old web-only key.
            if service == "engine" and "CONFIG_ENCRYPTION_KEY" not in env:
                missing_engine = True
                continue
            actual = key_id(env.get("CONFIG_ENCRYPTION_KEY"))
            legacy_web |= service == "web"
        require(actual == key, "Deployed configuration key differs from Compose")
    require(not missing_engine or (legacy_web and not shared_secret), "Missing deployed engine key")


def offline(volume):
    require(not docker("compose", "ps", "-q", "web", "engine"),
            "Stop web and engine before restoring or rotating")
    require(not docker("ps", "-q", "--filter", "volume=" + volume),
            "A running container still mounts the data volume")


def metadata(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size, "Invalid snapshot file")
    require(not any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")),
            "Expected a standalone snapshot without SQLite sidecars")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    # This file is a standalone SQLite backup with no live journal.
    conn = sqlite3.connect(path.absolute().as_uri() + "?immutable=1", uri=True)
    try:
        conn.execute("PRAGMA trusted_schema=OFF")
        require(conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity check failed")
        for table in ("mappings", "events", "config", "ip_sessions"):
            require(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone(),
                    "Not a TrueID snapshot")
        last_id = conn.execute("SELECT max(id) FROM events").fetchone()[0]
    finally:
        conn.close()
    return {"sha256": digest.hexdigest(), "last_event_id": last_id}


def helper(volume, action, stream, digest=None):
    cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges"]
    mount = "type=volume,volume-nocopy,src=" + volume + ",dst=/data"
    if action in ("backup", "backup-offline"):
        cmd += ["--user", "65532:65532", "--mount", mount + ",readonly"]
    else:
        # A fresh volume is owned by root. Only CHOWN is needed for handoff.
        cmd += ["-i", "--read-only", "--cap-add", "CHOWN", "--mount", mount]
    cmd += [IMAGE, "python", "-I", "-B", "-c", HELPER.read_text(), action]
    if action in ("backup", "backup-offline"):
        subprocess.run(cmd, check=True, stdout=stream)
    else:
        subprocess.run(cmd + [digest], check=True, stdin=stream)


def publish(stage, volume, key):
    info = metadata(stage / DB)
    now = datetime.datetime.now(datetime.timezone.utc)
    info.update(format=1, created_utc=now.isoformat(), source_volume=volume, key_id=key)
    with (stage / "manifest.json").open("x") as stream:
        json.dump(info, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    dest = stage.parent / (now.strftime("trueid-%Y%m%dT%H%M%SZ-") + secrets.token_hex(6))
    stage.rename(dest)
    return dest


def backup(project, volume, key):
    check_source(project, volume, key)
    # Only use a private copy to recover the database and any crash
    # journal if no container has the volume open.
    stopped = not docker("ps", "-q", "--filter", "volume=" + volume)
    if stopped:
        offline(volume)
    root = Path("backups")
    root.mkdir(exist_ok=True, mode=0o700)
    require(not root.is_symlink() and root.is_dir(), "Unsafe backups path")
    stage = Path(tempfile.mkdtemp(prefix=".snapshot-", dir=root))
    try:
        with (stage / DB).open("xb") as stream:
            helper(volume, "backup-offline" if stopped else "backup", stream)
            os.fsync(stream.fileno())
        if stopped:
            offline(volume)
        dest = publish(stage, volume, key)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    print("Verified backup:", dest, flush=True)
    return dest


def rotation_key(name):
    path = Path(os.environ[name]).absolute()
    require(not path.is_symlink() and path.is_file() and not path.stat().st_mode & 0o077,
            "Expected a private regular key file (mode 0600)")
    require((Path("backups").resolve() not in path.resolve().parents) and "," not in str(path),
            "Use separate key storage outside backups")
    with path.open("rb") as stream:
        raw = stream.read(67)
    require(re.fullmatch(rb"[0-9a-fA-F]{64}(?:\r?\n)?", raw), "Invalid rotation key file")
    return path, key_id(raw.strip().decode("ascii"))


def rotate(project, volume, key):
    offline(volume)
    old, old_id = rotation_key("OLD_KEY_FILE")
    new, new_id = rotation_key("NEW_KEY_FILE")
    require(old_id == key, "Source key differs from Compose")
    require(old_id != new_id, "Expected two different keys")
    engine = docker("compose", "ps", "-aq", "engine")
    require(re.fullmatch(r"[a-f0-9]{12,64}", engine), "Expected one stopped engine")
    image = docker("inspect", "--format", "{{.Image}}", engine)
    source = backup(project, volume, key)
    stage = Path(tempfile.mkdtemp(prefix=".snapshot-", dir=source.parent))
    try:
        # Keep the original volume out of the rotation container entirely.
        args = ["run", "--rm", "--network", "none", "--read-only", "--cap-drop=ALL",
                "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}"]
        for path, target in [(source, "/source"), (stage, "/output"),
                             (old, "/keys/old"), (new, "/keys/new")]:
            mount = f"type=bind,src={path.resolve()},dst={target}"
            args.extend(["--mount", mount if path == stage else mount + ",readonly"])
        result = json.loads(docker(*args, image, "/usr/local/bin/trueid-key", "rotate",
                                   "/source/" + DB, "/output/" + DB, "/keys/old", "/keys/new"))
        require(result["key_id"] == new_id and result["legacy"] == 0, "Rotated key mismatch")
        offline(volume)
        dest = publish(stage, volume, new_id)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    print("Verified rotated backup:", dest)
    print("New key ID:", new_id, "Verified values:", result["values"])
    print("Services remain stopped. Follow docs/KEY_ROTATION.md before enabling writes.")


def restore(project, volume, key, source):
    offline(volume)
    manifest = source / "manifest.json"
    require(not source.is_symlink() and not manifest.is_symlink() and manifest.is_file(),
            "Expected a backup directory containing manifest.json")
    info = json.loads(manifest.read_text())
    require(info["format"] == 1 and info["key_id"] == key, "Backup format or configuration key mismatch")
    for field, value in metadata(source / DB).items():
        require(info[field] == value, "Invalid backup manifest or checksum")
    token = secrets.token_hex(12)
    target = project + "-restore-" + token
    docker("volume", "create", "--label", "io.trueid.restore-project=" + project,
           "--label", "io.trueid.restore-id=" + token, target)
    labels = json.loads(docker("volume", "inspect", target))[0]["Labels"] or {}
    require(labels.get("io.trueid.restore-id") == token, "Recovery volume ownership mismatch")
    try:
        with (source / DB).open("rb") as stream:
            helper(target, "restore", stream, info["sha256"])
        offline(volume)
    except BaseException:
        print("Restore incomplete. Do not activate volume " + target, file=sys.stderr)
        raise
    print("Verified recovery volume:", target)
    print("Previous volume unchanged:", volume)
    print("Services are still stopped. Follow docs/DEPLOYMENT.md to activate or roll back.")
    print("TRUEID_RESTORE_VOLUME=" + target)


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["backup"]:
        backup(*configuration())
    elif sys.argv[1:] == ["rotate"]:
        rotate(*configuration())
    elif sys.argv[1:] == ["restore"] and os.environ.get("BACKUP"):
        restore(*configuration(), Path(os.environ["BACKUP"]))
    else:
        sys.exit("Usage: make docker-backup | docker-rotate-key OLD_KEY_FILE=... NEW_KEY_FILE=... | docker-restore BACKUP=...")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit("Docker operation failed (exit %d)" % error.returncode)
    except tarfile.TarError:
        sys.exit("Cannot read the mounted configuration key")
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, IndexError) as error:
        sys.exit("Database operation failed: " + str(error))
