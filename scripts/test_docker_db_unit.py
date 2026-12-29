"""Offline regression checks for publishing SQLite recovery points."""
import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import docker_db, docker_sqlite
else:
    import docker_db
    import docker_sqlite


class DeployedKeys(unittest.TestCase):
    def test_only_legacy_web_allows_an_engine_without_a_key(self):
        project, volume = "fixture", "data"
        key = "ab" * 32
        fingerprint = docker_db.key_id(key)
        labels = {"io.trueid.restore-project": project}

        def service(name, env):
            return {"Id": name, "Mounts": [{"Destination": "/app/data", "Name": volume}],
                    "Config": {"Labels": {"com.docker.compose.service": name}, "Env": env}}

        engine = service("engine", [])
        legacy = service("web", ["CONFIG_ENCRYPTION_KEY=" + key])
        web = service("web", ["CONFIG_ENCRYPTION_KEY_FILE=" + docker_db.KEY_FILE])

        def check(containers):
            outputs = [json.dumps([{"Labels": labels}]), "engine web", json.dumps(containers)]
            with patch.object(docker_db, "docker", side_effect=outputs), \
                    patch.object(docker_db, "mounted_key_id", return_value=fingerprint):
                docker_db.check_source(project, volume, fingerprint)

        check([engine, legacy])
        for containers in ([web, engine], [engine, web], [engine]):
            with self.assertRaisesRegex(ValueError, "Missing deployed engine key"):
                check(containers)


class RotationFiles(unittest.TestCase):
    def test_require_protected_separate_key_files(self):
        with tempfile.TemporaryDirectory() as work:
            previous = Path.cwd()
            os.chdir(work)
            try:
                key = Path("data-key")
                key.write_bytes(b"ab" * 32 + b"\r\n")
                key.chmod(0o600)
                with patch.dict(os.environ, OLD_KEY_FILE=str(key)):
                    self.assertEqual(docker_db.rotation_key("OLD_KEY_FILE")[1],
                                     docker_db.key_id("ab" * 32))
                    key.chmod(0o644)
                    with self.assertRaisesRegex(ValueError, "private regular"):
                        docker_db.rotation_key("OLD_KEY_FILE")
                    key.chmod(0o600)
                    Path("backups").mkdir()
                    key.rename("backups/key")
                    key.symlink_to("backups/key")
                    with self.assertRaisesRegex(ValueError, "private regular"):
                        docker_db.rotation_key("OLD_KEY_FILE")
                    os.environ["OLD_KEY_FILE"] = "backups/key"
                    with self.assertRaisesRegex(ValueError, "separate key storage"):
                        docker_db.rotation_key("OLD_KEY_FILE")
            finally:
                os.chdir(previous)


class Publication(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        self.source = Path.cwd() / "live.db"
        self.conn = sqlite3.connect(self.source)
        self.addCleanup(self.conn.close)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA wal_autocheckpoint=0")
        for table in ("mappings", "events", "ip_sessions", "config"):
            self.conn.execute("CREATE TABLE " + table + " (id INTEGER PRIMARY KEY)")
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.conn.execute("INSERT INTO events VALUES (17)")
        self.conn.commit()
        self.conn.execute("INSERT INTO events VALUES (18)")
        check = patch.object(docker_db, "check_source")
        check.start()
        self.addCleanup(check.stop)
        docker = patch.object(docker_db, "docker", return_value="running")
        self.docker = docker.start()
        self.addCleanup(docker.stop)

    def test_committed_wal_and_unchanged_source(self):
        def snapshot(volume, action, stream):
            self.assertEqual(action, "backup")
            docker_sqlite.backup(self.source, Path("snapshot.db"), stream)

        with patch.object(docker_db, "helper", snapshot), contextlib.redirect_stdout(io.StringIO()):
            docker_db.backup("test", "volume", "test-key-id")
        folder, = Path("backups").iterdir()
        self.assertEqual(0o700, folder.stat().st_mode & 0o777)
        self.assertEqual(17, json.loads((folder / "manifest.json").read_text())["last_event_id"])
        self.assertEqual(18, self.conn.execute("SELECT max(id) FROM events").fetchone()[0])
        self.assertEqual(("wal",), self.conn.execute("PRAGMA journal_mode").fetchone())
        with contextlib.closing(sqlite3.connect(folder / docker_db.DB)) as db:
            self.assertEqual(("delete",), db.execute("PRAGMA journal_mode").fetchone())

    def standalone_wal(self):
        # Model a clean shutdown even on platforms that persist WAL sidecars.
        with contextlib.closing(sqlite3.connect(self.source)) as live, \
                contextlib.closing(sqlite3.connect("clean.db")) as db:
            live.backup(db)
        folder = Path.cwd() / "stopped"
        folder.mkdir()
        source = folder / docker_db.DB
        source.write_bytes(Path("clean.db").read_bytes())
        self.assertEqual(source.read_bytes()[18:20], b"\x02\x02")
        return source

    def test_stopped_wal_readonly_mount_without_sidecars(self):
        source = self.standalone_wal()
        before = source.read_bytes()
        source.chmod(0o400)
        source.parent.chmod(0o500)
        self.addCleanup(source.parent.chmod, 0o700)
        self.docker.return_value = ""

        def snapshot(volume, action, stream):
            self.assertEqual(action, "backup-offline")
            docker_sqlite.backup(source, Path("snapshot.db"), stream, offline=True)

        with patch.object(docker_db, "helper", snapshot), contextlib.redirect_stdout(io.StringIO()):
            folder = docker_db.backup("test", "volume", "test-key-id")
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual(list(source.parent.iterdir()), [source])
        self.assertEqual(17, docker_db.metadata(folder / docker_db.DB)["last_event_id"])
        self.assertEqual((folder / docker_db.DB).read_bytes()[18:20], b"\x01\x01")

    def stopped_pair(self):
        # Model a crash after a commit with the last row only in the WAL.
        folder = Path.cwd() / "crashed"
        folder.mkdir()
        source = folder / docker_db.DB
        wal = Path(str(source) + "-wal")
        source.write_bytes(self.source.read_bytes())
        wal.write_bytes(Path(str(self.source) + "-wal").read_bytes())
        return source, wal

    def test_offline_readonly_wal_rebuilds_missing_or_stale_shm(self):
        source, wal = self.stopped_pair()
        main = Path("main.db")
        main.write_bytes(source.read_bytes())
        self.assertIsNone(docker_db.metadata(main)["last_event_id"])
        self.addCleanup(source.parent.chmod, 0o700)
        for state in ("missing", "stale"):
            with self.subTest(shm=state):
                if state == "stale":
                    source.parent.chmod(0o700)
                    Path(str(source) + "-shm").write_bytes(b"stale")
                for file in source.parent.iterdir():
                    file.chmod(0o400)
                source.parent.chmod(0o500)
                original = {p: p.read_bytes() for p in source.parent.iterdir()}
                self.assertIn(wal, original)
                data = io.BytesIO()
                target = Path(state + ".db")
                docker_sqlite.backup(source, target, data, offline=True)
                self.assertEqual(original, {p: p.read_bytes() for p in source.parent.iterdir()})
                self.assertEqual(data.getvalue(), target.read_bytes())
                self.assertEqual(data.getvalue()[18:20], b"\x01\x01")
                published = Path("published.db")
                published.write_bytes(data.getvalue())
                self.assertEqual(17, docker_db.metadata(published)["last_event_id"])

    def test_offline_delete_rolls_back_hot_journal_on_private_copy(self):
        source = Path("interrupted.db")
        journal = Path("interrupted.db-journal")
        with contextlib.closing(sqlite3.connect("original.db")) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA cache_size=3")
            db.execute("PRAGMA cache_spill=1")
            db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, payload BLOB)")
            db.execute("INSERT INTO events VALUES(17,NULL)")
            db.commit()
            committed_size = Path("original.db").stat().st_size
            db.executemany("INSERT INTO events VALUES(?,zeroblob(8192))", [(i,) for i in range(18, 76)])
            source.write_bytes(Path("original.db").read_bytes())
            journal.write_bytes(Path("original.db-journal").read_bytes())
        self.assertGreater(source.stat().st_size, committed_size)
        original = (source.read_bytes(), journal.read_bytes())
        data = io.BytesIO()
        docker_sqlite.backup(source, Path("snapshot.db"), data, offline=True)
        self.assertEqual(original, (source.read_bytes(), journal.read_bytes()))
        self.assertEqual(len(data.getvalue()), committed_size)
        Path("backup.db").write_bytes(data.getvalue())
        with contextlib.closing(sqlite3.connect("backup.db")) as db:
            self.assertEqual([(17,)], db.execute("SELECT id FROM events").fetchall())

    def test_offline_rejects_replaced_wal_even_with_identical_bytes(self):
        source, wal = self.stopped_pair()
        copy_file = docker_sqlite.copy_stopped_file

        def replaced(src, dst, expected, deadline):
            copy_file(src, dst, expected, deadline)
            if Path(src) == wal:
                replacement = wal.with_suffix(".new")
                replacement.write_bytes(wal.read_bytes())
                replacement.replace(wal)

        data = io.BytesIO()
        with patch.object(docker_sqlite, "copy_stopped_file", replaced), \
                self.assertRaisesRegex(RuntimeError, "source changed"):
            docker_sqlite.backup(source, Path("snapshot.db"), data, offline=True)
        self.assertEqual(data.getvalue(), b"")

    def test_rejects_linked_main_and_sidecars(self):
        source = self.standalone_wal()
        data = io.BytesIO()
        for suffix in ("-wal", "-shm", "-journal", ""):
            path = Path(str(source) + suffix)
            if not suffix:
                path.unlink()
            path.symlink_to(self.source)
            for offline in (False, True):
                with self.subTest(suffix=suffix, offline=offline), \
                        self.assertRaisesRegex(RuntimeError, "Unsafe SQLite"):
                    docker_sqlite.backup(source, Path("snapshot.db"), data, offline=offline)
            path.unlink()
        self.assertEqual(data.getvalue(), b"")

    def test_offline_checks_space_for_wal_recovery_before_copy(self):
        source, wal = self.stopped_pair()
        with patch.object(docker_sqlite.shutil, "disk_usage") as space:
            space.return_value.free = source.stat().st_size + wal.stat().st_size
            with self.assertRaisesRegex(RuntimeError, "Insufficient space"):
                docker_sqlite.backup(source, Path("snapshot.db"), io.BytesIO(), offline=True)
        self.assertFalse(Path("snapshot.db").exists())

    def test_sidecar_appearing_during_offline_copy_aborts_backup(self):
        source = self.standalone_wal()
        wal = Path(str(source) + "-wal")

        copy_file = docker_sqlite.copy_stopped_file

        def interrupted(src, dst, expected, deadline):
            copy_file(src, dst, expected, deadline)
            wal.write_bytes(b"new")

        data = io.BytesIO()
        with patch.object(docker_sqlite, "copy_stopped_file", interrupted), \
                self.assertRaisesRegex(RuntimeError, "source changed"):
            docker_sqlite.backup(source, Path("snapshot.db"), data, offline=True)
        self.assertEqual(data.getvalue(), b"")
        self.assertEqual(wal.read_bytes(), b"new")

    def test_stack_restarted_before_offline_publication(self):
        self.docker.side_effect = ["", "", "", "restarted"]
        with patch.object(docker_db, "helper"), self.assertRaisesRegex(ValueError, "Stop web"):
            docker_db.backup("test", "volume", "test-key-id")
        self.assertEqual([], list(Path("backups").iterdir()))

    def test_reject_snapshot_with_sidecars_before_volume_creation(self):
        source = self.standalone_wal()
        info = docker_db.metadata(source)
        info.update(format=1, key_id="test-key-id")
        (source.parent / "manifest.json").write_text(json.dumps(info))
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(source) + suffix)
            sidecar.touch()
            with self.subTest(suffix=suffix), patch.object(docker_db, "offline"), \
                    self.assertRaisesRegex(ValueError, "standalone"):
                docker_db.restore("test", "volume", "test-key-id", source.parent)
            self.docker.assert_not_called()
            sidecar.unlink()

    def test_failed_or_truncated_stream_never_published(self):
        def partial(volume, action, stream):
            stream.write(b"partial")
            raise subprocess.CalledProcessError(1, ["docker"])

        for helper, exc in ((partial, subprocess.CalledProcessError),
                            (lambda volume, action, stream: stream.write(b"broken"), sqlite3.DatabaseError)):
            with self.subTest(helper=helper), patch.object(docker_db, "helper", helper):
                with self.assertRaises(exc):
                    docker_db.backup("test", "volume", "test-key-id")
                self.assertEqual([], list(Path("backups").iterdir()))

    def test_valid_but_changed_database_rejected_before_volume_creation(self):
        db = Path("net-identity.db")
        with db.open("xb") as stream:
            docker_sqlite.backup(self.source, Path("snapshot.db"), stream)
        with contextlib.closing(sqlite3.connect(db)) as target:
            info = docker_db.metadata(db)
            info.update(format=1, key_id="test-key-id")
            Path("manifest.json").write_text(json.dumps(info))
            target.execute("INSERT INTO config VALUES (1)")
            target.commit()
        self.assertEqual(17, docker_db.metadata(db)["last_event_id"])
        with patch.object(docker_db, "offline"), patch.object(docker_db, "docker") as docker:
            with self.assertRaisesRegex(ValueError, "checksum"):
                docker_db.restore("test", "volume", "test-key-id", Path.cwd())
            docker.assert_not_called()

    def test_reject_other_sqlite_schema(self):
        with sqlite3.connect("other.db") as db:
            db.execute("CREATE TABLE other(id INTEGER PRIMARY KEY)")
        with self.assertRaisesRegex(ValueError, "Not a TrueID snapshot"):
            docker_db.metadata(Path("other.db"))
