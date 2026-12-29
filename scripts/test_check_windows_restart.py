"""Engine-level checks for the restart trial, including retries with new IDs."""
from contextlib import closing
from datetime import date
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).with_name("check_windows_restart.py")


class RestartTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.database = Path(tmp.name) / "engine #1.db"
        self.fixture = Path(tmp.name) / "rows.csv"
        self.rows = []
        self.ids = []
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, agent, windows_record_id TEXT,"
                       " user, ip, source, event_kind, windows_event_id, outcome, agent_delivery_id)")
            db.execute("CREATE TABLE ip_sessions (ip, is_active)")
            db.execute("INSERT INTO events(id, agent) VALUES (2, 'other')")
            db.execute("INSERT INTO ip_sessions VALUES ('192.0.2.78', 1)")
            offset = 0
            for i, name in enumerate(("first", "longer-name", "last")):
                # Exercise a day boundary and variable byte offsets.
                day = date(2025, 1, 15 if i == 0 else 16)
                row = f"15,{day:%m/%d/%y},12:30:00,NACK,192.0.2.77,{name},020000000043\r\n"
                self.rows.append(row.encode("ascii"))
                key = str(((day - date(1970, 1, 1)).days << 48) | offset)
                self.ids.append(key)
                db.execute("INSERT INTO events VALUES (?, 'trial', ?, ?, '192.0.2.77', "
                           "'DhcpLease', 'dhcp', 15, 'denied', ?)",
                           (2 * i + 1, key, name, f"{i+10:032x}"))
                offset += len(self.rows[-1])
        self.fixture.write_bytes(b"".join(self.rows))

    def run_check(self, *args, failure=None):
        result = subprocess.run(
            [sys.executable, "-IB", SCRIPT, self.database, "trial", self.fixture, *args],
            text=True, capture_output=True, timeout=10)
        if failure is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(failure, result.stderr)
            self.assertEqual(result.stdout, "")
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def change(self, statement, params=()):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(statement, params)

    def test_exact_order_preserves_large_record_ids_and_ignores_other_agents(self):
        result = self.run_check("--expected-count", "3")
        self.assertEqual(result, dict(fixture_rows=3, engine_rows=3, unique_records=3,
                                      unique_deliveries=3, first_record_id=self.ids[0],
                                      last_record_id=self.ids[-1], missing=0, duplicates=0, sessions=0))
        self.assertEqual(result, self.run_check())

    def test_reordered_or_missing_suffix(self):
        self.change("UPDATE events SET id=6 WHERE id=3")
        self.run_check(failure="line 2 expected record")
        self.change("DELETE FROM events WHERE id>1")
        self.run_check(failure="incomplete replay")

    def test_duplicate_cannot_hide_a_missing_record_or_survive_at_the_end(self):
        self.change("INSERT INTO events SELECT 7, agent, windows_record_id, user, ip, source, "
                    "event_kind, windows_event_id, outcome, ? FROM events WHERE id=5", ("c" * 32,))
        self.run_check(failure="extra event")
        self.change("DELETE FROM events WHERE id=3")
        self.run_check(failure="line 2 expected record")

    def test_invalid_or_reused_delivery_id(self):
        for token in [None, "ABCDEF" * 5 + "AA", "abc", "g" * 32, f"{10:032x}"]:
            with self.subTest(token=token):
                self.change("UPDATE events SET agent_delivery_id=? WHERE id=3", (token,))
                self.run_check(failure="delivery ID")

    def test_wrong_payload_and_inactive_session_are_failures(self):
        self.change("UPDATE events SET windows_event_id=10 WHERE id=3")
        self.run_check(failure="line 2")
        self.change("UPDATE events SET windows_event_id=15, user='wrong' WHERE id=3")
        self.run_check(failure="line 2")
        self.change("UPDATE events SET user='longer-name' WHERE id=3")
        self.change("INSERT INTO ip_sessions VALUES ('192.0.2.77', 0)")
        self.run_check(failure="has a session")

    def test_truncated_or_ambiguous_source_cannot_pass(self):
        self.run_check("--expected-count", "4", failure="expected 4")
        self.fixture.write_bytes(self.rows[0] * 2)
        self.run_check(failure="unique hostname")
        self.fixture.write_bytes(self.rows[0].replace(b"\r\n", b"\n"))
        self.run_check(failure="CRLF")
        self.fixture.write_bytes(b"")
        self.run_check(failure="nonempty")


if __name__ == "__main__":
    unittest.main()
