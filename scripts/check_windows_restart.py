"""Verify one isolated DHCP restart trial against a read-only engine database.

Use the complete original bytes of one fresh audit file and a dedicated agent
name across all restarts. Process counters reset, so the file is the inventory.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import sys

# The acceptance scripts also run with python3 -IB.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_windows_recovery import manifest


def audit_rows(rows):
    for line, row in enumerate(rows, 1):
        if not row.endswith(b"\r\n") or b"\r" in row[:-2]:
            raise ValueError(f"line {line} must retain its original CRLF ending")
        yield row


def verify(database, agent, fixture, expected_count=None):
    with fixture.open("rb") as rows:
        records = manifest(audit_rows(rows))
    if not records or not all(name.strip() for name in records.values()):
        raise ValueError("expected a nonempty fixture with named hosts")
    if expected_count is not None and len(records) != expected_count:
        raise ValueError(f"expected {expected_count} input rows, found {len(records)}")

    tokens = set()
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        # Both checks must see the same snapshot, even on a live lab engine.
        db.execute("BEGIN")
        history = db.execute(
            "SELECT windows_record_id, user, ip, source, event_kind, windows_event_id, "
            "outcome, agent_delivery_id FROM events WHERE agent=? ORDER BY id", (agent,))
        # Agent selection is the only filter. Ordering by source ID or filtering
        # failures out of the query would conceal gaps and replay errors.
        for line, (record_id, hostname) in enumerate(records.items(), 1):
            row = history.fetchone()
            if row is None:
                raise ValueError(f"incomplete replay at line {line}, expected record {record_id}")
            if row[0] != record_id:
                raise ValueError(f"line {line} expected record {record_id}, found {row[0]}")
            if row[1:-1] != (hostname, "192.0.2.77", "DhcpLease", "dhcp", 15, "denied"):
                raise ValueError(f"line {line} has a different hostname, address, source or outcome")
            token = row[-1]
            if not isinstance(token, str) or not re.fullmatch("[0-9a-f]{32}", token):
                raise ValueError(f"line {line} has an invalid delivery ID")
            if token in tokens:
                raise ValueError(f"line {line} repeats a delivery ID")
            tokens.add(token)
        if history.fetchone() is not None:
            raise ValueError("unexpected extra event for the trial agent")
        if db.execute("SELECT 1 FROM ip_sessions WHERE ip='192.0.2.77' LIMIT 1").fetchone():
            raise ValueError("the trial denial address has a session")

    return dict(fixture_rows=len(records), engine_rows=len(tokens),
                unique_records=len(records), unique_deliveries=len(tokens),
                first_record_id=next(iter(records)), last_record_id=next(reversed(records)),
                missing=0, duplicates=0, sessions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("agent")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--expected-count", type=int, help="require exactly this many source rows")
    args = parser.parse_args()
    try:
        report = verify(args.database, args.agent, args.fixture, args.expected_count)
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise SystemExit(f"restart verification failed: {exc}") from exc
    print(json.dumps(report))


if __name__ == "__main__":
    main()
