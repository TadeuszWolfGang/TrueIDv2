"""Reconcile one controlled Windows DHCP outage drill against a lab engine."""
import argparse
from collections import Counter
from contextlib import closing
from datetime import date, datetime
import json
from pathlib import Path
import re
import sqlite3

COUNTS = re.compile(
    r"Counts \{ received: (\d+), pending: (\d+), sent: (\d+), dropped: (\d+), "
    r"retries: (\d+), peak_pending: (\d+) \}"
)


def manifest(rows):
    # The agent starts before the first byte is written. One fresh file, generation 0.
    records = {}
    offset = 0
    for row in rows:
        fields = row.decode("ascii").rstrip("\r\n").split(",")
        if (len(fields) != 7 or fields[0] != "15" or fields[4] != "192.0.2.77"
                or not row.endswith(b"\n") or len(row) > 16384):
            raise ValueError("expected complete, seven-field synthetic DHCP denials")
        day = datetime.strptime(fields[1], "%m/%d/%y").date() - date(1970, 1, 1)
        records[str((day.days << 48) | offset)] = fields[5]
        offset += len(row)
    if len(set(records.values())) != len(records):
        raise ValueError("the fixture must use a unique hostname per line")
    return records


def reconcile(records, counters, history, capacity, *, legacy=False):
    if not 1 <= capacity <= 1024 or len(records) <= capacity:
        raise ValueError("the drill must overflow a valid buffer")
    snapshots = []
    for match in COUNTS.finditer(counters):
        received, pending, sent, dropped, retries, peak = map(int, match.groups())
        if received != pending + sent + dropped or not pending <= peak <= capacity:
            raise ValueError("inconsistent agent counters")
        snapshots.append((received, pending, sent, dropped, retries, peak))
    total = len(records)
    # A full reader pauses at the source. Only historical, pre-ACK trials
    # consumed the rest of the file and counted the suffix as drops.
    overflow = total - capacity if legacy else 0
    sent = total - overflow
    full = next((i for i, s in enumerate(snapshots)
                 if s[:4] == (capacity + overflow, capacity, 0, overflow)), None)
    if full is None or snapshots[-1][:4] != (total, 0, sent, overflow):
        raise ValueError("missing full-buffer or fully drained checkpoint")
    final = snapshots[-1]
    if not any(0 < s[2] < sent and s[1] > 0 and s[4] > snapshots[full][4]
               for s in snapshots[full + 1:-1]):
        raise ValueError("missing retry during partial replay")
    for prev, cur in zip(snapshots, snapshots[1:]):
        if any(cur[i] < prev[i] for i in (0, 2, 3, 4, 5)):
            raise ValueError("agent counters decreased")
    accepted = list(records)[:sent]
    numbers = {key: i for i, key in enumerate(accepted, 1)}
    seen = Counter()
    delivery_ids = set()
    for row in history:
        if legacy:
            key, user, ip, kind, event, result = row
        else:
            key, user, ip, kind, event, result, token = row
            if not re.fullmatch("[0-9a-f]{32}", token or "") or token in delivery_ids:
                raise ValueError("missing or reused delivery ID")
            delivery_ids.add(token)
        if (key not in numbers or user != records[key] or ip != "192.0.2.77"
                or (kind, event, result) != ("dhcp", 15, "denied")):
            raise ValueError("unexpected record, payload mismatch or wrong outcome")
        seen[key] += 1
    if not seen or accepted[-1] not in seen:
        raise ValueError("the engine did not record the end of replay")
    missing = [key for key in accepted if key not in seen]
    return dict(received=total, sent=sent, dropped=overflow, pending=0,
                peak_pending=final[5], retries=final[4], engine_rows=sum(seen.values()),
                engine_unique=len(seen), missing_ids=missing,
                missing_lines=[numbers[key] for key in missing],
                duplicate_copies={k: n - 1 for k, n in seen.items() if n > 1})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("agent")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("counters", type=Path)
    parser.add_argument("--capacity", type=int, default=1024)
    parser.add_argument("--legacy", action="store_true", help="inspect a pre-ACK drill")
    parser.add_argument("--require-exact", action="store_true",
                        help="also fail for any missing or duplicated records")
    args = parser.parse_args()
    with args.fixture.open("rb") as rows:
        records = manifest(rows)
    with closing(sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        delivery = "" if args.legacy else ", agent_delivery_id"
        history = db.execute(
            f"SELECT windows_record_id, user, ip, event_kind, windows_event_id, outcome{delivery} "
            "FROM events WHERE agent=? ORDER BY id", (args.agent,))
        result = reconcile(records, args.counters.read_text(encoding="utf-8"), history,
                           args.capacity, legacy=args.legacy)
    print(json.dumps(result, indent=2))
    if (not args.legacy or args.require_exact) and (
            result["dropped"] or result["missing_ids"] or result["duplicate_copies"]):
        raise SystemExit("transport submission and engine history differ")


if __name__ == "__main__":
    main()
