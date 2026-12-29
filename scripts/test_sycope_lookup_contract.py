"""Offline CSV lookup version drill. Run with python3 -IB scripts/test_sycope_lookup_contract.py -v."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HOST = "https://lookup.invalid"
BASE = HOST + "/npm/api/v1/"
NAME = "TrueID_disposable_10"
A = {"ip": "192.0.2.10", "selected_user": "lab-a"}
B = {"ip": "192.0.2.11", "selected_user": "lab-b"}
MANUAL = [A["ip"], "", "operator", "manual-edit", "", ""]
COLUMNS = ["ip", "mac", "user", "hostname", "vendor", "last_seen"]


def reply(body, status=200, etag=None):
    # A GET snapshot must not share mutable rows with the device or the PUT.
    snapshot = deepcopy(body)
    return SimpleNamespace(status_code=status, json=lambda: snapshot,
                           headers={} if etag is None else {"ETag": etag})


class Device:
    """Only the in-memory session methods used by SycopeApi are available."""

    def __init__(self):
        self.lookup_id = "test-10"
        self.rows = []
        self.etag = '"r0"'
        self.writes = []
        self.race = False
        self.ignore_condition = False
        self.drop_reply = False
        self.detail_id = None
        self.duplicate = False

    def post(self, url, *, json, timeout, allow_redirects):
        if url != BASE + "login" or json != {"username": "", "password": ""}:
            raise AssertionError("Only a simulated login with empty fields is permitted")
        return reply({"status": 200})

    @property
    def detail(self):
        return BASE + "config-element-lookup/csvFile/" + self.lookup_id

    def get(self, url, *, timeout, allow_redirects):
        if url.startswith(BASE + "config-elements?"):
            listing = [{"id": self.lookup_id, "config": {"name": NAME}}]
            if self.duplicate:
                listing.append({"id": "other", "config": {"name": NAME}})
            return reply({"data": listing}, etag='"collection"')
        if url != self.detail:
            raise AssertionError("unexpected read target")
        return reply({"id": self.detail_id or self.lookup_id,
                      "file": {"columns": COLUMNS, "rows": self.rows}}, etag=self.etag)

    def put(self, url, *, json, timeout, allow_redirects, headers=None):
        if url != self.detail or json["id"] != self.lookup_id or allow_redirects:
            raise AssertionError("unexpected write target")
        version = (headers or {}).get("If-Match")
        self.writes.append(version)
        if self.race:
            self.race = False
            self.rows = [MANUAL.copy()]
            self.etag = '"operator"'
        if version != self.etag and not self.ignore_condition:
            return reply({"status": 412}, status=412)
        self.rows = deepcopy(json["file"]["rows"])
        if self.etag is not None:
            self.etag = f'"r{len(self.writes)}"'
        if self.drop_reply:
            self.drop_reply = False
            raise TimeoutError("simulated lost response after commit")
        return reply({"status": 200})


# The target is the real connector and SDK with an injected session. These
# imports supply type annotations only. No HTTP client or IDNA codec is used.
with patch.object(sys, "path", [str(ROOT / "integrations/sycope"), str(ROOT), *sys.path]), \
        patch.dict(sys.modules, {"requests": SimpleNamespace(Session=Device, Response=object,
                                                             RequestException=OSError),
                                 "idna": SimpleNamespace()}):
    import trueid_sync as sync


class LookupContract(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        override = patch.object(sync, "STATE_DIR", directory.name)
        override.start()
        self.addCleanup(override.stop)
        self.device = Device()
        self.api = sync.SycopeApi(self.device, HOST, "", "")
        self.config = {"sycope_host": HOST, "lookup_name": NAME, "lookup_write_mode": "if_match"}

    def publish(self, *mappings):
        sync.sync_lookup(self.api, list(mappings), self.config)

    def ownership(self):
        return {p.name: p.read_bytes() for p in self.state.iterdir()}

    def challenge(self):
        self.publish(A)
        saved = self.ownership()
        self.assertEqual(len(saved), 1)
        self.device.race = True
        try:
            self.publish(A, B)
        except sync.SycopeApiError as exc:
            self.assertEqual(exc.status_code, 412)
        else:
            raise AssertionError("stale replacement accepted")
        self.assertEqual(self.device.writes, ['"r0"', '"r1"'])
        self.assertEqual(self.ownership(), saved)
        _, fresh = self.api.get_lookup(NAME)
        self.assertEqual(fresh["file"]["rows"], [MANUAL])
        self.assertEqual(self.api.lookup_etag, '"operator"')

    def test_unversioned_lookup_requires_explicit_exclusivity_and_keeps_manual_row(self):
        self.device.etag = None
        self.device.rows = [MANUAL.copy()]
        with self.assertRaisesRegex(sync.SycopeApiError, "Missing version"):
            self.publish(A, B)
        self.assertEqual(self.device.writes, [])
        self.assertEqual(self.ownership(), {})

        self.config["lookup_write_mode"] = "exclusive"
        self.publish(A, B)
        expected = [B["ip"], "", "lab-b", "", "", ""]
        self.assertEqual(self.device.rows, [MANUAL, expected])
        state, = self.ownership().values()
        self.assertEqual(json.loads(state), {B["ip"]: sync.digest(expected)})
        self.publish(A, B)
        self.assertEqual(self.device.writes, [None])
        self.publish(A)
        self.assertEqual(self.device.writes, [None, None])
        self.assertEqual(self.device.rows, [MANUAL])
        state, = self.ownership().values()
        self.assertEqual(json.loads(state), {})

    def test_refetch_after_race_preserves_operator_and_reconciles_ownership(self):
        self.challenge()
        self.publish(A, B)
        self.assertEqual(self.device.writes, ['"r0"', '"r1"', '"operator"'])
        self.assertEqual(self.device.rows, [MANUAL, [B["ip"], "", "lab-b", "", "", ""]])
        owned, = self.ownership().values()
        self.assertEqual(set(json.loads(owned)), {B["ip"]})

    def test_challenge_detects_appliance_ignoring_if_match(self):
        self.device.ignore_condition = True
        with self.assertRaisesRegex(AssertionError, "stale replacement accepted"):
            self.challenge()
        self.assertNotIn(MANUAL, self.device.rows)

    def test_unacknowledged_commit_never_confers_ownership_after_restart(self):
        self.publish(A)
        saved = self.ownership()
        self.device.drop_reply = True
        with self.assertRaises(TimeoutError):
            self.publish(A, B)
        self.assertEqual(self.ownership(), saved)
        self.assertEqual(self.device.writes, ['"r0"', '"r1"'])
        self.api = sync.SycopeApi(self.device, HOST, "", "")
        self.publish()
        self.assertEqual(self.device.writes[-1], '"r2"')
        self.assertEqual(self.device.rows, [[B["ip"], "", "lab-b", "", "", ""]])

    def test_previous_or_collection_version_cannot_replace_current_detail_version(self):
        self.publish(A)
        saved = self.ownership()
        for invalid in (None, "*", '"one", "two"', '"bad value"', '"version"\r\n'):
            with self.subTest(version=invalid):
                self.device.etag = invalid
                with self.assertRaises(sync.SycopeApiError):
                    self.publish(A, B)
                self.assertEqual(self.device.writes, ['"r0"'])
                self.assertEqual(self.ownership(), saved)

    def test_ambiguous_name_and_wrong_detail_id_do_not_transfer_ownership(self):
        self.publish(A)
        saved = self.ownership()
        self.device.duplicate = True
        with self.assertRaises(sync.SycopeApiError):
            self.publish()
        self.device.duplicate = False
        self.device.detail_id = "other"
        with self.assertRaises(sync.SycopeApiError):
            self.publish()
        self.device.detail_id = None
        self.device.lookup_id = "recreated"  # Same name and rows, different resource.
        self.publish()
        self.assertEqual(self.device.writes, ['"r0"'])
        self.assertEqual(self.ownership(), saved)
        self.assertEqual(len(self.device.rows), 1)


if __name__ == "__main__":
    unittest.main()
