import sys
import tempfile
from unittest.mock import patch
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
SYNC_DIR = REPO_ROOT / "integrations" / "sycope"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(SYNC_DIR))

from sycope.exceptions import SycopeApiError
from trueid_sync import (
    digest,
    merge_lookup_data,
    prepare_runtime_config,
    select_lookup_user,
    sync_lookup,
)


class FakeSycopeApi:
    def __init__(self, saved_lookup, indexes=None, lookup_id="lookup-123", index_error=None):
        self.saved_lookup = saved_lookup
        self.indexes = indexes if indexes is not None else []
        self.lookup_id = lookup_id
        self.index_error = index_error
        self.edits = []

    def get_lookup(self, lookup_name, lookup_type="csvFile"):
        return (self.lookup_id, self.saved_lookup)

    def edit_lookup(self, lookup_id, updated_lookup, lookup_type="csvFile", if_match=None):
        self.edits.append(
            {
                "lookup_id": lookup_id,
                "updated_lookup": updated_lookup,
                "lookup_type": lookup_type,
            }
        )

    def get_user_indicies(self):
        if self.index_error is not None:
            raise self.index_error
        return self.indexes


def use_temporary_state(case):
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    state = patch("trueid_sync.STATE_DIR", tmp.name)
    state.start()
    case.addCleanup(state.stop)


class TrueIdSyncTests(unittest.TestCase):
    def setUp(self):
        use_temporary_state(self)

    def test_run_result_distinguishes_empty_from_failure(self):
        import trueid_sync as sync
        from unittest.mock import Mock
        import requests
        source, sink = Mock(), FakeSycopeApi({"file": {"columns": sync.CSV_COLUMNS, "rows": []}})
        sink.log_out = Mock()
        source.get_mapping_snapshot.side_effect = [requests.ConnectionError("hidden"), [],
                                                    [{"ip": "192.0.2.1", "selected_user": "local"}]]
        cfg = {"lookup_name": "connector-value", "lookup_write_mode": "exclusive"}
        with (
            patch.object(sync, "load_config", return_value=cfg),
            patch.object(sync, "setup_logging"),
            patch.object(sync, "build_trueid_conn", return_value=source),
            patch.object(sync, "setup_sycope_connection", return_value=(sink, Mock())) as connect,
        ):
            for expected, code in [("error", 1), ("empty", 0), ("ok", 0)]:
                if expected == "error":
                    with self.assertLogs(level="ERROR") as caught:
                        self.assertEqual(sync.main(), code)
                    self.assertEqual(caught.output, [
                        "ERROR:root:TrueID: Failed to fetch mappings (ConnectionError)",
                        "ERROR:root:Synchronization failed (ConnectionError)",
                    ])
                else:
                    self.assertEqual(sync.main(), code)
                report = sync.read_state(Path(sync.STATE_DIR) / "last-run.json", {})
                self.assertEqual(report["status"], expected)
                self.assertIn("finished_utc", report)
                self.assertIn("config.json", report["configuration"])
                self.assertNotIn("hidden", str(report))
            self.assertEqual(connect.call_count, 2)
            self.assertEqual(len(sink.edits), 1)

    def test_event_page_replay_and_gap(self):
        import trueid_sync as sync
        from unittest.mock import Mock
        events = [dict(id=i, receipt=f"{i:064x}", ip="192.0.2.1", source="Radius",
                       timestamp="2026-05-01T12:00:00.123456Z", user="local", raw_data="")
                  for i in range(1, 1005)]
        events[-1]["timestamp"] = "2024-01-01T00:00:00Z"
        api, sink = Mock(), Mock()
        api.get_event_page.side_effect = lambda n, size: dict(high_water=len(events),
            anchor=events[n-1]["receipt"] if n else "", data=events[n:n+size])
        seen = set()
        def accept(rows, **kwargs):
            seen.update(row[-1] for row in rows)
            return {"status": 200}
        sink.inject_data.side_effect = accept
        with patch.object(sync, "save_state", side_effect=OSError()), self.assertLogs(level="ERROR") as caught:
            with self.assertRaises(OSError):
                sync.sync_events(sink, api, {})
        self.assertEqual(caught.output, ["ERROR:root:Event synchronization stopped (OSError)"])
        self.assertEqual(len(seen), 1000)
        self.assertEqual(sync.sync_events(sink, api, {}), 1004)
        self.assertEqual(len(seen), 1004)
        self.assertEqual({int(key.split(":")[1]) for key in seen}, set(range(1, 1005)))
        self.assertEqual(sync.sync_events(sink, api, {}), 0)
        self.assertEqual(sink.inject_data.call_count, 3)
        events[-1]["receipt"] = "b" * 64
        gap_log = ["ERROR:root:Event synchronization stopped (EventHistoryGap)"]
        with self.assertLogs(level="ERROR") as caught, self.assertRaises(sync.EventHistoryGap):
            sync.sync_events(sink, api, {})
        self.assertEqual(caught.output, gap_log)
        api.get_event_page.side_effect = None
        api.get_event_page.return_value = dict(high_water=5, anchor=f"{1004:064x}", data=[])
        with self.assertLogs(level="ERROR") as caught, self.assertRaises(sync.EventHistoryGap):
            sync.sync_events(sink, api, {})
        self.assertEqual(caught.output, gap_log)
        self.assertEqual(sink.inject_data.call_count, 3)

    def test_only_acknowledged_unmodified_rows_are_removed(self):
        manual = ["192.0.2.1", "", "operator", "manual", "", ""]
        api = FakeSycopeApi({"file": {"columns": ["ip", "mac", "user", "hostname", "vendor", "last_seen"],
                                      "rows": [manual]}})
        cfg = {"lookup_name": "demo", "lookup_write_mode": "exclusive"}
        active = [{"ip": f"192.0.2.{i}", "selected_user": "alice"} for i in range(1, 4)]
        sync_lookup(api, active, cfg)
        api.saved_lookup = api.edits[-1]["updated_lookup"]
        sync_lookup(api, active, cfg)
        self.assertEqual(len(api.edits), 1)
        api.saved_lookup["file"]["rows"][1][3] = "edited by operator"
        sync_lookup(api, [], cfg)
        api.saved_lookup = api.edits[-1]["updated_lookup"]
        self.assertEqual(api.saved_lookup["file"]["rows"], [manual, ["192.0.2.2", "", "alice", "edited by operator", "", ""]])
        sync_lookup(api, [], cfg)
        self.assertEqual(len(api.edits), 2)

    def test_select_lookup_user_prefers_interactive_identity(self):
        mapping = {
            "current_users": ["ANONYMOUS", "jan.test", "DC01$"],
            "user": "jan.test@LAB.TRUEID.LOCAL",
        }

        self.assertEqual(select_lookup_user(mapping), "jan.test")
        # A current API response explicitly identifies the selected owner.
        for users in (["alice", "zoe"], ["zoe", "alice"]):
            self.assertEqual(select_lookup_user({"selected_user": "zoe", "current_users": users}), "zoe")

    def test_select_lookup_user_uses_fallback_user_when_current_users_missing(self):
        mapping = {"current_users": [], "user": "jan.test@LAB.TRUEID.LOCAL"}

        self.assertEqual(select_lookup_user(mapping), "jan.test@LAB.TRUEID.LOCAL")

    def test_select_lookup_user_handles_none_current_users(self):
        mapping = {"current_users": None, "user": "jan.test@LAB.TRUEID.LOCAL"}

        self.assertEqual(select_lookup_user(mapping), "jan.test@LAB.TRUEID.LOCAL")

    def test_select_lookup_user_handles_blank_current_user(self):
        mapping = {"current_users": [""], "user": "jan.test"}

        self.assertEqual(select_lookup_user(mapping), "jan.test")

    def test_select_lookup_user_handles_missing_current_users_key(self):
        mapping = {"user": "jan.test"}

        self.assertEqual(select_lookup_user(mapping), "jan.test")

    def test_select_lookup_user_keeps_upn_suffix_when_it_is_best_identity(self):
        mapping = {"current_users": ["ANONYMOUS", "jan.test@LAB.TRUEID.LOCAL"]}

        self.assertEqual(select_lookup_user(mapping), "jan.test@LAB.TRUEID.LOCAL")

    def test_select_lookup_user_falls_back_to_machine_account_when_needed(self):
        mapping = {"current_users": ["ANONYMOUS", "DC01$"]}

        self.assertEqual(select_lookup_user(mapping), "DC01$")

    def test_merge_lookup_data_preserves_existing_rows_and_uses_selected_user(self):
        saved_lookup = {
            "file": {
                "columns": ["ip", "mac", "user", "hostname", "vendor", "last_seen"],
                "rows": [
                    ["192.0.2.10", "", "manual-entry", "", "", ""],
                    ["10.50.0.100", "old-mac", "ANONYMOUS", "", "", "old-ts"],
                ],
            }
        }
        trueid_mappings = [
            {
                "ip": "10.50.0.100",
                "mac": "00:11:22:33:44:55",
                "current_users": ["ANONYMOUS", "jan.test", "DC01$"],
                "vendor": "Dell",
                "last_seen": 1712148627,
            }
        ]

        updated_lookup, summary = merge_lookup_data(
            saved_lookup, trueid_mappings, {}, {"10.50.0.100": digest(saved_lookup["file"]["rows"][1])})
        rows_by_ip = {row[0]: row for row in updated_lookup["file"]["rows"]}

        self.assertEqual(summary, {"added": 0, "modified": 1, "unchanged": 0, "deleted": 0, "manual": 0})
        self.assertEqual(rows_by_ip["192.0.2.10"][2], "manual-entry")
        self.assertEqual(
            rows_by_ip["10.50.0.100"],
            ["10.50.0.100", "00:11:22:33:44:55", "jan.test", "", "Dell", "1712148627"],
        )

    def test_sync_lookup_updates_lookup_with_selected_user(self):
        saved_lookup = {
            "file": {
                "columns": ["ip", "mac", "user", "hostname", "vendor", "last_seen"],
                "rows": [],
            }
        }
        sycope = FakeSycopeApi(saved_lookup)
        trueid_mappings = [
            {
                "ip": "10.50.0.100",
                "mac": "00:11:22:33:44:55",
                "current_users": ["ANONYMOUS", "jan.test"],
                "vendor": "Dell",
                "last_seen": 1712148627,
            }
        ]

        sync_lookup(sycope, trueid_mappings, {"lookup_name": "TrueID_Enrichment", "lookup_write_mode": "exclusive"})

        self.assertEqual(len(sycope.edits), 1)
        rows = sycope.edits[0]["updated_lookup"]["file"]["rows"]
        self.assertEqual(
            rows,
            [["10.50.0.100", "00:11:22:33:44:55", "jan.test", "", "Dell", "1712148627"]],
        )

    def test_merge_lookup_data_skips_ipv6_rows(self):
        with self.assertLogs("trueid_sync", level="WARNING") as caught:
            updated_lookup, summary = merge_lookup_data(
                {"file": {"columns": ["ip", "mac", "user", "hostname", "vendor", "last_seen"], "rows": []}},
                [{"ip": "2001:db8::10", "current_users": ["jan.test"]}],
                {},
            )
        self.assertEqual(caught.output, ["WARNING:trueid_sync:Skipping an IPv6 mapping for Sycope lookup sync"])

        self.assertEqual(updated_lookup["file"]["rows"], [])
        self.assertEqual(summary, {"added": 0, "modified": 0, "unchanged": 0, "deleted": 0, "manual": 0})

    def test_prepare_runtime_config_keeps_pattern_b_when_index_exists(self):
        sycope = FakeSycopeApi(
            saved_lookup={"file": {"rows": []}},
            indexes=[{"config": {"name": "trueid_events"}}],
        )

        runtime_cfg = prepare_runtime_config(
            sycope,
            {
                "lookup_name": "TrueID_Enrichment",
                "enable_event_index": True,
                "index_name": "trueid_events",
            },
        )

        self.assertTrue(runtime_cfg["enable_event_index"])

    def test_prepare_runtime_config_disables_pattern_b_when_index_missing(self):
        sycope = FakeSycopeApi(saved_lookup={"file": {"rows": []}}, indexes=[])

        with self.assertLogs(level="WARNING") as caught:
            runtime_cfg = prepare_runtime_config(
                sycope,
                {
                    "lookup_name": "TrueID_Enrichment",
                    "enable_event_index": True,
                    "index_name": "trueid_events",
                },
            )
        self.assertEqual(len(caught.output), 1)
        self.assertIn('custom index "trueid_events" was not found', caught.output[0])

        self.assertFalse(runtime_cfg["enable_event_index"])

    def test_prepare_runtime_config_disables_pattern_b_when_index_api_fails(self):
        sycope = FakeSycopeApi(
            saved_lookup={"file": {"rows": []}},
            index_error=SycopeApiError("custom index API unsupported"),
        )

        with self.assertLogs(level="WARNING") as caught:
            runtime_cfg = prepare_runtime_config(
                sycope,
                {
                    "lookup_name": "TrueID_Enrichment",
                    "enable_event_index": True,
                    "index_name": "trueid_events",
                },
            )
        self.assertEqual(len(caught.output), 1)
        self.assertIn("account lacks rights (SycopeApiError)", caught.output[0])
        self.assertNotIn("custom index API unsupported", caught.output[0])

        self.assertFalse(runtime_cfg["enable_event_index"])

    def test_prepare_runtime_config_leaves_lookup_only_mode_unchanged(self):
        sycope = FakeSycopeApi(saved_lookup={"file": {"rows": []}}, indexes=[])

        runtime_cfg = prepare_runtime_config(
            sycope,
            {
                "lookup_name": "TrueID_Enrichment",
                "enable_event_index": False,
                "index_name": "trueid_events",
            },
        )

        self.assertFalse(runtime_cfg["enable_event_index"])


class LookupReplacementTests(unittest.TestCase):
    def setUp(self):
        use_temporary_state(self)
        from unittest.mock import Mock
        from sycope.api import SycopeApi
        import requests
        self.api = SycopeApi.__new__(SycopeApi)
        self.api.host = "https://fixture.example.test"
        self.api.api_endpoint = "/api/"
        self.api.api_endpoint_lookup = "lookup"
        self.api.session = Mock(spec=requests.Session)
        self.config = {"lookup_name": "demo", "lookup_write_mode": "if_match"}
        self.source = [{"ip": "192.0.2.2", "selected_user": "owner"}]
        self.file = {"columns": ["ip", "mac", "user", "hostname", "vendor", "last_seen"], "rows": []}

    def response(self, data, status=200, etag=None):
        from unittest.mock import Mock
        result = Mock(status_code=status, headers={"ETag": etag} if etag else {})
        result.json.return_value = data
        return result

    def sync(self, detail):
        listing = self.response({"data": [{"config": {"name": "demo"}, "id": "42"}]})
        self.api.session.get.side_effect = [listing, detail]
        sync_lookup(self.api, self.source, self.config)

    def test_bad_reads_never_replace(self):
        from requests.exceptions import ConnectionError
        row = ["192.0.2.1", "", "operator", "", "", ""]
        bad = [self.response({"file": self.file}, 503), ConnectionError(), self.response({"status": 503}),
               self.response({"file": {}}), self.response({"file": {"rows": []}})]
        for patch in ({"columns": list(reversed(self.file["columns"]))}, {"rows": [row[:-1]]},
                      {"rows": [row, row]}, {"rows": None}, {"rows": [["bad"] + row[1:]]}):
            bad.append(self.response({"file": {**self.file, **patch}}, etag='"v1"'))
        for detail in bad:
            with self.assertRaises((SycopeApiError, ConnectionError)):
                self.sync(detail)
        self.api.session.put.assert_not_called()

    def test_strong_conditional_write_and_collision(self):
        self.api.session.put.return_value = self.response({"status": 200}, 412)
        with self.assertRaises(SycopeApiError):
            self.sync(self.response({"file": self.file}, etag='"before"'))
        self.assertEqual(self.api.session.get.call_count, 2)
        self.api.session.put.assert_called_once()
        self.assertEqual(self.api.session.put.call_args.kwargs["headers"], {"If-Match": '"before"'})
        self.assertEqual(self.file["rows"], [])

    def test_partial_lookup_never_replaces_unseen_rows(self):
        self.api.session.put.return_value = self.response({"status": 200})
        for mode, etag in (("if_match", '"v1"'), ("exclusive", None)):
            self.config["lookup_write_mode"] = mode
            for flag in (True, None, "false", 0):
                with self.subTest(mode=mode, hasMoreRows=flag):
                    detail = {"file": {**self.file, "hasMoreRows": flag}}
                    with self.assertRaises(SycopeApiError):
                        self.sync(self.response(detail, etag=etag))
                    self.api.session.put.assert_not_called()
        self.sync(self.response({"file": {**self.file, "hasMoreRows": False}}))
        self.api.session.put.assert_called_once()

    def test_contract_required_and_empty_table_allowed(self):
        for etag in (None, 'W/"weak"'):
            with self.assertRaises(SycopeApiError):
                self.sync(self.response({"file": self.file}, etag=etag))
        self.api.session.put.assert_not_called()
        self.api.session.put.return_value = self.response({"status": 200})
        self.sync(self.response({"file": self.file}, etag='"valid"'))
        self.assertEqual(len(self.api.session.put.call_args.kwargs["json"]["file"]["rows"]), 1)


if __name__ == "__main__":
    unittest.main()
