import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
SYNC_DIR = REPO_ROOT / "integrations" / "sycope"

sys.path.insert(0, str(SYNC_DIR))

from trueid_api import TrueIdApi


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload
        self.status_code = 200
        self.raise_called = False

    def raise_for_status(self):
        self.raise_called = True

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses=None):
        self.headers = {}
        self.responses = list(responses or [])
        self.calls = []

    def get(self, url, params=None, timeout=None, allow_redirects=True):
        self.calls.append({
            "url": url, "params": params, "timeout": timeout,
            "allow_redirects": allow_redirects,
        })
        return self.responses.pop(0)


class TrueIdApiTests(unittest.TestCase):
    def test_snapshot_validation(self):
        rows = sorted([{"ip": f"192.0.2.{i}", "is_active": True, "selected_user": "user"}
                       for i in range(1, 202)], key=lambda row: row["ip"])
        first = dict(data=rows[:200], snapshot="a", total=201, per_page=200, page=1)
        last = dict(first, page=2, data=rows[200:])
        session = FakeSession([FakeResponse(first), FakeResponse(last)])
        api = TrueIdApi(session, host="https://trueid.local")
        self.assertEqual(api.get_mapping_snapshot(), rows)
        self.assertEqual(session.calls[1]["params"], dict(active="true", sort="ip", order="asc", page=2, per_page=200))
        for bad in (dict(last, snapshot="b"), dict(last, total=202), dict(last, data=[]),
                    dict(last, data=[rows[0]]), dict(last, page=1), {}, dict(last, data=[{}])):
            session.responses = [FakeResponse(first), FakeResponse(bad)]
            with self.assertRaises(ValueError):
                api.get_mapping_snapshot()
        from unittest.mock import Mock
        import requests
        failed = Mock(status_code=503)
        failed.raise_for_status.side_effect = requests.HTTPError()
        session.responses = [FakeResponse(first), failed]
        with self.assertRaises(requests.HTTPError):
            api.get_mapping_snapshot()
        session.responses = [FakeResponse(dict(first, total=0, data=[]))]
        self.assertEqual(api.get_mapping_snapshot(), [])

    def test_sets_x_api_key_header(self):
        session = FakeSession()

        TrueIdApi(
            session=session,
            host="https://trueid.local",
            api_key="tid_example_key",
        )

        self.assertEqual(session.headers["X-API-Key"], "tid_example_key")
        self.assertNotIn("Authorization", session.headers)

    def test_get_active_mappings_accepts_plain_list_payload(self):
        response = FakeResponse([{"ip": "10.50.0.100", "user": "jan.test"}])
        session = FakeSession([response])
        api = TrueIdApi(session=session, host="https://trueid.local")

        data = api.get_active_mappings()

        self.assertEqual(data, [{"ip": "10.50.0.100", "user": "jan.test"}])
        self.assertTrue(response.raise_called)
        self.assertEqual(
            session.calls[0],
            {"url": "https://trueid.local/api/v1/mappings", "params": None, "timeout": 30, "allow_redirects": False},
        )

    def test_get_active_mappings_unwraps_data_envelope(self):
        response = FakeResponse({"data": [{"ip": "10.50.0.100", "user": "jan.test"}]})
        session = FakeSession([response])
        api = TrueIdApi(session=session, host="https://trueid.local")

        data = api.get_active_mappings()

        self.assertEqual(data, [{"ip": "10.50.0.100", "user": "jan.test"}])

    def test_expired_mapping_is_not_forwarded_to_lookup(self):
        live = {"ip": "192.0.2.1", "current_users": ["live"], "is_active": True}
        stale = {"ip": "192.0.2.2", "current_users": ["former"], "is_active": False}
        for payload in ([stale, live], {"data": [live, stale], "total": 2}):
            api = TrueIdApi(session=FakeSession([FakeResponse(payload)]), host="https://trueid.local")
            self.assertEqual(api.get_active_mappings(), [live])

    def test_get_events_since_passes_since_and_unwraps_data_envelope(self):
        response = FakeResponse({"data": [{"id": 1, "ip": "10.50.0.100"}]})
        session = FakeSession([response])
        api = TrueIdApi(session=session, host="https://trueid.local")

        data = api.get_events_since(1712148627)

        self.assertEqual(data, [{"id": 1, "ip": "10.50.0.100"}])
        self.assertEqual(
            session.calls[0],
            {
                "url": "https://trueid.local/api/v1/events",
                "params": {"since": 1712148627},
                "timeout": 30,
                "allow_redirects": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
