"""Deployment must require both running containers and the exact ready state."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

CHECK = str(Path(__file__).with_name("check_readiness.py"))


def row(service, health="healthy", state="running"):
    return {"Service": service, "State": state, "Health": health, "Status": "Up (healthy)"}


class ReadinessGate(unittest.TestCase):
    def check(self, data, expected):
        result = subprocess.run([sys.executable, "-I", CHECK], input=data, text=True,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, expected, data)

    def test_compose_array_and_json_lines(self):
        rows = [row("engine"), row("web")]
        self.check(json.dumps(rows), 0)
        self.check("\n".join(map(json.dumps, rows)), 0)

    def test_unhealthy_is_never_healthy(self):
        for bad in ["unhealthy", "starting", "", "healthy ", None]:
            for service, other in [("engine", "web"), ("web", "engine")]:
                self.check(json.dumps([row(service, bad), row(other)]), 1)
        self.check(json.dumps([row("engine"), row("web", state="exited")]), 1)

    def test_missing_duplicate_or_malformed_state(self):
        for rows in [[], [row("web")], [row("engine")], [row("engine"), {}],
                     [row("web"), row("engine"), row("engine", "unhealthy")]]:
            self.check(json.dumps(rows), 1)
        for text in ["", "engine healthy web healthy", "{", "null"]:
            self.check(text, 1)


if __name__ == "__main__":
    unittest.main()
