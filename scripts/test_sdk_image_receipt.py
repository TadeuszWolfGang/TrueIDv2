"""Regression tests for publishing the SDK receipt without changing its verdict."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

CHECKER = runpy.run_path(str(Path(__file__).resolve().parents[1] / ".github/scripts/check-sdk-image-receipt.py"))


class SDKReceiptSummary(unittest.TestCase):
    def test_findings_are_bounded_and_escape_table_separators(self):
        row = dict(severity="HIGH", id="CVE-2026-119373", pkg="sqlite-libs",
                   installed="3.53.4-r0", fixed="3.54.1-r0 | 3.55", status="fixed")
        summary = CHECKER["render_summary"]({"status": "FINDINGS", "findings": [row] * 51})
        self.assertIn("51 HIGH or CRITICAL", summary)
        self.assertEqual(summary.count("CVE-2026-119373"), 50)
        self.assertIn(r"3.54.1-r0 \| 3.55", summary)
        self.assertIn("full list", summary)

    def test_clean_report(self):
        summary = CHECKER["render_summary"]({"status": "PASS", "findings": []})
        self.assertIn("No HIGH or CRITICAL", summary)

    def check_receipt(self, producer_exit):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "source"
            source.mkdir()
            reports = root / "reports"
            reports.mkdir(mode=0o700)
            info = reports.stat()
            receipt = CHECKER["REDUCER"]["sr_empty_summary"]()
            for name, body in (("sdk-image-scan-receipt.json", json.dumps(receipt)),
                               ("producer.exit", str(producer_exit))):
                path = reports / name
                path.write_text(body, encoding="ascii")
                path.chmod(0o600)
            output, summary = root / "output", root / "summary"
            summary.touch()
            with patch.dict(os.environ, {
                "GITHUB_WORKSPACE": str(source), "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary), "C04_REPORT_DIR": str(reports),
                "C04_REPORT_DEV": str(info.st_dev), "C04_REPORT_INO": str(info.st_ino),
                "C04_REPORT_UID": str(info.st_uid), "C04_SCAN_OUTCOME": "failure",
            }):
                self.assertEqual(CHECKER["main"](), 1)
            self.assertIn("qualification=false", output.read_text())
            return output.read_text(), summary.read_text()

    def test_scanner_error_is_not_a_clean_scan(self):
        output, summary = self.check_receipt(1)
        self.assertIn("has-artifacts=true", output)
        self.assertIn("BOOTSTRAP", summary)
        self.assertNotIn("No HIGH", summary)

    def test_valid_json_with_inconsistent_exit_is_not_published(self):
        output, summary = self.check_receipt(0)
        self.assertIn("has-artifacts=false", output)
        self.assertEqual(summary, "")


if __name__ == "__main__":
    unittest.main()
