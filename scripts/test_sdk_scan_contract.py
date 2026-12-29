"""Compare the scanner's independent allowlists with the checked-out SDK."""
import ast
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SCAN = runpy.run_path(str(ROOT / ".github/scripts/scan-sdk-image.py"))


def report_for(module):
    """Render the checked-in method names with unittest, without importing SDK dependencies."""
    path = ROOT / "integrations/sycope/tests" / (module + ".py")
    suite = unittest.TestSuite()
    for cls in ast.parse(path.read_text(encoding="utf-8")).body:
        if not isinstance(cls, ast.ClassDef):
            continue
        methods = {
            method.name: lambda self: None
            for method in cls.body
            if isinstance(method, ast.FunctionDef) and method.name.startswith("test_")
        }
        if methods:
            case = type(cls.name, (unittest.TestCase,), {"__module__": module, **methods})
            suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    stream = io.StringIO()
    unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    return stream.getvalue().encode("ascii")


class SDKScanContract(unittest.TestCase):
    def test_scanner_platform_is_bound_to_the_pinned_index(self):
        image = SCAN["TRIVY_IMAGE"]
        index_id = image.split("@")[1]
        child_id = "sha256:" + "f" * 64
        index = dict(Id=index_id, Os="", Architecture="", Config={}, Descriptor={"digest": index_id})
        child = dict(Id=child_id, Os="linux", Architecture="amd64", Config={}, Descriptor={"digest": child_id})
        identity = SCAN["scanner_identity"]

        def verify(*rows):
            replies = [json.dumps([r]).encode("ascii") for r in rows]
            cli = Mock(side_effect=replies)
            with patch.dict(identity.__globals__, cli=cli):
                result = identity()
                if len(rows) == 2:
                    cli.assert_called_with(["docker", "image", "inspect", "--platform", "linux/amd64", image])
                return result

        self.assertEqual(verify(child), (child_id, child_id))
        self.assertEqual(verify(index, child), (index_id, child_id))
        for invalid in (
            (dict(index, Id=child_id), child),
            (dict(index, Descriptor={}), child),
            (index, dict(child, Architecture="arm64")),
            (index, dict(child, Descriptor={"digest": index_id})),
            (index, dict(child, Config={"Volumes": {"/cache": {}}})),
            (dict(child, Architecture="arm64"),),
        ):
            with self.assertRaises(SCAN["Failure"]):
                verify(*invalid)

    def test_build_context_matches_reviewed_exclusions(self):
        self.assertEqual((ROOT / ".dockerignore").read_bytes(), SCAN["SDK_DOCKERIGNORE"])

    def test_runtime_reports(self):
        reports = [report_for(name) for name in ("test_trueid_api", "test_trueid_sync", "test_sycope_security")]
        validate = SCAN["sdk_runtime_result"]
        stderr = b"".join(reports)
        marker = b"SDK_IMPORTS_OK\n"
        self.assertEqual(validate(0, marker, stderr), {"suites": 3, "methods": 45})
        for invalid in (b"", marker * 2):
            with self.assertRaises(SCAN["Failure"]):
                validate(0, invalid, stderr)
        with self.assertRaises(SCAN["Failure"]):
            validate(0, marker, b"".join(reversed(reports)))

    def test_tls_report(self):
        report = report_for("test_trueid_api_transport")
        self.assertEqual(SCAN["sdk_tls_result"](0, b"", report), {"suites": 1, "methods": 23})

    def test_invalid_reports_are_rejected(self):
        for check in ("run_sdk_runtime_controls", "run_sdk_tls_controls"):
            with self.subTest(check=check):
                result = SCAN[check]()
                self.assertEqual(result["status"], "PASS")
                self.assertEqual(result["passed"], result["case_count"])


if __name__ == "__main__":
    unittest.main()
