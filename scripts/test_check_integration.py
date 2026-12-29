"""Regression cases for the Docker integration gate, run inside Dockerfile.checks."""
import subprocess
import tempfile
import unittest

if __package__:
    from .check_integration import REQUIRED, ROOT, check_inventory, runner
else:
    from check_integration import REQUIRED, ROOT, check_inventory, runner


class IntegrationGate(unittest.TestCase):
    def test_empty_inventory(self):
        for raw in (b"", b"0 tests, 0 benchmarks\n"):
            with self.assertRaisesRegex(ValueError, "empty or invalid"):
                check_inventory("auth_integration", raw)

    def test_missing_or_replaced_case(self):
        suite = "rbac_matrix"
        rest = REQUIRED[suite] - {"test_csrf_protection"}
        for names in (rest, rest | {"test_other"}):
            raw = "".join(f"{name}: test\n" for name in names).encode()
            with self.assertRaisesRegex(ValueError, "test_csrf_protection"):
                check_inventory(suite, raw)

    def test_skipped_case_with_successful_exit(self):
        output = (b"running 1 test\ntest test_health ... ignored\n"
                  b"test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; "
                  b"12 filtered out; finished in 0.00s\n")
        with self.assertRaises(runner.Stop):
            runner.parse_libtest(output, "test_health", 13)

    @unittest.skipUnless((ROOT / "bin/auth_integration").is_file(), "runs in make test-integration")
    def test_missing_settings_fail_before_http(self):
        binary = ROOT / "bin/auth_integration"
        for settings, missing in [
            ({}, "TRUEID_TEST_URL"),
            ({"TRUEID_TEST_URL": "https://127.0.0.1:1"}, "TRUEID_TEST_ADMIN_PASS"),
            ({"TRUEID_TEST_URL": "https://127.0.0.1:1", "TRUEID_TEST_ADMIN_PASS": " "},
             "TRUEID_TEST_ADMIN_PASS"),
        ]:
            with self.subTest(settings=list(settings)), tempfile.TemporaryDirectory() as work:
                result = subprocess.run(
                    [binary, "--include-ignored", "--exact", "test_health"],
                    cwd=work, env=dict(settings, TMPDIR=work), capture_output=True,
                    text=True, timeout=10,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{missing} is required", result.stdout + result.stderr)
