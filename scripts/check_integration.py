#!/usr/bin/env python3
"""Run the auth and RBAC inventories with the live acceptance fixture in Docker."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("live_runner", ROOT / "scripts/run-live-auth-acceptance.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

# Review changes to this list together with the Rust cases. Counts alone miss renames.
REQUIRED = {
    "auth_integration": {
        "test_admin_endpoint_with_auth", "test_audit_logs_admin", "test_health",
        "test_login_failure_unknown_user", "test_login_failure_wrong_password",
        "test_login_success", "test_logout", "test_logout_all", "test_me_after_login",
        "test_me_without_auth", "test_protected_endpoint_without_auth",
        "test_session_listing", "test_token_refresh",
    },
    "rbac_matrix": {"test_api_key_auth", "test_csrf_protection", "test_rbac_matrix"},
}


def check_inventory(suite, raw):
    try:
        found = set(runner.parse_inventory(raw))
    except runner.Stop as exc:
        raise ValueError(f"{suite}: empty or invalid test inventory") from exc
    required = REQUIRED[suite]
    if required != found:
        raise ValueError(f"{suite}: missing {sorted(required - found)}, extra {sorted(found - required)}")


def main():
    os.umask(0o077)
    helper_path = ROOT / runner.HELPER
    helper = runner.load_helper(helper_path.read_bytes(), helper_path)
    manifest = {"runtime": {"openssl": {"path": "/usr/bin/openssl"}}}
    binaries = {suite: str(ROOT / "bin" / suite) for suite in REQUIRED}
    args = SimpleNamespace(
        source_root=str(ROOT), web_binary=str(ROOT / "bin/trueid-web"),
        auth_binary=binaries["auth_integration"], rbac_binary=binaries["rbac_matrix"],
    )
    # These cases must stay opt-in during ordinary workspace tests.
    for suite, binary in binaries.items():
        for flags in ([], ["--ignored"]):
            raw = subprocess.check_output([binary, "--list", "--format", "terse", *flags], timeout=10)
            try:
                check_inventory(suite, raw)
            except ValueError as exc:
                raise SystemExit(f"{'Ignored' if flags else 'Full'} list for {exc}") from exc

    failures = 0
    for suite, names in REQUIRED.items():
        passed = 0
        for name in sorted(names):
            with tempfile.TemporaryDirectory(prefix="trueid-integration-") as directory:
                work = Path(directory)
                (work / "logs").mkdir(mode=0o700)
                start = time.monotonic()
                row = runner.run_case(helper, manifest, args, suite, name, len(names), work, start, start + 60)
            print(f"{row['status']} {suite}::{name} ({row['phase']}/{row['category']})", flush=True)
            if not row["owned_drain"] or runner.CANCELLED:
                return 1
            if row["status"] == "PASS":
                passed += 1
            else:
                failures += 1
        print(f"{suite}: {passed}/{len(names)} passed", flush=True)
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
