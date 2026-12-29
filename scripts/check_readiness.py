"""Deployment gate for Compose JSON (stdin) or a public web URL."""
import json
import os
import subprocess
import sys


def compose_ready(text):
    # Compose emits one object per line or, on older versions, a JSON array.
    rows = (json.loads(text) if text.lstrip().startswith("[") else
            [json.loads(line) for line in text.splitlines() if line.strip()])
    required = {"engine", "web"}
    for row in rows:
        if not isinstance(row, dict) or row.get("Service") not in required:
            return False
        if row.get("State") != "running" or row.get("Health") != "healthy":
            return False
        required.remove(row["Service"])
    return not required


def web_ready(base):
    ca = os.environ.get("TRUEID_CA_CERT")
    if ca is not None and (not ca or not base.startswith("https://")):
        return False
    result = subprocess.run(
        ["curl", "-q", "--silent", "--show-error", "--max-time", "3",
         *(["--cacert", ca] if ca else []),
         "--write-out", "\n%{http_code}", "--", base.rstrip("/") + "/ready"],
        stdout=subprocess.PIPE, timeout=4, check=True,
    )
    body, _, code = result.stdout.rpartition(b"\n")
    return code == b"200" and json.loads(body) == {"status": "ready"}


def main():
    try:
        if len(sys.argv) == 1:
            ok = compose_ready(sys.stdin.read())
        elif len(sys.argv) == 2:
            ok = web_ready(sys.argv[1])
        else:
            return 2
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        ok = False
    if not ok:
        print("TrueID readiness check failed", file=sys.stderr)
        return 1
    print("TrueID ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
