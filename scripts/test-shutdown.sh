#!/usr/bin/env bash
# Exercise real Linux signals without opening host ports or mounting application data.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar -xzf "${1:?pass the archive from make package-systemd}" -C "$work" \
    trueid-systemd/runtime/bin/trueid-engine trueid-systemd/runtime/migrations
image=$(python3 -IB - "$work" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, str(Path("scripts").resolve()))
from docker_db import IMAGE
from test_compose_profiles import certificates
certificates(Path(sys.argv[1]) / "tls", ["server", "client"])
print(IMAGE)
PY
)
docker run --init --rm --network none --tmpfs /fast:rw,noexec,nosuid,size=256m,mode=1777 \
    --user "$(id -u):$(id -g)" --cap-drop=ALL \
    --security-opt no-new-privileges -v "$work:/fixture:ro" \
    -v "$PWD/scripts/test_shutdown.py:/test.py:ro" -w /tmp "$image" python -IBu /test.py
