#!/usr/bin/env bash
# Run only locally packaged test binaries, with no external network or host database.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar -xzf "${1:?pass the archive from make package-systemd}" -C "$work" trueid-systemd/runtime
shift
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
check=test_audit.py
if [[ ${1:-} == browser ]]; then
    check=browser_audit.py
fi
docker run --init --rm -i --network none --user "$(id -u):$(id -g)" --cap-drop=ALL \
    --security-opt no-new-privileges -v "$work:/fixture:ro" \
    -v "$PWD/scripts:/checks:ro" -w /tmp "$image" python -IBu "/checks/$check" "$@"
