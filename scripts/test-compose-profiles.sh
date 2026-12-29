#!/usr/bin/env bash
# Real HTTP, HTTPS, Traefik and agent TLS. Use only a disposable validation project.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=python3
KEEP_STACK=false
source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init profiles validation-reports
export TRUEID_ADMIN_USER=admin TRUEID_DEV_MODE=false
for name in TRUEID_ADMIN_PASS CONFIG_ENCRYPTION_KEY JWT_SECRET ENGINE_SERVICE_TOKEN RADIUS_SECRET; do
    value="$(openssl rand -hex 32)"
    export "$name=$value"
done
validation_up --build > "$REPORT_DIR/start.log" 2>&1
"$PYTHON_BIN" -IB scripts/test_compose_profiles.py "$PROJECT" "$VALIDATION_TMP" | tee "$REPORT_DIR/profiles.log"
