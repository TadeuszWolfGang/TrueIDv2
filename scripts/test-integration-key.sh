#!/usr/bin/env bash
# Verify one real encrypted channel on an isolated, automatically removed stack.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=python3
KEEP_STACK=false
source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init key validation-reports

export TRUEID_ADMIN_USER=admin TRUEID_DEV_MODE=false
for name in TRUEID_ADMIN_PASS CONFIG_ENCRYPTION_KEY JWT_SECRET ENGINE_SERVICE_TOKEN RADIUS_SECRET; do
    value="$(openssl rand -hex 32)"
    export "$name=$value"
done
validation_up --build > "$REPORT_DIR/start.log" 2>&1
export COMPOSE_PROJECT_NAME="$PROJECT"
export COMPOSE_FILE="$ROOT_DIR/docker-compose.yml:$ROOT_DIR/docker-compose.validation.yml"
export COMPOSE_DISABLE_ENV_FILE=1
python3 -B scripts/test_integration_key.py "$VALIDATION_TMP" "$REPORT_DIR" | tee "$REPORT_DIR/key-check.log"
