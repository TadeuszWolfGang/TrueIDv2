#!/usr/bin/env bash
# Real recovery drill. Only disposable validation resources, never the default stack.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=python3
KEEP_STACK=false
source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init recovery validation-reports

export COMPOSE_PROJECT_NAME="$PROJECT"
export COMPOSE_FILE="$ROOT_DIR/docker-compose.yml:$ROOT_DIR/docker-compose.validation.yml"
export COMPOSE_DISABLE_ENV_FILE=1
export TRUEID_ADMIN_USER=admin TRUEID_DEV_MODE=false
for name in TRUEID_ADMIN_PASS CONFIG_ENCRYPTION_KEY JWT_SECRET ENGINE_SERVICE_TOKEN RADIUS_SECRET; do
    value="$(openssl rand -hex 32)"
    export "$name=$value"
done
VALIDATION_STARTED=true
docker compose up --build -d --wait --wait-timeout 120 > "$REPORT_DIR/start.log" 2>&1
mkdir "$VALIDATION_TMP/scripts"
cp Makefile "$VALIDATION_TMP/"
cp scripts/docker_{db,sqlite}.py "$VALIDATION_TMP/scripts/"
python3 -B scripts/test_docker_db.py "$VALIDATION_TMP" | tee "$REPORT_DIR/recovery.log"
