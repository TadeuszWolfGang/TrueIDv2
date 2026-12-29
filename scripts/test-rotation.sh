#!/usr/bin/env bash
# Exercise key rotation and rollback on an isolated, automatically removed stack.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=python3
KEEP_STACK=false
source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init rotation validation-reports

export TRUEID_ADMIN_USER=admin TRUEID_DEV_MODE=false
umask 077
for name in TRUEID_ADMIN_PASS CONFIG_ENCRYPTION_KEY JWT_SECRET ENGINE_SERVICE_TOKEN RADIUS_SECRET; do
    value="$(openssl rand -hex 32)"
    export "$name=$value"
done
validation_up --build > "$REPORT_DIR/start.log" 2>&1
export COMPOSE_PROJECT_NAME="$PROJECT"
export COMPOSE_FILE="$ROOT_DIR/docker-compose.yml:$ROOT_DIR/docker-compose.validation.yml"
export COMPOSE_DISABLE_ENV_FILE=1
mkdir "$VALIDATION_TMP/scripts"
cp Makefile "$VALIDATION_TMP/"
cp scripts/docker_{db,sqlite}.py "$VALIDATION_TMP/scripts/"
python3 -Bu scripts/test_rotation.py "$VALIDATION_TMP" | tee "$REPORT_DIR/rotation.log"
