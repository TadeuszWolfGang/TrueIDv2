#!/usr/bin/env bash
# compose-e2e-validate.sh — builds and validates the Docker Compose stack end-to-end.
#
# Usage:
#   ./scripts/compose-e2e-validate.sh
#
# Optional env:
#   TRUEID_E2E_WEB_PORT        default: Docker-assigned loopback port
#   TRUEID_E2E_ADMIN_USER      default: admin
#   TRUEID_E2E_ADMIN_PASS      default: generated per run
#   TRUEID_E2E_METRICS_TOKEN   default: generated per run
#   TRUEID_E2E_KEEP_STACK      default: false
#   TRUEID_E2E_BUILD           default: true
#   DOCKER_COMPOSE_CMD         default: docker compose

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADMIN_USER="${TRUEID_E2E_ADMIN_USER:-admin}"
PYTHON_BIN="${TRUEID_E2E_PYTHON_BIN:-python3}"
KEEP_STACK="${TRUEID_E2E_KEEP_STACK:-false}"
BUILD_STACK="${TRUEID_E2E_BUILD:-true}"

source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init e2e validation-reports "${TRUEID_E2E_WEB_PORT:-0}"

random_secret() {
    "${PYTHON_BIN}" - <<'PY'
import secrets
print(secrets.token_hex(32))
PY
}

export JWT_SECRET="${JWT_SECRET:-$(random_secret)}"
export ENGINE_SERVICE_TOKEN="${ENGINE_SERVICE_TOKEN:-$(random_secret)}"
export CONFIG_ENCRYPTION_KEY="${CONFIG_ENCRYPTION_KEY:-$(random_secret)}"
export RADIUS_SECRET="${RADIUS_SECRET:-$(random_secret)}"
export TRUEID_ADMIN_USER="${TRUEID_ADMIN_USER:-${ADMIN_USER}}"
export TRUEID_ADMIN_PASS="${TRUEID_ADMIN_PASS:-${TRUEID_E2E_ADMIN_PASS:-$(random_secret)}}"
export TRUEID_DEV_MODE="${TRUEID_DEV_MODE:-false}"
export METRICS_TOKEN="${METRICS_TOKEN:-${TRUEID_E2E_METRICS_TOKEN:-$(random_secret)}}"
PASS=0
FAIL=0
BOOTSTRAP_OK=1
green() { printf "\033[32m✓ %s\033[0m\n" "$1"; PASS=$((PASS + 1)); }
red() { printf "\033[31m✗ %s\033[0m\n" "$1"; FAIL=$((FAIL + 1)); }
info() { printf "\n\033[36m== %s ==\033[0m\n" "$1"; }

info "Docker Compose bootstrap"
start_validation() {
    if [ "$BUILD_STACK" = true ]; then
        validation_up --build
    else
        validation_up
    fi
}
if start_validation > "$REPORT_DIR/docker-compose-up.log" 2>&1; then
    green "Docker Compose stack started at $BASE_URL"
else
    BOOTSTRAP_OK=0
    red "Docker Compose bootstrap failed"
fi

if [ "${BOOTSTRAP_OK}" = "1" ]; then
    info "Web readiness"
    if "$PYTHON_BIN" -I scripts/check_readiness.py "$BASE_URL"; then
        green "Web and engine ready"
    else
        red "Web readiness check failed"
        exit 1
    fi

    info "Basic smoke"
    if TRUEID_SMOKE_ADMIN_USER="${TRUEID_ADMIN_USER}" \
       TRUEID_SMOKE_ADMIN_PASS="${TRUEID_ADMIN_PASS}" \
       ./scripts/smoke-test.sh "${BASE_URL}" \
       > "${REPORT_DIR}/smoke-test.log" 2>&1; then
        green "Basic smoke-test.sh passed"
    else
        red "Basic smoke-test.sh failed"
    fi

    info "Data-path validation"
    if TRUEID_VALIDATE_ADMIN_USER="${TRUEID_ADMIN_USER}" \
       TRUEID_VALIDATE_ADMIN_PASS="${TRUEID_ADMIN_PASS}" \
       TRUEID_VALIDATE_PYTHON_BIN="${PYTHON_BIN}" \
       ./scripts/repo-e2e-validate.sh "${BASE_URL}" \
       > "${REPORT_DIR}/repo-e2e-validate.log" 2>&1; then
        green "repo-e2e-validate.sh passed"
    else
        red "repo-e2e-validate.sh failed"
    fi

    info "Metrics access"
    METRICS_ANON="$(curl -sS -o /dev/null -w "%{http_code}" "${BASE_URL}/metrics" || true)"
    if [ "${METRICS_ANON}" = "401" ]; then
        green "/metrics rejects anonymous access"
    else
        red "/metrics anonymous access returned HTTP ${METRICS_ANON}"
    fi

    METRICS_AUTH="$(curl -sS -o /dev/null -w "%{http_code}" "${BASE_URL}/metrics?token=${METRICS_TOKEN}" || true)"
    if [ "${METRICS_AUTH}" = "200" ]; then
        green "/metrics accepts static token"
    else
        red "/metrics token access returned HTTP ${METRICS_AUTH}"
    fi
fi

validation_compose ps > "${REPORT_DIR}/docker-compose-ps.txt" 2>&1 || true
validation_compose logs > "${REPORT_DIR}/docker-compose-logs.txt" 2>&1 || true

echo
echo "Reports saved in: ${REPORT_DIR}"
echo "Result: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
