#!/usr/bin/env bash
# Real failures on a disposable project. No published engine port or host DB.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=python3
KEEP_STACK=false
source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init readiness validation-reports

export TRUEID_ADMIN_USER=admin TRUEID_DEV_MODE=false
for name in TRUEID_ADMIN_PASS CONFIG_ENCRYPTION_KEY JWT_SECRET ENGINE_SERVICE_TOKEN RADIUS_SECRET; do
    value="$(openssl rand -hex 32)"
    export "$name=$value"
done
cp -R crates/common/migrations "$VALIDATION_TMP/broken"
printf '\nINVALID SQL;\n' >> "$VALIDATION_TMP/broken/0035_publication_outbox.sql"
export VALIDATION_TMP
export TEST_MIGRATIONS=/app/migrations TEST_DB=net-identity.db TEST_DHCP=5516
cat > "$VALIDATION_TMP/probes.yml" <<'YAML'
services:
  engine:
    healthcheck: &fast
      interval: 1s
      retries: 2
      start_period: 1s
    environment:
      DHCP_SYSLOG_BIND: "0.0.0.0:${TEST_DHCP:?}"
      TLS_CA_CERT: "${TLS_CA_CERT:-}"
  web:
    healthcheck: *fast
    environment:
      DATABASE_URL: "sqlite:///app/data/${TEST_DB:?}?mode=rwc"
      TRUEID_MIGRATIONS_DIR: "${TEST_MIGRATIONS:?}"
    volumes:
      - "${VALIDATION_TMP:?}/broken:/broken:ro"
YAML

stack() {
    docker compose --env-file /dev/null --project-directory "$ROOT_DIR" -p "$PROJECT" \
        -f docker-compose.yml -f docker-compose.validation.yml -f "$VALIDATION_TMP/probes.yml" "$@"
}

# Require the actual Docker health state before comparing the other signals.
verify() {
    local expected="$1" code="$2" rc="$3" actual="" bound output cli=0 gate=0
    for _ in {1..20}; do
        actual="$(stack ps --format '{{.Health}}' web)"
        [ "$actual" = "$expected" ] && break
        sleep 1
    done
    [ "$actual" = "$expected" ] || { stack ps --all; return 1; }
    bound="$(stack port web 3000)"
    [[ "$bound" =~ ^127\.0\.0\.1:[1-9][0-9]+$ ]]
    [ "$(curl -qsS --max-time 3 -o /dev/null -w '%{http_code}' "http://$bound/health")" = 200 ]
    [ "$(curl -qsS --max-time 3 -o "$VALIDATION_TMP/status" -w '%{http_code}' "http://$bound/ready")" = "$code" ]
    output="$(stack exec -T web /usr/local/bin/trueid --url http://127.0.0.1:3000 --format json health)" || cli=$?
    [ "$cli" = "$rc" ]
    python3 -I - "$code" "$output" "$VALIDATION_TMP/status" <<'PY'
import json, sys
expected = "ready" if sys.argv[1] == "200" else "not_ready"
with open(sys.argv[3]) as body:
    if json.load(body) != {"status": expected} or json.loads(sys.argv[2])["status"] != expected:
        raise SystemExit("Incorrect public or CLI status")
PY
    stack ps --all --format json engine web | python3 -I scripts/check_readiness.py || gate=$?
    [ "$gate" = "$rc" ]
    echo "health=200 ready=$code cli=$cli web=$actual deployment=$gate"
}

recover() {
    stack up -d --no-build --wait --wait-timeout 30
    verify healthy 200 0
}

reject() {
    if stack up -d --no-build --no-deps --wait --wait-timeout 20 "$1"; then
        echo "Unexpected deployment success" >&2
        exit 1
    fi
    [ "$(stack ps --format '{{.Health}}' "$1")" = unhealthy ]
    verify unhealthy 503 1
}

validation_up --build > "$REPORT_DIR/start.log" 2>&1
recover
echo "Broken migration in a new web database"
TEST_DB=broken.db TEST_MIGRATIONS=/broken reject web
recover
echo "Engine stopped with web still running"
stack stop -t 2 engine
verify unhealthy 503 1
recover
echo "Two required UDP listeners on the same socket"
TEST_DHCP=1813 reject engine
recover
echo "Agent TLS configured with missing files"
TLS_CA_CERT=/missing/test-ca.pem reject engine
recover
