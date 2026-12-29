#!/usr/bin/env bash
# Documented quick start with a new .env, random loopback port and private volume.
set -euo pipefail
umask 077
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=python3
KEEP_STACK=false
source "$ROOT_DIR/scripts/compose-validation.sh"
validation_init install validation-reports

unset JWT_SECRET ENGINE_SERVICE_TOKEN CONFIG_ENCRYPTION_KEY ARGON2_PEPPER RADIUS_SECRET
unset TRUEID_ADMIN_USER TRUEID_ADMIN_PASS TRUEID_DEV_MODE METRICS_TOKEN GEOIP_DB_PATH RUST_LOG
unset COMPOSE_DISABLE_ENV_FILE
export COMPOSE_PROJECT_NAME="$PROJECT"
export COMPOSE_FILE="$ROOT_DIR/docker-compose.yml:$ROOT_DIR/docker-compose.validation.yml"
export COMPOSE_ENV_FILES="$VALIDATION_TMP/.env"
cp .env.example "$COMPOSE_ENV_FILES"
if docker compose config --quiet 2>"$VALIDATION_TMP/empty"; then
    echo "Missing RADIUS_SECRET accepted" >&2
    exit 1
fi
grep -Fq 'RADIUS_SECRET' "$VALIDATION_TMP/empty"
echo "Rejected an empty RADIUS_SECRET before starting containers"
make -s secrets > "$VALIDATION_TMP/generated"
awk -F= 'NR==FNR { values[$1]=$0; next } $1 in values { print values[$1]; next } 1' \
    "$VALIDATION_TMP/generated" .env.example > "$COMPOSE_ENV_FILES"
docker compose config --format json | python3 -I -c '
import json, os, sys
config = json.load(sys.stdin)
assert config["name"] == os.environ["COMPOSE_PROJECT_NAME"]
assert config["volumes"]["trueid-data"]["name"] == config["name"] + "_trueid-data"
services = config["services"]
assert set(services) == {"engine", "web"} and not services["engine"].get("ports")
port, = services["web"]["ports"]
assert port["host_ip"] == "127.0.0.1" and int(port["published"]) == 0
with open(os.environ["COMPOSE_ENV_FILES"]) as f:
    shared, = [line.rstrip().split("=", 1)[1] for line in f if line.startswith("RADIUS_SECRET=")]
assert shared and services["engine"]["environment"]["RADIUS_SECRET"] == shared
'
volumes=$(docker volume ls --format '{{.Name}}')
if grep -Fxq "${PROJECT}_trueid-data" <<< "$volumes"; then exit 1; fi
VALIDATION_STARTED=true
make docker-build > "$REPORT_DIR/build.log" 2>&1
make docker-up > "$REPORT_DIR/up.log" 2>&1
bound=$(docker compose port web 3000)
[[ $bound =~ ^127\.0\.0\.1:[1-9][0-9]{0,4}$ ]]
export TRUEID_URL="http://$bound"
make check
password=$(awk -F= '$1=="TRUEID_ADMIN_PASS" {print $2}' "$COMPOSE_ENV_FILES")
printf '{"username":"admin","password":"%s"}' "$password" |
    curl -qfsS --noproxy '*' --max-time 10 -H 'Content-Type: application/json' --data-binary @- \
        "$TRUEID_URL/api/auth/login" |
    python3 -I -c 'import json, sys; data=json.load(sys.stdin); assert data["user"]["username"]=="admin" and data["force_password_change"]'
echo "Quick start passed with generated credentials, matching RADIUS configuration and bootstrap login"
