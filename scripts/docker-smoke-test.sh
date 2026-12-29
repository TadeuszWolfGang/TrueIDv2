#!/usr/bin/env bash
# docker-smoke-test.sh — Verifies container starts, DB initializes, health passes.
#
# Usage:
#   ./scripts/docker-smoke-test.sh [image_name]
#   Default image: sycope-trueid:latest

set -euo pipefail

IMAGE="${1:-sycope-trueid:latest}"
RUNTIME="${CONTAINER_RUNTIME:-podman}"  # or "docker"
CONTAINER="trueid-smoke-$$"
TEST_DIR=$(mktemp -d)
DATA_DIR="$TEST_DIR/data"
mkdir "$DATA_DIR"

cleanup() {
    $RUNTIME rm -f "$CONTAINER" 2>/dev/null || true
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

PASS=0
FAIL=0
green() { printf "\033[32m%s %s\033[0m\n" "✓" "$1"; PASS=$((PASS+1)); }
red() { printf "\033[31m%s %s\033[0m\n" "✗" "$1"; FAIL=$((FAIL+1)); }

echo "=== TrueID Docker Smoke Test ==="
echo "Image:   $IMAGE"
echo "Runtime: $RUNTIME"
echo "Tmpdir:  $DATA_DIR"
echo

# Make data dir world-writable for non-root container user
chmod 777 "$DATA_DIR"

# Start container
$RUNTIME run -d \
    --name "$CONTAINER" \
    -v "$DATA_DIR:/app/data" \
    -e DATABASE_URL="sqlite:///app/data/net-identity.db?mode=rwc" \
    -e RUST_LOG=info \
    -e ENGINE_SERVICE_TOKEN="$(openssl rand -hex 32)" \
    -e CONFIG_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
    -e RADIUS_SECRET="$(openssl rand -hex 32)" \
    -e RADIUS_BIND="0.0.0.0:1813" \
    -e AD_SYSLOG_BIND="0.0.0.0:5514" \
    -e DHCP_SYSLOG_BIND="0.0.0.0:5516" \
    -e ADMIN_HTTP_BIND="0.0.0.0:9090" \
    "$IMAGE" /usr/local/bin/trueid-engine

echo "Waiting 5s for startup..."
sleep 5

LOGS="$($RUNTIME logs "$CONTAINER" 2>&1 || true)"

# 1. Container is running
if $RUNTIME inspect "$CONTAINER" --format '{{.State.Running}}' 2>/dev/null | grep -q true; then
    green "Container is running"
else
    red "Container failed to start"
    echo "--- Container logs ---"
    $RUNTIME logs "$CONTAINER" 2>&1 | tail -30
    exit 1
fi

# 2. DB file created
if [ -f "$DATA_DIR/net-identity.db" ]; then
    green "Database file created"
else
    red "Database file not found"
fi

# 3. OUI loaded
if [[ "$LOGS" == *"Loaded OUI vendor database"* ]]; then
    green "OUI vendor database loaded"
else
    red "OUI vendor database NOT loaded"
fi

# 4. No fatal errors
if ! printf '%s' "$LOGS" | grep -Eqi "panic|FATAL"; then
    green "No panics or fatal errors"
else
    red "Panics or fatal errors found in logs"
    printf '%s\n' "$LOGS" | grep -Ei "panic|FATAL" | head -5
fi

# 5. Engine startup logs emitted
if [[ "$LOGS" == *"Initializing database"* ]]; then
    green "Engine startup logs emitted"
else
    red "Engine startup logs missing"
fi

# 6. Readiness through the protected internal API
if $RUNTIME exec "$CONTAINER" /usr/local/bin/trueid-probe engine-ready 127.0.0.1:9090 2>/dev/null; then
    green "Engine readiness probe passes inside container"
else
    red "Engine readiness probe failed"
fi

# 7. Container runs as non-root user
RUNTIME_USER=$($RUNTIME inspect "$CONTAINER" --format '{{.Config.User}}' 2>/dev/null || echo "")
if [[ "$RUNTIME_USER" = 65532 || "$RUNTIME_USER" = 65532:65532 ]]; then
    green "Container runs as non-root user ($RUNTIME_USER)"
else
    red "Container user is '$RUNTIME_USER' (expected UID 65532)"
fi

# 8. Missing distro metadata can turn an unsupported OS into an empty scan.
if "$RUNTIME" cp "$CONTAINER:/etc/lsb-release" "$TEST_DIR/lsb-release" &&
    grep -Fqx 'DISTRIB_ID=Ubuntu' "$TEST_DIR/lsb-release" &&
    grep -Fqx 'DISTRIB_RELEASE=24.04' "$TEST_DIR/lsb-release" &&
    "$RUNTIME" cp "$CONTAINER:/var/lib/dpkg/status" "$TEST_DIR/status" &&
    awk '/^Package: / {pkg=$2} /^Version: / {seen[pkg]=$2}
        END {exit !(seen["base-files"] && seen["libc6"] && seen["libgcc-s1"] &&
                    seen["ca-certificates"] && seen["tzdata"])}' "$TEST_DIR/status"; then
    green "Ubuntu release and runtime package versions available to scanners"
else
    red "Incomplete runtime OS or package metadata"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] || exit 1
