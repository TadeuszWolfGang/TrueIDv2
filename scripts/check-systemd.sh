#!/usr/bin/env bash
# Runs as trueid with the exact EnvironmentFile parsed by systemd. Never source it.
set -euo pipefail
export LC_ALL=C
root=/opt/trueid
release=$root/current
db=$root/data/net-identity.db
fail() { printf 'TrueID configuration error: %s\n' "$1" >&2; exit 78; }

if [[ ${1:-} == wait-engine ]]; then
    # Hold the web dependency until SQLite migrations and required listeners are ready.
    for _ in {1..60}; do
        if "$release/bin/trueid-probe" engine-ready "$ADMIN_HTTP_BIND" >/dev/null 2>&1; then
            exit 0
        fi
        sleep 1
    done
    fail "engine did not reach readiness. Check the trueid-engine journal"
fi

[[ ${DATABASE_URL:-} == "sqlite://$db?mode=rwc" ]] || fail "DATABASE_URL must point to the systemd database in /opt/trueid/data"
for dir in "$root/data" "$root/backups"; do
    [[ -d $dir && ! -L $dir && $(stat -c '%u:%a' "$dir") == "$UID:700" ]] || fail "$dir must be private and owned by trueid (0700)"
done
[[ ! -L $db && ( ! -e $db || ( -f $db && -r $db && -w $db ) ) ]] || fail "Database must be a writable regular file"
if [[ ${1:-} == backup ]]; then exit 0; fi
[[ ${TRUEID_MIGRATIONS_DIR:-} == "$release/migrations" ]] || fail "Invalid TRUEID_MIGRATIONS_DIR for systemd"
[[ ${ASSETS_DIR:-} == "$release/assets" ]] || fail "Invalid ASSETS_DIR for systemd"
[[ ${TRUEID_DEV_MODE:-false} == false ]] || fail "TRUEID_DEV_MODE must be false"
[[ ${ADMIN_HTTP_BIND:-} =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ && ${BASH_REMATCH[1]} -le 65535 ]] || fail "ADMIN_HTTP_BIND must be 127.0.0.1 and a valid port"
[[ ${ENGINE_API_URL:-} == "http://$ADMIN_HTTP_BIND" ]] || fail "ENGINE_API_URL must match ADMIN_HTTP_BIND"
[[ ${HTTP_BIND:-} =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ && ${BASH_REMATCH[1]} -le 65535 && $HTTP_BIND != "$ADMIN_HTTP_BIND" ]] || fail "HTTP_BIND must use a separate loopback port"
for name in JWT_SECRET ENGINE_SERVICE_TOKEN; do
    value=${!name:-}
    [[ ${#value} -ge 32 && $value =~ [^[:space:]] ]] || fail "$name must contain at least 32 bytes"
done
if [[ ${CONFIG_ENCRYPTION_KEY_FILE+x} ]]; then
    [[ -z ${CONFIG_ENCRYPTION_KEY+x} && -f $CONFIG_ENCRYPTION_KEY_FILE && -r $CONFIG_ENCRYPTION_KEY_FILE ]] ||
        fail "Use only one readable CONFIG_ENCRYPTION_KEY_FILE or CONFIG_ENCRYPTION_KEY"
    case $(stat -Lc %s "$CONFIG_ENCRYPTION_KEY_FILE") in
        64) suffix="" ;;
        65) suffix=$'\n' ;;
        66) suffix=$'\r\n' ;;
        *) fail "Invalid CONFIG_ENCRYPTION_KEY_FILE" ;;
    esac
    # A sentinel preserves trailing line breaks in the command substitution.
    raw=$(cat "$CONFIG_ENCRYPTION_KEY_FILE" && printf .)
    [[ ${raw:0:64} =~ ^[0-9a-fA-F]{64}$ && ${raw:64} == "$suffix." ]] || fail "Invalid CONFIG_ENCRYPTION_KEY_FILE"
else
    [[ ${CONFIG_ENCRYPTION_KEY:-} =~ ^[0-9A-Fa-f]{64}$ ]] || fail "CONFIG_ENCRYPTION_KEY must have 64 hex digits"
fi
radius=${RADIUS_SECRET:-}
[[ $radius =~ [^[:space:]] && ! $radius =~ ^[[:space:]]*secret[[:space:]]*$ ]] ||
    fail "Set RADIUS_SECRET to the shared secret configured on the RADIUS accounting device"
has_users=0
if [[ -s $db ]]; then
    # Startup can overlap a write by the engine. A busy or unreadable DB
    # must never be treated as an empty account table.
    read_db() {
        sqlite3 -batch -readonly -cmd '.timeout 5000' "$db" "$1"
    }
    has_table=$(read_db "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='users')") ||
        fail "Cannot read SQLite schema. Check database locks and permissions"
    if [[ $has_table == 1 ]]; then
        has_users=$(read_db 'SELECT EXISTS(SELECT 1 FROM users)') ||
            fail "Cannot read SQLite users. Check database locks and permissions"
    fi
fi
if [[ $has_users == 0 ]]; then
    [[ ${TRUEID_ADMIN_USER:-} =~ [^[:space:]] ]] || fail "Set TRUEID_ADMIN_USER for first login"
    pass=${TRUEID_ADMIN_PASS:-}
    [[ ${#pass} -ge 12 && $pass =~ [^[:space:]] ]] || fail "Set TRUEID_ADMIN_PASS (at least 12 bytes) for first login"
fi
cd "$release"
sql=(migrations/*.sql)
[[ ${#sql[@]} == "$(grep -c '  migrations/.*\.sql$' SHA256SUMS)" ]] || fail "Unexpected migration count"
invalid=$(find . ! -type d ! -type f -print -quit)
[[ -z $invalid ]] || fail "Unexpected symlink or special file in runtime"
find . -type f ! -path ./SHA256SUMS -printf '%P\0' | sort -z |
    xargs -0 sha256sum | cmp -s SHA256SUMS - || fail "Installed runtime is incomplete or modified"
echo "TrueID configuration check passed"
