#!/usr/bin/env bash
# Run only as root on a FRESH disposable systemd VM. Pass an unpacked bundle.
# Leaves services and the test database on the VM for inspection.
set -euo pipefail
umask 077
package=$(cd "${1:?expected a path to the unpacked trueid-systemd directory}" && pwd)
root=/opt/trueid
db="$root/data/net-identity.db"
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd && -x "$package/install.sh" ]]
[[ ! -e /app && ! -e /src && ! -e $root && ! -L $root && ! -e $package/Cargo.toml ]]
if id trueid >/dev/null 2>&1 || systemctl list-unit-files 'trueid-*' --no-legend | grep -q '^trueid-'; then
    echo "Use a fresh disposable VM without TrueID" >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
"$package/install.sh"
systemd-analyze verify /etc/systemd/system/trueid-{check,engine,web,backup}.service /etc/systemd/system/trueid-backup.timer
[[ $(stat -c '%U:%a' "$root/.env") == root:600 ]]
[[ $(stat -c '%U:%a' "$root/backups") == trueid:700 ]]
[[ $(stat -c '%U:%a' "$root/data") == trueid:700 ]]
if grep -Fq '/app/' "$root/.env"; then exit 1; fi
"$root/current/scripts/generate-secrets.sh" > generated
awk -F= 'NR==FNR { values[$1]=$0; next } $1 in values { print values[$1]; next } 1' generated "$root/.env" > complete
reject() {
    local unit=$1 expected=$2
    if systemctl start "$unit" 2>stderr; then
        echo "Unexpected startup with invalid $expected" >&2
        exit 1
    fi
    systemctl stop "$unit"
    journalctl -u "$unit" --no-pager -n 25 -o cat >journal
    grep -Fq "$expected" journal
    systemctl reset-failed "$unit" 2>/dev/null || true
    [[ ! -e $db ]]
    echo "Rejected $expected before migration"
}
for key in JWT_SECRET ENGINE_SERVICE_TOKEN CONFIG_ENCRYPTION_KEY TRUEID_ADMIN_PASS RADIUS_SECRET; do
    sed "s/^$key=.*/$key=/" complete > "$root/.env"
    if [[ $key == RADIUS_SECRET ]]; then
        reject trueid-engine.service "$key"
    else
        reject trueid-check.service "$key"
    fi
done
for key in DATABASE_URL ENGINE_API_URL TRUEID_MIGRATIONS_DIR ASSETS_DIR; do
    sed "s|^$key=.*|$key=/app/incorrect|" complete > "$root/.env"
    reject trueid-check.service "$key"
done
cat complete > "$root/.env"
first=$(find "$root/current/migrations" -name '0001_*.sql')
mv "$first" missing
reject trueid-check.service "Unexpected migration count"
mv missing "$first"
systemctl start trueid-check.service
systemctl enable --now trueid-engine.service trueid-web.service trueid-backup.timer
systemctl is-active --quiet trueid-backup.timer
base=http://127.0.0.1:3000
request() { curl -qfsS --noproxy '*' --max-time 8 "$@"; }
ready() {
    for _ in {1..30}; do
        if "$root/current/bin/trueid" --url "$base" health 2>/dev/null; then return; fi
        sleep 1
    done
    echo "Web did not become ready" >&2
    return 1
}
login() {
    printf '{"username":"admin","password":"%s"}' "$1" |
        request -c cookies -H 'Content-Type: application/json' --data-binary @- "$base/api/auth/login" >response
    grep -Fq '"username":"admin"' response
    grep -Fq "\"force_password_change\":$2" response
}
ready
request "$base/css/login.css" > login.css
cmp login.css "$root/current/assets/css/login.css"
schema=$(find "$root/current/migrations" -name '*.sql' | wc -l)
[[ $(sqlite3 -readonly "$db" 'SELECT count(*) FROM _sqlx_migrations WHERE success=1') == "$schema" ]]
echo "Applied $schema migrations, served installed assets"
initial=$(awk -F= '$1=="TRUEID_ADMIN_PASS" {print $2}' generated)
login "$initial" true
next="Aa9!$(openssl rand -hex 18)"
csrf=$(awk '$6=="trueid_csrf_token" {print $7}' cookies)
[[ -n $csrf ]]
printf '{"current_password":"%s","new_password":"%s"}' "$initial" "$next" |
    request -b cookies -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary @- "$base/api/auth/change-password" >response
awk -F= '$1!="TRUEID_ADMIN_PASS"' complete > "$root/.env"
for attempt in 1 2 3; do
    systemctl restart trueid-engine.service trueid-web.service
    ready
    login "$next" false
    echo "Login without bootstrap password after restart $attempt passed"
done
csrf=$(awk '$6=="trueid_csrf_token" {print $7}' cookies)
request -b cookies -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -X PUT --data '{"enabled":false,"sycope_login":"rotation-fixture"}' \
    "$base/api/v1/admin/config/sycope" >response
grep -Fq 'rotation-fixture' response
systemctl start trueid-backup.service
[[ $(sqlite3 -readonly "$db" 'PRAGMA journal_mode') == wal ]]
snapshots=("$root"/backups/trueid-*.db.gz)
[[ ${#snapshots[@]} == 1 && $(stat -c '%U:%a' "${snapshots[0]}") == trueid:600 ]]
gzip -dc "${snapshots[0]}" > snapshot.db
[[ $(sqlite3 -readonly snapshot.db 'PRAGMA journal_mode') == delete ]]
[[ $(sqlite3 -readonly snapshot.db 'PRAGMA integrity_check') == ok ]]
[[ $(sqlite3 -readonly snapshot.db 'SELECT count(*) FROM users') == 1 ]]
[[ $(sqlite3 -readonly snapshot.db 'SELECT count(*) FROM _sqlx_migrations WHERE success=1') == "$schema" ]]
echo "Standalone SQLite backup of live WAL contains the account and all migrations"
systemctl stop trueid-backup.timer trueid-web.service trueid-engine.service
# Recover the online backup on this disposable VM. No sidecar may be
# discarded to make the restore pass. The engine converts it on startup.
(
    cd "$root"
    printf 'y\n' | runuser -u trueid -- env DATABASE_URL="sqlite://$db" \
        "$root/current/scripts/restore.sh" "${snapshots[0]}"
)
cmp "$db" snapshot.db
[[ $(stat -c '%U:%a' "$db") == trueid:600 ]]
systemctl start trueid-engine.service trueid-web.service
ready
login "$next" false
[[ $(sqlite3 -readonly "$db" 'PRAGMA journal_mode') == wal ]]
[[ $(sqlite3 -readonly "$db" 'PRAGMA integrity_check') == ok ]]
systemctl stop trueid-web.service trueid-engine.service
echo "Restored online snapshot, reopened WAL and authenticated"
# Exercise the packaged CLI with separate private key files. Use enough
# synthetic rows to interrupt an actual open rollback journal deterministically.
export TRUEID_MIGRATIONS_DIR="$root/current/migrations"
tool=$root/current/bin/trueid-key
mkdir keys snapshots
awk -F= '$1=="CONFIG_ENCRYPTION_KEY" {print $2}' generated >keys/old
openssl rand -hex 32 >keys/new
mv snapshot.db snapshots/before.db
"$tool" verify snapshots/before.db keys/old
if "$tool" rotate snapshots/before.db snapshots/after.db keys/new keys/old 2>stderr; then exit 1; fi
[[ ! -e snapshots/after.db ]]
sqlite3 snapshots/before.db <<'SQL'
WITH RECURSIVE seq(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM seq WHERE id < 4096)
INSERT INTO snmp_switches(ip,name,enabled,community_encrypted)
SELECT 'fixture-' || id,'disabled',0,(SELECT value FROM config WHERE key='sycope_login') FROM seq;
SQL
sha256sum snapshots/before.db > source.sha256
"$tool" rotate snapshots/before.db snapshots/after.db keys/old keys/new &
worker=$!
for _ in {1..1000}; do
    journals=(snapshots/.rotation-*/stage.db-journal)
    if [[ -s ${journals[0]} ]]; then
        kill -KILL "$worker"
        break
    fi
    sleep .005
done
status=0
wait "$worker" || status=$?
[[ $status == 137 && ! -e snapshots/after.db ]]
sha256sum -c source.sha256
"$tool" rotate snapshots/before.db snapshots/after.db keys/old keys/new
"$tool" verify snapshots/after.db keys/new | grep -q '"legacy":0'
if "$tool" verify snapshots/after.db keys/old 2>stderr; then exit 1; fi
sha256sum -c source.sha256
echo "Rotation interrupted during a transaction. Source unchanged. Retry and key checks passed."
# Hold an exclusive transaction on the disposable database. Read checks
# should wait for a transient lock and diagnose a persistent one accurately.
lock_check() {
    local duration=$1 expected=$2
    local journal_mode
    journal_mode=$(sqlite3 "$db" 'PRAGMA journal_mode')
    local lock="$work/locked-$duration"
    sqlite3 "$db" >/dev/null <<SQL &
PRAGMA journal_mode=DELETE;
BEGIN EXCLUSIVE;
.shell touch "$lock"
.shell sleep $duration
ROLLBACK;
SQL
    local holder=$!
    for _ in {1..100}; do
        [[ ! -e $lock ]] || break
        sleep .05
    done
    [[ -e $lock ]]
    if [[ $expected == wait ]]; then
        systemctl start trueid-check.service
    else
        if systemctl start trueid-check.service 2>stderr; then exit 1; fi
        journalctl -u trueid-check.service -n 8 --no-pager -o cat > journal
        grep -Fq 'Cannot read SQLite schema' journal
        systemctl reset-failed trueid-check.service
    fi
    wait "$holder"
    sqlite3 "$db" "PRAGMA journal_mode=$journal_mode" >/dev/null
}
lock_check 1 wait
lock_check 7 reject
systemctl start trueid-check.service
echo "Transient lock waited. Persistent lock reported as database error. Recovered."
cp "$root/.env" preserved
"$package/install.sh" >/dev/null
cmp preserved "$root/.env"
systemctl start trueid-engine.service trueid-web.service trueid-backup.timer
ready
login "$next" false
journalctl -u 'trueid-*' -o cat --no-pager > journal
cut -d= -f2 generated > secrets
printf '%s\n' "$next" >> secrets
if grep -Fqf secrets journal; then echo "Test secret in journal" >&2; exit 1; fi
echo "Reinstall preserved data and configuration. No generated secrets in the service journal."
