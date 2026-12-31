#!/usr/bin/env bash
# Install a trusted TrueID systemd bundle, or stage a local Linux release build.
set -euo pipefail
umask 022
fail() { printf 'Installation failed: %s\n' "$1" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "Run as root"
for tool in systemctl useradd sqlite3 sha256sum gzip openssl cmp flock; do
    command -v "$tool" >/dev/null || fail "Missing dependency: $tool"
done
root=/opt/trueid
unitdir=/etc/systemd/system
units=(trueid-{check,engine,web,backup}.service trueid-backup.timer)
work= stage= unit_stage= release=
publishing=0
restore_file() {
    local backup=$1 target=$2
    if [[ -e $backup || -L $backup ]]; then
        mv -Tf -- "$backup" "$target"
    else
        rm -f -- "$target"
    fi
}
cleanup() {
    local status=$? failed=0 unit
    trap - EXIT
    trap '' HUP INT TERM
    if (( publishing )); then
        echo "Deployment interrupted. Restoring previous release and units." >&2
        restore_file "$stage/current" "$root/current" || failed=1
        restore_file "$stage/trueid.env.example" "$root/trueid.env.example" || failed=1
        if (( new_env )); then rm -f -- "$root/.env" || failed=1; fi
        for unit in "${units[@]}"; do
            restore_file "$unit_stage/$unit" "$unitdir/$unit" || failed=1
        done
        systemctl daemon-reload || failed=1
        if (( failed )); then
            echo "Rollback incomplete. Keep services stopped. Inspect $stage, $unit_stage and $release" >&2
            exit 1
        fi
    fi
    if [[ -n $unit_stage ]]; then rm -rf -- "$unit_stage"; fi
    if [[ -n $stage ]]; then rm -rf -- "$stage"; fi
    if [[ -n $work ]]; then rm -rf -- "$work"; fi
    if [[ -n $release && $status != 0 ]]; then rm -rf -- "$release"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

package=$(cd "$(dirname "$0")" && pwd)
if [[ ! -d $package/runtime && -f $package/../Cargo.toml ]]; then
    work=$(mktemp -d)
    "$package/package-systemd.sh" "$package/../target/release" "$work/bundle"
    package="$work/bundle"
fi
cd "$package"
[[ -s SHA256SUMS && -s runtime/SHA256SUMS ]] || fail "Incomplete package"
[[ -f runtime/THIRD-PARTY-NOTICES.txt && -s runtime/THIRD-PARTY-NOTICES.txt && -s runtime/LICENSE ]] ||
    fail "Missing third-party notices"
invalid=$(find install.sh SHA256SUMS runtime systemd ! -type d ! -type f -print -quit)
[[ -z $invalid ]] || fail "Unexpected symlink or special file in package"
for file in "${units[@]}" trueid.env.example; do
    [[ -f systemd/$file && -s systemd/$file ]] || fail "Missing or empty $file"
done
for file in runtime/bin/{trueid,trueid-engine,trueid-web,trueid-probe,trueid-key} \
            runtime/scripts/{backup,restore,check-systemd,generate-secrets}.sh; do
    [[ -f $file && -s $file && -x $file ]] || fail "Missing or invalid $file"
done
# Recompute the complete inventory, including the names. Checking just the
# lines supplied in a shortened manifest would silently accept omissions.
find install.sh systemd runtime/SHA256SUMS -type f -print0 | LC_ALL=C sort -z |
    xargs -0 sha256sum | cmp -s SHA256SUMS - || fail "Package integrity check failed"
verify_runtime() (
    cd "$1" || exit 1
    find . -type f ! -path ./SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z |
        xargs -0 sha256sum | cmp -s SHA256SUMS -
)
verify_runtime runtime || fail "Runtime integrity check failed"
runtime/bin/trueid --version >/dev/null || fail "This bundle cannot run on this host"
for path in "$root" "$root"/{data,backups,releases,tls,.env,trueid.env.example}; do
    [[ ! -L $path ]] || fail "Refusing symlink at $path"
done
install -d -o root -g root -m 0755 "$root"
exec 9<"$root"
flock -n 9 || fail "Another installer is active"
[[ ! -e $root/current || -L $root/current ]] || fail "Expected current to be a symlink"
for unit in "${units[@]}"; do
    if systemctl is-active --quiet "$unit"; then
        fail "Stop the backup timer and running TrueID services before upgrading"
    else
        case $? in
            3|4) ;; # inactive or not yet installed
            *) fail "Cannot query $unit" ;;
        esac
    fi
done
if [[ -e $root/.env ]]; then
    [[ -f $root/.env && $(stat -c %h "$root/.env") == 1 ]] || fail "Unsafe existing .env"
fi
if ! id trueid >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin --home-dir "$root" trueid
fi
install -d -o root -g root -m 0755 "$root/releases"
install -d -o trueid -g trueid -m 0700 "$root/data" "$root/backups"
if [[ ! -d $root/tls ]]; then install -d -o root -g trueid -m 0750 "$root/tls"; fi
# Each staging directory is on the filesystem of its destination. Snapshot
# every existing file before publishing anything, including relative links.
stage=$(mktemp -d "$root/.trueid-update.XXXXXXXX")
unit_stage=$(mktemp -d "$unitdir/.trueid-update.XXXXXXXX")
for unit in "${units[@]}"; do
    target="$unitdir/$unit"
    [[ ! -L $target && ( ! -e $target || -f $target ) ]] || fail "Invalid unit at $target"
    if [[ -e $target ]]; then cp -a -- "$target" "$unit_stage/$unit"; fi
    install -m 0644 "systemd/$unit" "$unit_stage/$unit.new"
done
if [[ -L $root/current ]]; then cp -a -- "$root/current" "$stage/current"; fi
if [[ -e $root/trueid.env.example ]]; then
    [[ -f $root/trueid.env.example ]] || fail "Invalid existing environment template"
    cp -a -- "$root/trueid.env.example" "$stage/trueid.env.example"
fi
install -m 0644 systemd/trueid.env.example "$stage/template.new"
new_env=0
if [[ -e $root/.env ]]; then
    chown root:root "$root/.env"
    chmod 0600 "$root/.env"
    echo "Preserved .env. Compare paths with /opt/trueid/trueid.env.example before starting."
else
    new_env=1
    install -o root -g root -m 0600 systemd/trueid.env.example "$stage/env.new"
fi
release=$(mktemp -d "$root/releases/release.XXXXXXXX")
cp -R runtime/. "$release/"
chmod -R u=rwX,go=rX "$release"
cmp -s runtime/SHA256SUMS "$release/SHA256SUMS" && verify_runtime "$release" || fail "Invalid staged runtime"
ln -s "$release" "$stage/current.new"
publishing=1
for unit in "${units[@]}"; do
    mv -Tf -- "$unit_stage/$unit.new" "$unitdir/$unit"
done
mv -Tf -- "$stage/template.new" "$root/trueid.env.example"
if (( new_env )); then mv -Tf -- "$stage/env.new" "$root/.env"; fi
mv -Tf -- "$stage/current.new" "$root/current"
systemctl daemon-reload
publishing=0 release=
cat <<'HELP'
TrueID installed. Services have not been started.
Privacy before starting or restarting: automatic PTR queries can disclose
internal IPs to configured DNS resolvers and upstream forwarders.
Read https://github.com/TadeuszWolfGang/TrueIDv2/blob/v0.8.2/docs/PRIVACY.md
In /opt/trueid/.env set TRUEID_REVERSE_DNS=true only after approval or false
to disable. Missing or invalid settings mean off, including on upgrade.
Restart trueid-engine.service after changing this setting.
1. For a new installation run /opt/trueid/current/scripts/generate-secrets.sh privately.
2. Edit /opt/trueid/.env. Match RADIUS_SECRET with the accounting device.
3. systemctl start trueid-check.service
4. systemctl enable --now trueid-engine.service trueid-web.service trueid-backup.timer
5. /opt/trueid/current/bin/trueid --url http://127.0.0.1:3000 health
HELP
