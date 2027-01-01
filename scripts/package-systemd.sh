#!/usr/bin/env bash
# Stage the same Linux runtime from a Cargo release or the Docker builder.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${1:?expected a release binary directory}
dest=${2:?expected a new staging directory}
runtime="$dest/runtime"
mkdir "$dest"
mkdir -p "$runtime"/{bin,scripts} "$dest/systemd"
for name in trueid-engine trueid-web trueid trueid-probe trueid-key; do
    install -m 0755 "$bin/$name" "$runtime/bin/"
done
install -m 0644 LICENSE "$runtime/"
if [[ "$bin" == "/out" ]]; then
    # The Docker build verifies both compiler transcripts before staging.
    [[ -s "$bin/THIRD-PARTY-NOTICES.txt" ]]
    install -m 0644 "$bin/THIRD-PARTY-NOTICES.txt" "$runtime/"
else
    # Native Cargo source installation. Resolve the same frozen production
    # graph locally, without fetching or modifying a release artifact.
    python3 -IB scripts/release/linux_notices.py "$bin" --target-arch "$(dpkg --print-architecture)" \
        > "$runtime/THIRD-PARTY-NOTICES.txt"
fi
install -m 0755 scripts/{backup,restore,check-systemd,generate-secrets}.sh "$runtime/scripts/"
install -m 0755 scripts/install.sh "$dest/"
for file in trueid-{check,engine,web,backup}.service trueid-backup.timer trueid.env.example; do
    [[ -s deploy/systemd/$file ]] || { echo "Missing or empty $file" >&2; exit 1; }
    install -m 0644 "deploy/systemd/$file" "$dest/systemd/"
done
cp -R apps/web/assets crates/common/migrations "$runtime/"
if [[ -f data/oui.csv ]]; then cp data/oui.csv "$runtime/oui.csv"; else : > "$runtime/oui.csv"; fi
# Use the schema expected by the binaries. A truncated source directory
# must not become a valid package merely because its files have checksums.
schema=$(sed -nE 's/^const SCHEMA_VERSION: i64 = ([0-9]+);/\1/p' crates/common/src/db.rs)
[[ $schema =~ ^[1-9][0-9]*$ ]]
cd "$runtime"
for ((i=1; i<=schema; i++)); do
    printf -v prefix '%04d' "$i"
    sql=(migrations/"${prefix}"_*.sql)
    [[ ${#sql[@]} == 1 && -s ${sql[0]} ]] || { echo "Missing or duplicate migration $prefix" >&2; exit 1; }
done
sql=(migrations/*.sql)
[[ ${#sql[@]} == "$schema" ]] || { echo "Unexpected migration count" >&2; exit 1; }
[[ -s assets/login.html && -s assets/index.html ]]
find . -type f ! -path ./SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
cd ..
find install.sh systemd runtime/SHA256SUMS -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
