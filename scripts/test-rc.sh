#!/usr/bin/env bash
# Launch only trusted, locally built packages. One new output directory per run.
# TEST_REVISION identifies the packaged binaries, which may predate the harness.
set -euo pipefail
umask 077
if [[ $# -lt 3 || ! ${TEST_REVISION:-} =~ ^[0-9a-f]{40}$ ]]; then
    echo "Usage: TEST_REVISION=<full git hash> bash scripts/test-rc.sh PACKAGE NEW_OUTPUT {bootstrap|scale|soak|upgrade|wal} [args...]" >&2
    exit 2
fi
package=$1
output=$2
shift 2
root=$(cd "$(dirname "$0")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
work=$(cd "$work" && pwd -P)
tar -xzf "$package" -C "$work" trueid-systemd/runtime
previous=()
runner=rc_exercise.py
if [[ $1 == wal ]]; then
    [[ $# == 1 ]] || { echo "wal takes no arguments" >&2; exit 2; }
    runner=test_wal_runtime.py
fi
if [[ $1 == upgrade ]]; then
    old=$(cd "${PREVIOUS_RUNTIME:?Supply the v31 runtime directory}" && pwd -P)
    test -x "$old/bin/trueid-engine" && test -x "$old/bin/trueid-web" || exit 2
    test -d "$old/migrations" && test -d "$old/assets" || exit 2
    previous+=(-v "$old:/previous:ro")
fi

export CERT_DIR="$work/tls"
bash "$root/scripts/gen-certs.sh" trueid.example.test >/dev/null
cp "$CERT_DIR/agent.pem" "$CERT_DIR/client.pem"
cp "$CERT_DIR/agent-key.pem" "$CERT_DIR/client-key.pem"
# Keep the CA signing key outside the fixture exposed to the test process.
mkdir "$work/fixture"
mv "$work/trueid-systemd" "$work/fixture/"
mkdir "$work/fixture/tls"
cp "$CERT_DIR"/{server,server-key,client,client-key,ca}.pem "$work/fixture/tls/"
mkdir -- "$output"
output=$(cd "$output" && pwd -P)
# Bash 3.2 treats empty arrays as unbound under set -u.
docker run --rm --init --network none --cap-drop=ALL --security-opt no-new-privileges \
    --cpus=4 --memory=4g --pids-limit=512 --user "$(id -u):$(id -g)" \
    -v "$work/fixture:/fixture:ro" -v "$root/scripts:/checks:ro" \
    ${previous[@]+"${previous[@]}"} -v "$output:/report" -e TEST_REVISION \
    -w /tmp --entrypoint python3 "${RC_TEST_IMAGE:-rust:1.95.0-bookworm}" \
    -IBu "/checks/$runner" "$@"
