#!/usr/bin/env bash
# The trusted release control jobs all run on GitHub-hosted Linux x64.
set -euo pipefail
test "$(uname -s -m)" = 'Linux x86_64'
dest="$(mktemp -d "$RUNNER_TEMP/trueid-gh.XXXXXXXX")"
cd "$dest"
curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
    https://github.com/cli/cli/releases/download/v2.107.0/gh_2.107.0_linux_amd64.tar.gz -o cli.tar.gz
echo '3ff57ee1d323cf8ccb836f8fa4e59b9490aec0ebf596478e90f2ddd796bbb270  cli.tar.gz' | sha256sum -c -
tar xzf cli.tar.gz --strip-components=2 gh_2.107.0_linux_amd64/bin/gh
./gh version
printf '%s\n' "$dest" >> "$GITHUB_PATH"
