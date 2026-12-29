#!/usr/bin/env bash
# Print assignments only on stdout. Never modify a deployed configuration.
set -euo pipefail

echo "New installations only. Keep these values private. Set the same RADIUS_SECRET on the accounting device, or use its existing shared secret." >&2
for name in JWT_SECRET ENGINE_SERVICE_TOKEN CONFIG_ENCRYPTION_KEY ARGON2_PEPPER RADIUS_SECRET TRUEID_ADMIN_PASS; do
    size=32
    if [[ $name == RADIUS_SECRET || $name == ARGON2_PEPPER ]]; then size=16; fi
    value=$(openssl rand -hex "$size")
    printf '%s=%s\n' "$name" "$value"
done
