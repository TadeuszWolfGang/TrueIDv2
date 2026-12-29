#!/bin/bash
# Generate self-signed CA, server and agent certificates for TrueID mTLS.
#
# Usage:
#   ./scripts/gen-certs.sh trueid.example.com   # DNS name or IP in [target].server
#   ./scripts/gen-certs.sh                     # defaults to trueid-server
#   ./scripts/gen-certs.sh agent DC01.contoso.local  # additional agent cert
set -euo pipefail
umask 077

CERT_DIR="${CERT_DIR:-./certs}"
mkdir -p "$CERT_DIR"

require_fresh_files() {
    local file
    for file in "$@"; do
        if [[ -e "$file" || -L "$file" ]]; then
            echo "Refusing to replace $file. Use a fresh name or CERT_DIR." >&2
            exit 1
        fi
    done
}

server_san() {
    # Allow exactly one target. OpenSSL needs a distinct SAN type for IPs.
    python3 -IB - "$1" <<'PY'
import ipaddress
import re
import sys

host = sys.argv[1]
try:
    address = ipaddress.ip_address(host)
except ValueError:
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if (len(host) > 253 or host.split(".")[-1].isdigit()
            or not all(re.fullmatch(label, part) for part in host.split("."))):
        sys.exit("Expected the engine DNS name or IP from [target].server")
    print("DNS:" + host)
else:
    if "%" in host:
        sys.exit("Use an IP address without a scope ID")
    print("IP:" + str(address))
PY
}

generate_ca() {
    echo "==> Generating CA certificate"
    openssl req -x509 -newkey rsa:4096 -days 3650 -nodes \
        -config <(printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=ca' \
            '[dn]' '[ca]' 'basicConstraints=critical,CA:TRUE' \
            'keyUsage=critical,keyCertSign,cRLSign' 'subjectKeyIdentifier=hash') \
        -keyout "$CERT_DIR/ca-key.pem" \
        -out "$CERT_DIR/ca.pem" \
        -subj "/CN=TrueID Internal CA"
    echo "    CA cert:  $CERT_DIR/ca.pem"
    echo "    CA key:   $CERT_DIR/ca-key.pem"
}

generate_server() {
    local san="$1"
    echo "==> Generating server certificate ($san)"
    openssl req -newkey rsa:2048 -nodes \
        -keyout "$CERT_DIR/server-key.pem" \
        -out "$CERT_DIR/server.csr" \
        -subj "/CN=trueid-server"
    openssl x509 -req \
        -in "$CERT_DIR/server.csr" \
        -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca-key.pem" \
        -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
            'extendedKeyUsage=serverAuth' 'authorityKeyIdentifier=keyid' "subjectAltName=$san") \
        -CAcreateserial -out "$CERT_DIR/server.pem" -days 365
    rm -f "$CERT_DIR/server.csr"
    echo "    Server cert: $CERT_DIR/server.pem"
    echo "    Server key:  $CERT_DIR/server-key.pem"
}

generate_agent() {
    local cn="${1:-agent}"
    local prefix
    [[ $cn =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "Invalid agent name" >&2; exit 1; }
    prefix="$(echo "$cn" | tr '.' '-' | tr '[:upper:]' '[:lower:]')"
    require_fresh_files "$CERT_DIR/$prefix"{.pem,-key.pem,.csr}
    echo "==> Generating agent certificate (CN=$cn)"
    openssl req -newkey rsa:2048 -nodes \
        -keyout "$CERT_DIR/${prefix}-key.pem" \
        -out "$CERT_DIR/${prefix}.csr" \
        -subj "/CN=$cn"
    openssl x509 -req \
        -in "$CERT_DIR/${prefix}.csr" \
        -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca-key.pem" \
        -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
            'extendedKeyUsage=clientAuth' 'authorityKeyIdentifier=keyid') \
        -CAcreateserial -out "$CERT_DIR/${prefix}.pem" -days 365
    rm -f "$CERT_DIR/${prefix}.csr"
    echo "    Agent cert: $CERT_DIR/${prefix}.pem"
    echo "    Agent key:  $CERT_DIR/${prefix}-key.pem"
}

if [ "${1:-}" = "agent" ]; then
    [[ $# -eq 2 && -s "$CERT_DIR/ca.pem" && -s "$CERT_DIR/ca-key.pem" ]] ||
        { echo "Usage: $0 agent <CN> with an existing CA in CERT_DIR" >&2; exit 1; }
    generate_agent "${2:?Usage: $0 agent <CN>}"
else
    [[ $# -le 1 ]] || { echo "Usage: $0 [engine-host-or-ip]" >&2; exit 1; }
    san=$(server_san "${1-trueid-server}")
    require_fresh_files "$CERT_DIR"/{ca,server,agent}{.pem,-key.pem,.csr} "$CERT_DIR/ca.srl"
    generate_ca
    generate_server "$san"
    generate_agent "agent"
    echo ""
    echo "Done. Files in $CERT_DIR/"
fi
