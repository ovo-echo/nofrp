#!/usr/bin/env bash
# Generate a self-signed TLS certificate for the NoFRP server and print the
# SHA-256 fingerprint that the client must pin.
#
#   scripts/gen-certs.sh [DIRECTORY] [HOSTNAME]
set -euo pipefail

DIR=${1:-/etc/nofrp/tls}
CN=${2:-nofrp-server}

command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
mkdir -p "$DIR"
chmod 700 "$DIR"

if [ -e "$DIR/server.crt" ] || [ -e "$DIR/server.key" ]; then
    echo "refusing to overwrite existing files in $DIR" >&2
    exit 1
fi

umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
    -subj "/CN=$CN" \
    -addext "subjectAltName=DNS:$CN" \
    -keyout "$DIR/server.key" -out "$DIR/server.crt" >/dev/null 2>&1
chmod 600 "$DIR/server.key"
chmod 644 "$DIR/server.crt"

FP=$(openssl x509 -in "$DIR/server.crt" -noout -fingerprint -sha256 |
    cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
echo "certificate: $DIR/server.crt"
echo "private key: $DIR/server.key"
echo "server certificate SHA-256 fingerprint:"
echo "  $FP"
echo
echo "Set this value as tls_fingerprint in the client configuration."
