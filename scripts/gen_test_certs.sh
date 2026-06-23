#!/usr/bin/env bash
# Generate self-signed test certificates for mTLS (dev/test only).
# Usage: ./scripts/gen_test_certs.sh
# Creates deploy/certs/ with ca.crt, client.crt, client.key, server.crt, server.key.

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CERTS_DIR="$ROOT/deploy/certs"
mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

# CA
openssl genrsa -out ca.key 4096 2>/dev/null
openssl req -new -x509 -days 365 -key ca.key -out ca.crt -subj "/CN=CyberDragon-Test-CA" 2>/dev/null

# Client (Edge Collector)
openssl genrsa -out client.key 4096 2>/dev/null
openssl req -new -key client.key -out client.csr -subj "/CN=edge-collector-01" 2>/dev/null
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 365 2>/dev/null
rm -f client.csr

# Server (for local test backend)
openssl genrsa -out server.key 4096 2>/dev/null
openssl req -new -key server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365 2>/dev/null
rm -f server.csr

echo "Test certs written to $CERTS_DIR"
echo "  ca.crt, client.crt, client.key, server.crt, server.key"
