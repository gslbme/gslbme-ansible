#!/usr/bin/env bash
# End-to-end test against the local TLS mock API:
#   1. verification ON, untrusted self-signed cert -> must FAIL (credentials never sent)
#   2. verification ON + ca_path pointing at the cert -> must PASS
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"; TMP="$(mktemp -d)"; PORT="${PORT:-8443}"
trap 'kill $SRV 2>/dev/null || true; rm -rf "$TMP"' EXIT

mkdir -p "$TMP/ansible_collections/gslbme"; ln -s "$ROOT" "$TMP/ansible_collections/gslbme/dns"
export ANSIBLE_COLLECTIONS_PATH="$TMP" ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
python3 tests/e2e/mock_api.py --port "$PORT" --cert "$TMP/cert.pem" --key "$TMP/key.pem" 2>"$TMP/server.log" & SRV=$!
sleep 1
API="https://localhost:$PORT/3.0"

echo "== 1. untrusted certificate must be rejected =="
if ansible-playbook tests/e2e/playbook.yml -e api_url="$API" >"$TMP/untrusted.log" 2>&1; then
  echo "FAIL: playbook succeeded against an untrusted certificate"; exit 1
fi
if ! grep -q "TLS certificate validation failed" "$TMP/untrusted.log"; then cat "$TMP/untrusted.log"; echo "FAIL: expected TLS error"; exit 1; fi
echo "OK: rejected"
if grep -q "mock-api:" "$TMP/server.log"; then echo "FAIL: server saw a request (credentials may have been sent)"; exit 1; fi

echo "== 2. trusted via ca_path must succeed =="
ansible-playbook tests/e2e/playbook.yml -e api_url="$API" -e ca_path="$TMP/cert.pem"

echo "== 3. geohosts, targets, health checks and alerts =="
ansible-playbook tests/e2e/geohost.yml -e api_url="$API" -e ca_path="$TMP/cert.pem"

echo "== 4. geohost example: preview before the zone exists, run, run again =="
cat >"$TMP/vars.yml" <<EOF
gslbme_username: test@example.com
gslbme_password: api-password
EOF
export GSLBME_API_URL="$API" SSL_CERT_FILE="$TMP/cert.pem"
example() { ansible-playbook examples/geohost_failover.yml -e @"$TMP/vars.yml" "$@" | tee "$TMP/example.log"; }
example --check
grep -q "changed=4 .*failed=0" "$TMP/example.log" || { echo "FAIL: unexpected preview"; exit 1; }
example
grep -q "changed=4 .*failed=0" "$TMP/example.log" || { echo "FAIL: unexpected first run"; exit 1; }
example
grep -q "changed=0 .*failed=0" "$TMP/example.log" || { echo "FAIL: example is not idempotent"; exit 1; }
echo "E2E OK"
