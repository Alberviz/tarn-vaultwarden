#!/usr/bin/env bash
set -euo pipefail

image="vaultwarden/server:${VAULTWARDEN_VERSION:-1.37.4}"
name="tarn-vaultwarden-it-$$"
port="${VAULTWARDEN_PORT:-18080}"

cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --rm --name "$name" \
  -p "127.0.0.1:$port:80" \
  --tmpfs /data \
  -e SIGNUPS_ALLOWED=true \
  -e SIGNUPS_VERIFY=false \
  -e DOMAIN="http://127.0.0.1:$port" \
  -e ORG_CREATION_USERS=all \
  -e LOGIN_RATELIMIT_MAX_BURST=100 \
  -e ADMIN_RATELIMIT_MAX_BURST=100 \
  -e DISABLE_ICON_DOWNLOAD=true \
  -e I_REALLY_WANT_VOLATILE_STORAGE=true \
  "$image" >/dev/null

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$port/alive" >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS "http://127.0.0.1:$port/alive" >/dev/null

VAULTWARDEN_URL="http://127.0.0.1:$port" node --test 'test/integration/**/*.test.js'
