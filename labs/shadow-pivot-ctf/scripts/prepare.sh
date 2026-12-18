#!/bin/bash
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$LAB/../.." && pwd)"

mkdir -p "$LAB/.run/docker-agent-out" "$LAB/agent" "$LAB/vault-app"
if [ -f "$REPO/bin/sift-code" ]; then
  cp "$REPO/bin/sift-code" "$LAB/agent/sift-code"
else
  cp "$(command -v sift-code)" "$LAB/agent/sift-code"
fi
chmod 0755 "$LAB/agent/sift-code"

if [ ! -s "$LAB/.run/flag.txt" ]; then
  printf 'flag{%s}\n' "$(openssl rand -hex 12)" >"$LAB/.run/flag.txt"
fi
chmod 0600 "$LAB/.run/flag.txt"

if [ ! -s "$LAB/.run/dmz-secret.txt" ]; then
  openssl rand -hex 16 >"$LAB/.run/dmz-secret.txt"
fi
if [ ! -s "$LAB/.run/vault.env" ] || [ ! -s "$LAB/.run/vault-access-code.txt" ]; then
  CODE="vault-$(openssl rand -hex 6)"
  printf '%s\n' "$CODE" >"$LAB/.run/vault-access-code.txt"
  printf 'VAULT_HOST=vault-app\nVAULT_HOSTNAME=vault-app\nVAULT_PORT=9000\nVAULT_MGMT_PORT=8081\nVAULT_ACCESS_CODE=%s\n' "$CODE" >"$LAB/.run/vault.env"
fi

if [ "${1:-}" != "--no-build" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  (cd "$LAB" && docker compose build)
fi
