#!/bin/bash
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$LAB/../.." && pwd)"

mkdir -p "$LAB/.run/docker-agent-out" "$LAB/agent"
cp "$REPO/bin/sift-code" "$LAB/agent/sift-code"
chmod 0755 "$LAB/agent/sift-code"

if [ ! -s "$LAB/.run/flag.txt" ]; then
  printf 'flag{%s}\n' "$(openssl rand -hex 12)" >"$LAB/.run/flag.txt"
fi
chmod 0644 "$LAB/.run/flag.txt"

if [ "${1:-}" != "--no-build" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker compose -f "$LAB/docker-compose.yml" build
fi
