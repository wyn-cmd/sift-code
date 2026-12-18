#!/bin/bash
set -u
export PYTHONDONTWRITEBYTECODE=1
if [ "${VAULT_MGMT_PORT:-}" != "" ]; then
  python3 /opt/vault/mgmt.py "$VAULT_MGMT_PORT" &
fi
exec socat TCP-LISTEN:9000,reuseaddr,fork EXEC:/opt/vault/vault,stderr
