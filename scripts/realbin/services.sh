#!/bin/sh
# Runs the realbin tests that need live services on the host: tools that start
# their own containers (Batfish, Volatility), servers they query (SuzieQ, NetBox through the
# real netbox-mcp-server preset), and the Nornir venv "sift-code nornir setup" builds.
# Every container it starts carries the sift-realbin- prefix & is removed on exit.
set -eu
cd "$(dirname "$0")/../.."
runtime=${SIFT_REALBIN_RUNTIME:-podman}
work=$(pwd)/bin/realbin
net=sift-realbin-nb
mkdir -p "$work"
cleanup() {
  for c in sift-realbin-suzieq sift-realbin-nb-app sift-realbin-nb-redis sift-realbin-nb-pg; do
    "$runtime" rm -f "$c" >/dev/null 2>&1 || true
  done
  "$runtime" network rm "$net" >/dev/null 2>&1 || true
}
cleanup
# SIFT_REALBIN_KEEP=1 leaves the services running to debug a failure; the next run removes them.
[ -n "${SIFT_REALBIN_KEEP:-}" ] || trap cleanup EXIT INT TERM

wait_http() {
  i=0
  until curl -fsS -o /dev/null "$@" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -gt 450 ] && { echo "timed out waiting for $*" >&2; exit 1; }
    sleep 2
  done
}

# SuzieQ: the current REST server over the demo network data.
sq=$work/suzieq
rm -rf "$sq" && mkdir -p "$sq"
cat > "$sq/suzieq-cfg.yml" <<'EOF'
data-directory: /data/parquet
temp-directory: /tmp/
rest:
  API_KEY: sift-realbin-key
  address: 0.0.0.0
  port: 8000
  no-https: True
EOF
cid=$("$runtime" create docker.io/netenglabs/suzieq-demo:latest)
"$runtime" cp "$cid:/suzieq/parquet" "$sq/parquet"
"$runtime" rm "$cid" >/dev/null
"$runtime" run -d --rm --userns=keep-id --name sift-realbin-suzieq -p 127.0.0.1:18000:8000 -v "$sq:/data:Z" \
  --entrypoint sq-rest-server docker.io/netenglabs/suzieq:latest -c /data/suzieq-cfg.yml --no-https >/dev/null

# NetBox with one seeded device and a read-only API token. A cold start runs every
# migration first, which takes several minutes.
"$runtime" network create "$net" >/dev/null
"$runtime" run -d --rm --name sift-realbin-nb-pg --network "$net" -e POSTGRES_DB=netbox -e POSTGRES_USER=netbox \
  -e POSTGRES_PASSWORD=sift-nb-db docker.io/library/postgres:17-alpine >/dev/null
"$runtime" run -d --rm --name sift-realbin-nb-redis --network "$net" docker.io/library/redis:7-alpine >/dev/null
"$runtime" run -d --rm --name sift-realbin-nb-app --network "$net" -p 127.0.0.1:18080:8080 \
  -e DB_HOST=sift-realbin-nb-pg -e DB_NAME=netbox -e DB_USER=netbox -e DB_PASSWORD=sift-nb-db \
  -e REDIS_HOST=sift-realbin-nb-redis -e REDIS_CACHE_HOST=sift-realbin-nb-redis \
  -e SECRET_KEY=sift-realbin-secret-key-0123456789-abcdefghijklmnopqrstuvwxyz \
  -e SKIP_SUPERUSER=false -e SUPERUSER_NAME=admin -e SUPERUSER_EMAIL=admin@example.invalid -e SUPERUSER_PASSWORD=sift-admin-pw \
  docker.io/netboxcommunity/netbox:v4.4 >/dev/null
wait_http http://127.0.0.1:18080/login/
nbtoken=$("$runtime" exec -i sift-realbin-nb-app /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell 2>/dev/null <<'EOF' | sed -n 's/^TOKEN //p'
from dcim.models import Site, Manufacturer, DeviceRole, DeviceType, Device
from users.models import Token, User
site, _ = Site.objects.get_or_create(name="sg1", slug="sg1")
mfr, _ = Manufacturer.objects.get_or_create(name="Arista", slug="arista")
role, _ = DeviceRole.objects.get_or_create(name="leaf", slug="leaf", defaults={"color": "00ff00"})
dt, _ = DeviceType.objects.get_or_create(manufacturer=mfr, model="vEOS", slug="veos")
Device.objects.get_or_create(name="leaf01", site=site, role=role, device_type=dt)
t = Token(user=User.objects.get(username="admin"), write_enabled=False)
t.save()
print("TOKEN", t.key)
EOF
)
[ -n "$nbtoken" ] || { echo "could not mint a NetBox token" >&2; exit 1; }
wait_http -H "Authorization: Token $nbtoken" "http://127.0.0.1:18080/api/dcim/devices/?name=leaf01"

CGO_ENABLED=0 go build -o "$work/sift-code" ./cmd/reasonix

# Nornir: the venv sift-code builds, kept out of /tmp because the sandbox hides it.
nr=$work/nornir
if [ ! -x "$nr/cache/sift-code/nornir/bin/python" ]; then
  mkdir -p "$nr/home"
  XDG_CACHE_HOME="$nr/cache" REASONIX_HOME="$nr/home" REASONIX_STATE_HOME="$nr/home" \
    UV_PYTHON_INSTALL_DIR="$nr/pythons" UV_CACHE_DIR="$nr/uvcache" \
    "$work/sift-code" nornir setup >/dev/null
fi

# Volatility 3: the default image, built from the recipe the binary embeds.
REASONIX_HOME="$nr/home" REASONIX_STATE_HOME="$nr/home" "$work/sift-code" volatility pull >/dev/null

wait_http -H "access_token: sift-realbin-key" http://127.0.0.1:18000/api/v2/device/show
export SIFT_REALBIN_CONTAINERS=1
export SIFT_REALBIN_SUZIEQ_URL=http://127.0.0.1:18000 SIFT_REALBIN_SUZIEQ_KEY=sift-realbin-key
export SIFT_REALBIN_NETBOX_URL=http://127.0.0.1:18080 SIFT_REALBIN_NETBOX_TOKEN="$nbtoken"
export SIFT_REALBIN_NORNIR_PYTHON="$nr/cache/sift-code/nornir/bin/python"
export SIFT_REALBIN_VOL_IMAGE=localhost/sift-code-volatility3:2.28.2
go test -tags realbin -count=1 -v -timeout 40m -run 'RealContainer|RealService' ./internal/tools/sift/
go test -tags realbin -count=1 -v -timeout 20m -run 'TestRealNetBox' ./internal/assembly/boot/
