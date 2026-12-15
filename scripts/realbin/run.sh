#!/bin/sh
# Runs the realbin suite (internal/tools/sift/realbin_test.go) against real
# scanner binaries inside the pinned image. Privileged only so bubblewrap can
# nest: each tool then runs under the same OS sandbox spec it gets in production.
set -eu
cd "$(dirname "$0")/../.."
runtime=${SIFT_REALBIN_RUNTIME:-podman}
image=localhost/sift-realbin:dev
net=sift-realbin
target=sift-realbin-target
out=$(mktemp -d)
cleanup() {
  "$runtime" rm -f "$target" >/dev/null 2>&1 || true
  rm -rf "$out"
}
trap cleanup EXIT INT TERM

CGO_ENABLED=0 go test -c -tags realbin -o "$out/sift.test" ./internal/tools/sift/
chmod 0755 "$out" "$out/sift.test"
"$runtime" build -q -t "$image" -f scripts/realbin/Containerfile scripts/realbin >/dev/null

# nuclei & nmap refuse this host's own addresses, so their target is another container.
"$runtime" network exists "$net" 2>/dev/null || "$runtime" network create "$net" >/dev/null
"$runtime" rm -f "$target" >/dev/null 2>&1 || true
"$runtime" run -d --rm --network "$net" --name "$target" docker.io/library/caddy:2 \
  caddy respond --listen :8080 "<html><head><title>SIFT-NMAP-TITLE</title></head>SIFT-NUCLEI-CANARY</html>" >/dev/null
ip=$("$runtime" inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$target")

"$runtime" run --rm --privileged --network "$net" -v "$out:/realbin:ro,Z" \
  -e SIFT_REALBIN=1 -e SIFT_REALBIN_NUCLEI_TARGET="http://$ip:8080" "$image" \
  /realbin/sift.test -test.run "${SIFT_REALBIN_RUN:-RealBin}" -test.v -test.timeout 30m
