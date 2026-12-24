#!/bin/sh
# Starts a real OpenBao (raft storage) with the built plugin, plus Anvil, and runs checks.cjs.
# Files are copied into an image, not mounted, so it also works where mounts are restricted.
set -eu
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

BAO_IMAGE=${BAO_IMAGE:-openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908}
ANVIL_IMAGE=${ANVIL_IMAGE:-ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46}
BAO_PORT=${BAO_PORT:-18210}
ANVIL_PORT=${ANVIL_PORT:-18545}
bin=${PLUGIN_BIN:-$root/dist/secp256k1}

test -f "$bin" || { echo "no plugin binary at $bin: run 'make build' first" >&2; exit 1; }
test -d node_modules/viem || { echo "run 'npm ci' in test/live first" >&2; exit 1; }
sha=$(sha256sum "$bin" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$bin" | cut -d' ' -f1)

id=secp-live-$$
ctx=$(mktemp -d)
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- openbao log ---" >&2
    docker logs "$id-bao" 2>&1 | tail -40 >&2 || true
  fi
  docker rm -f "$id-bao" "$id-anvil" >/dev/null 2>&1 || true
  docker rmi "$id" >/dev/null 2>&1 || true
  rm -rf "$ctx"
  exit "$status"
}
trap cleanup EXIT INT TERM

cp bao.hcl Dockerfile "$ctx/"
cp "$bin" "$ctx/secp256k1"
docker build --quiet --build-arg "BAO_IMAGE=$BAO_IMAGE" -t "$id" "$ctx" >/dev/null

docker run -d --name "$id-bao" -e SKIP_SETCAP=1 -p "127.0.0.1:$BAO_PORT:8200" "$id" \
  bao server -config=/openbao/config/bao.hcl >/dev/null
docker run -d --name "$id-anvil" -p "127.0.0.1:$ANVIL_PORT:8545" --entrypoint anvil "$ANVIL_IMAGE" \
  --host 0.0.0.0 >/dev/null

BAO_ADDR="http://127.0.0.1:$BAO_PORT" ANVIL_RPC="http://127.0.0.1:$ANVIL_PORT" \
  PLUGIN_SHA256="$sha" BAO_CONTAINER="$id-bao" node checks.cjs
