#!/bin/sh
# Starts a real OpenBao (raft storage) with the built plugin, plus Anvil, and runs checks.cjs.
# Files are copied into an image, not mounted, so it also works where mounts are restricted.
#   run.sh        run the checks, then remove everything
#   run.sh up     run the checks, then leave the stack running and write .stack/stack.env
#   run.sh down   remove a stack left by "up"
set -eu
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

mode=${1:-check}
case "$mode" in check | up | down) ;; *) echo "usage: run.sh [up|down]" >&2; exit 2 ;; esac
id=secp-live-$$
[ "$mode" = check ] || id=secp-dev
remove() {
  docker rm -f "$id-bao" "$id-anvil" >/dev/null 2>&1 || true
  docker rmi "$id" >/dev/null 2>&1 || true
  # The token file belongs to the "up" stack: a check run must never delete it.
  [ "$mode" = check ] || rm -rf .stack
}
# "down" needs nothing but Docker, so it comes before every other step.
if [ "$mode" = down ]; then
  remove
  echo "stack removed"
  exit 0
fi

BAO_IMAGE=${BAO_IMAGE:-openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908}
ANVIL_IMAGE=${ANVIL_IMAGE:-ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46}
BAO_PORT=${BAO_PORT:-18210}
ANVIL_PORT=${ANVIL_PORT:-18545}
bin=${PLUGIN_BIN:-$root/dist/secp256k1}

test -f "$bin" || { echo "no plugin binary at $bin: run 'make build' first" >&2; exit 1; }
test -d node_modules/viem || { echo "run 'npm ci' in test/live first" >&2; exit 1; }
sha=$({ sha256sum "$bin" 2>/dev/null || shasum -a 256 "$bin"; } | cut -d' ' -f1)
[ -n "$sha" ] || { echo "could not hash $bin: sha256sum or shasum is needed" >&2; exit 1; }

[ "$mode" = check ] || remove
for port in "$BAO_PORT" "$ANVIL_PORT"; do
  if [ -n "$(docker ps -q --filter "publish=$port")" ]; then
    echo "a stack is running on port $port: run 'make down' first, or set BAO_PORT and ANVIL_PORT" >&2
    exit 1
  fi
done

ctx=$(mktemp -d)
started=
cleanup() {
  status=$?
  rm -rf "$ctx"
  if [ "$status" -ne 0 ] && [ -n "$started" ]; then
    echo "--- openbao log ---" >&2
    docker logs "$id-bao" 2>&1 | tail -40 >&2 || true
  fi
  # "up" keeps a stack that passed its checks.
  if [ "$mode" = check ] || [ "$status" -ne 0 ]; then remove; fi
  exit "$status"
}
trap cleanup EXIT INT TERM

cp bao.hcl Dockerfile "$ctx/"
cp "$bin" "$ctx/secp256k1"
docker build --quiet --build-arg "BAO_IMAGE=$BAO_IMAGE" -t "$id" "$ctx" >/dev/null

started=1
docker run -d --name "$id-bao" -e SKIP_SETCAP=1 -p "127.0.0.1:$BAO_PORT:8200" "$id" \
  bao server -config=/openbao/config/bao.hcl >/dev/null
docker run -d --name "$id-anvil" -p "127.0.0.1:$ANVIL_PORT:8545" --entrypoint anvil "$ANVIL_IMAGE" \
  --host 0.0.0.0 >/dev/null

BAO_ADDR="http://127.0.0.1:$BAO_PORT" ANVIL_RPC="http://127.0.0.1:$ANVIL_PORT" \
  PLUGIN_SHA256="$sha" BAO_CONTAINER="$id-bao" KEEP_STACK="$([ "$mode" = up ] && echo 1 || true)" node checks.cjs

if [ "$mode" = up ]; then
  cat <<MSG

The stack is running. OpenBao: http://127.0.0.1:$BAO_PORT   Anvil: http://127.0.0.1:$ANVIL_PORT
Tokens, the key name and its live version: test/live/.stack/stack.env (local test values only)
  . test/live/.stack/stack.env
  curl -s -H "X-Vault-Token: \$ROOT_TOKEN" "\$BAO_ADDR/v1/secp/keys/\$KEY_NAME"
  docker exec $id-bao cat /openbao/logs/audit.log
Stop it with: make down
MSG
fi
