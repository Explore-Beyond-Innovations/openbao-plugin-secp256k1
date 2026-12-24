#!/bin/sh
# Builds the plugin twice with no layer cache and fails if the two sha256 values differ.
set -eu
cd "$(dirname "$0")/.."
out=dist/.repro
rm -rf "$out"
for n in a b; do
  docker build --quiet --no-cache --target export --output "type=local,dest=$out/$n" . >/dev/null
done
a=$(cat "$out/a/secp256k1.sha256")
b=$(cat "$out/b/secp256k1.sha256")
rm -rf "$out"
if [ "$a" != "$b" ]; then
  echo "not reproducible: $a != $b" >&2
  exit 1
fi
echo "reproducible: $a"
