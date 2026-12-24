# openbao-plugin-secp256k1

An OpenBao secrets engine that generates secp256k1 (Ethereum) keys **inside OpenBao** and
signs 32-byte digests with them. Private keys are never returned, and there is no way to
import or export one.

It is a hardened, deltaDAO-maintained fork of
[pelipas/vault-plugin-secp256k1](https://github.com/pelipas/vault-plugin-secp256k1), which is
based on Kaleido's
[vault-plugin-secrets-ethsign](https://github.com/kaleido-io/vault-plugin-secrets-ethsign).
See [CHANGELOG.md](CHANGELOG.md) for what changed and [SECURITY.md](SECURITY.md) for the
security model. It is **not** API-compatible with the upstream plugin.

OpenBao's built-in Transit engine does not support secp256k1 (openbao/openbao#2618, closed
as won't fix; the maintainers suggested a separate plugin).

## API

Mounted at `secp/` in the examples.

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| `LIST` | `secp/keys` | | `{keys: [address, …]}` |
| `POST` | `secp/keys` | none (any field is refused) | `{address}` |
| `GET` | `secp/keys/<address>` | | `{address, publicKey}` (uncompressed X‖Y, hex) |
| `DELETE` | `secp/keys/<address>` | | |
| `POST` | `secp/keys/<address>/sign` | `{digest: "0x<64 hex>"}` | `{signature: "0x<r‖s‖v>"}`, v = recovery id 0/1, low-S |

Addresses are lower-case and 0x-prefixed. The caller computes the digest, e.g. the
EIP-1559 transaction's signing hash or the EIP-191 message hash, and adds 27 to `v` where
a format needs it.

## Build

Requires only Docker; the toolchain is pinned by digest.

```sh
make test     # gofmt, vet, unit tests
make vuln     # govulncheck
make build    # dist/secp256k1 and dist/secp256k1.sha256 (reproducible)
make image    # init-container image that installs the checked binary
make repro    # build twice with no cache, fail if the sha256 differs
make live     # run the built binary in a real OpenBao and sign for Anvil (needs Node 20+)
make up       # the same stack, left running to try by hand; `make down` removes it
make audit    # staticcheck and gosec on the plugin's own code
```

`make live` and `make up` need `make build` and `npm ci` in `test/live` first. Releases are tags: each one
carries the binary and its sha256. Before an OpenBao upgrade, read [UPGRADING.md](UPGRADING.md).

## Install

```sh
cp dist/secp256k1 /openbao/plugins/
bao plugin register -sha256="$(cat dist/secp256k1.sha256)" -command=secp256k1 secret secp256k1
bao secrets enable -path=secp secp256k1
bao write -f secp/keys            # generates the key inside OpenBao, returns its address
```

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party modules
compiled into the binary are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
