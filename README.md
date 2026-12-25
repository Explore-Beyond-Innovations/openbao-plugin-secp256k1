# openbao-plugin-secp256k1

An OpenBao secrets engine that generates secp256k1 (Ethereum) keys **inside OpenBao** and
signs 32-byte digests with them. A key has a name and numbered versions; each version has
its own address. Private keys are never returned, and there is no way to import or export one.

This is the Explore-Beyond-Innovations fork of deltaDAO's plugin, itself a hardened fork of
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
| `LIST` | `secp/keys` | | `{keys: [name, …]}` |
| `POST` | `secp/keys/<name>` | none (any field is refused) | `{name, version: 1, address}` |
| `GET` | `secp/keys/<name>` | | `{name, latest_version, min_version, deletion_allowed, versions}` |
| `DELETE` | `secp/keys/<name>` | | refused unless `deletion_allowed` is true |
| `POST` | `secp/keys/<name>/rotate` | none (any field is refused) | `{name, version, address}` |
| `POST` | `secp/keys/<name>/config` | `{min_version, deletion_allowed}` (one or both) | `{name, min_version, deletion_allowed}` |
| `POST` | `secp/keys/<name>/sign` | `{digest: "0x<64 hex>", version: n}` | `{signature: "0x<r‖s‖v>", version, address}` |

- A name is 1 to 64 lower-case letters, digits and dashes, and starts with a letter or digit.
- `POST secp/keys/<name>` makes version 1. It never replaces a key: an existing name is
  refused. In policies it is the `create` capability.
- `rotate` adds the next version. **A new version is a new address.** It has no funds and
  no on-chain role until you give it some. Older versions keep signing.
- `versions` in the read response maps each live version number to
  `{address, public_key, created_at}`. The public key is uncompressed X‖Y in hex.
- **`version` is required when signing.** A request with no version is refused with a 400.
  There is no "latest" default: after a rotation, a default would sign with a key the
  caller does not expect. The response repeats the version and gives its address.
- `min_version` retires every lower version: it can no longer sign and is no longer shown.
  It can only go up, and not past the latest version. Restoring a raft snapshot taken
  before the change undoes it, as it undoes a delete: set `min_version` again after a restore.
- A field the endpoint does not know is refused, on every endpoint. Numbers must be whole
  numbers and booleans must be `true` or `false`.
- In the signature, v is the recovery id (0 or 1) and s is in the lower half of the curve
  order. Addresses are lower-case and 0x-prefixed.

The caller computes the digest, e.g. the EIP-1559 transaction's signing hash, and adds 27
to `v` where a format needs it.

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
bao write -f secp/keys/evm-submitter           # makes version 1 inside OpenBao, returns its address
bao read secp/keys/evm-submitter               # versions and their addresses
bao write secp/keys/evm-submitter/sign digest=0x<64 hex> version=1
bao write -f secp/keys/evm-submitter/rotate    # version 2: a new address to fund
bao write secp/keys/evm-submitter/config min_version=2   # retire version 1
```

## Policies

A signing service gets one key and nothing else:

```hcl
path "secp/keys/evm-submitter/sign" { capabilities = ["update"] }
path "secp/keys/evm-submitter"      { capabilities = ["read"] }
```

With this policy it cannot create, rotate, configure, delete or list keys. See
[SECURITY.md](SECURITY.md) for the administrator policy.

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party modules
compiled into the binary are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
