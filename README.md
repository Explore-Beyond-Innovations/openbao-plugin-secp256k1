# openbao-plugin-secp256k1

An OpenBao secrets engine that generates secp256k1 (Ethereum) keys **inside OpenBao** and
signs Ethereum transactions with them, only those that the key's rules allow. A key has a
name and numbered versions; each version has its own address. An existing key can be imported once, wrapped, as version 1 of a new
name. A private key is returned only by the export path, and only for a key whose
`exportable` flag has been turned on; it is off by default.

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
| `POST` | `secp/keys/<name>` | none, or `{exportable}` (any other field is refused) | `{name, version: 1, address}` |
| `GET` | `secp/keys/<name>` | | `{name, latest_version, min_version, deletion_allowed, imported, exportable, versions}` |
| `DELETE` | `secp/keys/<name>` | | refused unless `deletion_allowed` is true |
| `POST` | `secp/keys/<name>/rotate` | none (any field is refused) | `{name, version, address}` |
| `POST` | `secp/keys/<name>/config` | at least one of `{min_version, deletion_allowed, exportable, allow_raw_digest, chain_ids, allowed_to, allowed_selectors, max_value_wei, max_fee_per_gas_wei, max_gas}` | every setting, with `name` |
| `GET` | `secp/keys/<name>/config` | | every setting, with `name` |
| `POST` | `secp/keys/<name>/sign-tx` | `{transaction: "0x<unsigned EIP-1559 transaction>", version: n}` | `{r, s, y_parity, version, address}` |
| `POST` | `secp/keys/<name>/sign` | `{digest: "0x<64 hex>", version: n}`; refused unless `allow_raw_digest` is on | `{signature: "0x<r‖s‖v>", version, address}` |
| `GET` | `secp/wrapping_key` | | `{public_key: "<PEM>"}` |
| `POST` | `secp/keys/<name>/import` | `{ciphertext: "<base64>"}` | `{name, version: 1, address}` |
| `GET` | `secp/export/<name>/<version>` | | `{name, version, address, private_key: "0x<64 hex>"}` |

- A name is 1 to 64 lower-case letters, digits and dashes, and starts and ends with a letter
  or digit.
- `POST secp/keys/<name>` makes version 1. It never replaces a key: an existing name is
  refused. In policies it is the `create` capability.
- `rotate` adds the next version. **A new version is a new address.** It has no funds and
  no on-chain role until you give it some. Older versions keep signing.
- `versions` in the read response maps each live version number to
  `{address, public_key, created_at, imported}`. The public key is uncompressed X‖Y in hex.
- `imported` is true for a key that was brought in and false for one made here. The key's
  own `imported` stays true for good, also after version 1 is retired.
- **`version` is required when signing**, on `sign-tx` and on `sign`. A request with no version is refused with a 400.
  There is no "latest" default: after a rotation, a default would sign with a key the
  caller does not expect. The response repeats the version and gives its address.
- `min_version` retires every lower version: it can no longer sign and is no longer shown.
  It can only go up, and not past the latest version. Restoring a raft snapshot taken
  before the change undoes it, as it undoes a delete: set `min_version` again after a restore.
- A field the endpoint does not know is refused, on every endpoint. Numbers must be whole
  numbers and booleans must be `true` or `false`.
- In the signature, v is the recovery id (0 or 1) and s is in the lower half of the curve
  order. Addresses are lower-case and 0x-prefixed.

## Signing a transaction

`sign-tx` takes the unsigned transaction, checks it against the key's rules, and signs its
hash. The caller never sends a hash, so the plugin knows what it signs.

- `transaction` is the unsigned EIP-1559 (type 2) transaction as `0x` hex, exactly as
  viem's `serializeTransaction` gives it. The answer has `r` and `s` as `0x` hex of 32
  bytes and `y_parity` as 0 or 1: pass them back to `serializeTransaction` to get the
  signed transaction. `s` is in the lower half of the curve order.
- The rules live in the key's config:

  | Rule | Meaning |
  | --- | --- |
  | `chain_ids` | The chain the key signs for: a list of exactly one chain id. |
  | `allowed_to` | The destination addresses the key signs for. |
  | `allowed_selectors` | For each destination, the 4-byte selectors its call data may start with, or `["*"]` for any call. Every address in `allowed_to` needs an entry. |
  | `max_value_wei` | The highest value of one transaction. `0` means no value at all. |
  | `max_fee_per_gas_wei` | The highest `maxFeePerGas` of one transaction. |
  | `max_gas` | The highest gas limit of one transaction. |

- **A rule that is not set refuses.** A new key signs nothing through `sign-tx` until all
  six rules are set on purpose. Each rule given to `config` replaces that rule whole; a
  list set to empty is not set again.
- **A key signs for one chain.** The destinations and caps are for that chain only: the
  same address can be a different contract on another chain. For two chains, make two
  keys. Their addresses differ, as they should: each is funded and given its roles on
  its own chain. To use one address on two chains, import the same private key under
  two names, wrapped once for each name; both keys are then marked `imported`.
- `allowed_to` and `allowed_selectors` must agree: every destination has an entry, and
  there is no entry for another address. A request that would break this is refused and
  changes nothing, so give both in one request when a destination is added or removed.
  An address may appear once in `allowed_selectors`: the same address in two letter
  cases is refused.
- Refused, each with a 400 that names the rule: a chain, destination or selector that is
  not on the list; a value, fee or gas limit over its cap; a contract deploy (no
  destination); a transaction with an access list; a legacy, EIP-2930 or any other type
  of transaction; an already signed transaction; a transaction over 128 KB.
- The decoder accepts one encoding only: trailing bytes, a number with a leading zero, and
  any other non-canonical RLP are refused. What was checked is what gets signed.
- The caps are per transaction, and the plugin does not count transactions. An OpenBao
  rate-limit quota on the `sign-tx` path sets a rate per source address, not a total per
  token; see [SECURITY.md](SECURITY.md).
- The rules are per key, for all its versions, and are not in `GET secp/keys/<name>`:
  they are read from `GET secp/keys/<name>/config`, which the signing service does not
  get. A caller can still work them out from the refusals.

```sh
bao write secp/keys/evm-submitter/config - <<'JSON'
{
  "chain_ids": [1],
  "allowed_to": ["0x1111111111111111111111111111111111111111"],
  "allowed_selectors": {"0x1111111111111111111111111111111111111111": ["0xa9059cbb"]},
  "max_value_wei": "0",
  "max_fee_per_gas_wei": "200000000000",
  "max_gas": 3000000
}
JSON
bao read secp/keys/evm-submitter/config
```

## Signing a bare digest

`sign` signs any 32-byte digest, so no rule can check it. It is **off for every key**
until `allow_raw_digest` is set in the key's config, and a key that holds funds should
leave it off. Where it is on, the caller computes the digest and adds 27 to `v` where a
format needs it.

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

## Importing a key

Make a key inside OpenBao when you can. Import only when an address has to be kept.

`import` takes the key wrapped to the mount's wrapping key, in the same format as the
built-in Transit engine: a one-time AES-256 key encrypted with RSA-OAEP (SHA-256), followed
by the 32-byte private key wrapped with that AES key (AES-KWP, RFC 5649), all in base64.
The private key never travels in clear, and a plain key in a request is refused.

- A ciphertext is accepted once. To import the same key again, wrap it again.
- The name must not exist. Import never replaces a key and never adds a version; `rotate`
  only generates.
- The key must be exactly 32 bytes, not zero, and below the curve order.
- `import` has its own path, so it needs its own policy line. `create` on
  `secp/keys/<name>` does not allow it.

With OpenSSL 3, on the machine that holds the key, as 32 raw bytes in `key.bin`:

```sh
bao read -field=public_key secp/wrapping_key > wrapping.pem
openssl rand -out aes.bin 32
openssl pkeyutl -encrypt -pubin -inkey wrapping.pem -in aes.bin -out aes.enc \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256
openssl enc -id-aes256-wrap-pad -iv A65959A6 -K "$(xxd -p -c 64 aes.bin)" -in key.bin -out key.enc
cat aes.enc key.enc | base64 | tr -d '\n' > ciphertext
bao write secp/keys/<name>/import ciphertext=@ciphertext
```

Check that the address in the answer is the one you expect, then destroy every file the
recipe made: `key.bin`, `aes.bin`, `aes.enc`, `key.enc` and `ciphertext`.

- A ciphertext works once. The plugin refuses one it has already accepted, under any name,
  also after the key it made is deleted. Destroy the files all the same.
- This does not cover the key itself: whoever still holds `key.bin` can wrap it again and
  import it, with a token that may import.
- Run the recipe on a machine that only you use, offline if you can. The `openssl enc`
  line puts the one-time AES key on a command line, where other users of the same machine
  can read it while the command runs.

## Exporting a key

Export hands a private key out of OpenBao. It works as in the built-in Transit engine:

- `exportable` is false unless it is given when the key is made. An administrator turns it
  on with `config`. **Once on, it cannot be turned off**: a request to do so is refused.
- `GET secp/export/<name>/<version>` returns that version's private key and its address.
  It is refused while `exportable` is false, and for a retired version. The version is
  written plainly: `1`, not `01`.
- Export is its own path, so it needs its own policy line, one per version. The signing
  service gets neither `config` nor `export`.
- `GET secp/keys/<name>` shows `exportable`: a key that reads true may exist outside
  OpenBao. A key that reads false may too, after a snapshot restore or a rollback of the
  plugin; see [SECURITY.md](SECURITY.md).

```sh
bao write secp/keys/<name>/config exportable=true
bao read secp/export/<name>/1
```

Whoever may send `exportable` (to `config`, or when making the key) and also holds
`export` can take the key. The recommended key ceremony policy denies the `exportable`
parameter; give the two export policies in [SECURITY.md](SECURITY.md) only to short-lived
tokens, and watch the audit log for `export/`, `config`, and creates with `exportable`.
Before an export, check that no audit device is set to `log_raw`: such a device writes
the exported key in clear.

## Policies

A signing service gets one key and nothing else:

```hcl
path "secp/keys/evm-submitter/sign-tx" { capabilities = ["update"] }
path "secp/keys/evm-submitter"         { capabilities = ["read"] }
```

With this policy it cannot create, import, export, rotate, configure, delete or list keys,
read or change the rules, or sign a bare digest. See
[SECURITY.md](SECURITY.md) for the administrator policy.

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party modules
compiled into the binary are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
