# Changelog

## Explore-Beyond-Innovations fork (unreleased)

Fork of `deltaDAO/openbao-plugin-secp256k1` at commit `6d94f5c`, maintained by
Explore-Beyond-Innovations (Apache-2.0 §4(b) notice of modifications).

**Changed: named keys with versions (a new API and a new binary):**
- A key now has a name and numbered versions, and each version has its own address.
  Before, a key was stored under its address and had no versions.
- New endpoints: `POST keys/<name>` (makes version 1; `create` in policies; an existing
  name is refused), `GET keys/<name>`, `DELETE keys/<name>`, `POST keys/<name>/rotate`,
  `POST keys/<name>/config` (`min_version`, `deletion_allowed`), `POST keys/<name>/sign`.
  `LIST keys` returns names. `POST keys` with no name is gone.
- Signing takes `{digest, version}` and **`version` is required**: no version is a 400.
  The response is `{signature, version, address}`.
- `min_version` retires older versions; it can only go up. A delete is refused until
  `deletion_allowed` is set.
- Response fields are snake_case: `public_key`, `latest_version`, `min_version`,
  `deletion_allowed`, `created_at`. `publicKey` is gone.
- Version numbers must be whole numbers and `deletion_allowed` must be `true` or `false`
  (or those as strings, which the CLI sends). `true` or `1.9` is not accepted as a version.
- **The storage shape changed and there is no migration.** Keys stored by an earlier build
  (one record per address) are refused by this one with an error on read, sign, rotate,
  config and delete, and are left untouched in storage. Do not install it over a mount
  that holds such keys: make new keys after installing this build.
- Retiring a version or deleting a key is undone by restoring a raft snapshot taken before
  it. The documents now say so, and the live job checks it.
- Tests check the exact set of fields of every response, and that no response holds a
  stored private key, in the unit tests and in the live job.
- The live job also checks rotation on Anvil, the sign-only policy, a container restart
  and a raft snapshot restore after a delete, and that no refusal holds 32 bytes of hex.

**Added: wrapped import (a new binary):**
- `POST keys/<name>/import` takes a private key wrapped to the mount's wrapping key
  (`GET wrapping_key`), in the format of the built-in Transit engine: RSA-4096 OAEP with
  SHA-256, then AES-KWP. Only under a new name, only as version 1, never on rotate. A
  plain key in a request is refused, as before.
- Zero, a value at or above the curve order, and anything but 32 bytes are refused.
- A key record and each version carry `imported`, shown by `GET keys/<name>`. An imported
  key stays marked for good.
- A key name may no longer end with a dash. OpenBao's path matching already refused such a
  name with a 404.
- Import checks the ciphertext before the name, so a caller without a valid ciphertext
  cannot tell a taken name from a free one.
- The first read of the wrapping key generates it with no lock held, so signing does not
  wait for it.
- A ciphertext is accepted once: the plugin stores the SHA-256 of each one it accepts and
  refuses it from then on, also after the key is deleted. The recipe now lists every file
  to destroy.
- New dependency, vendored: `github.com/tink-crypto/tink-go/v2` v2.6.0, of which only
  `kwp/subtle` (one file, standard library only) is compiled in.
- The live job imports the published web3.js test key, sends from its address on Anvil,
  and checks that the key is in no log, raft file or snapshot.

**Added: export (a new binary):**
- Each key has `exportable`, false by default. It is set through `keys/<name>/config` or
  given at creation, shown by `GET keys/<name>` and in the config response, and cannot be
  turned off: a request to do so is refused with a 400.
- `GET export/<name>/<version>` returns that version's private key as `0x` hex with its
  address. Refused while `exportable` is false and for a retired version. It is the only
  path that returns a private key.
- `POST keys/<name>` now accepts `exportable`; any other field is still refused.
- The version in the export path has one spelling: `1` is accepted, `01` is refused, so
  a policy or an alert on the exact path covers that version.
- The stored record gains one field. Keys stored by the previous build read as not
  exportable; no migration is needed.
- Going back to the previous build: it does not know the field and drops it on any write
  to a key (rotate, config), so that key reads `exportable: false` afterwards even if it
  was exported.
- The recommended key ceremony policy now denies the `exportable` parameter on create and
  config; turning export on has its own policy. The live job checks the policy.
- The live job exports a key, sends a transaction on Anvil signed locally with it, and
  checks the policies, the audit entries, and that no exported key is in any log.

**Added: rules on what a key may sign (a new binary; signing a digest is now off by default):**
- `POST keys/<name>/sign-tx` takes `{transaction, version}`: the unsigned EIP-1559
  transaction as `0x` hex, as viem's `serializeTransaction` gives it. It answers
  `{r, s, y_parity, version, address}`.
- Rules in the key's config: `chain_ids`, `allowed_to`, `allowed_selectors` (per
  destination), `max_value_wei`, `max_fee_per_gas_wei`, `max_gas`. A rule that is not set
  refuses: a key signs nothing through `sign-tx` until every rule is set.
- Every destination needs its own selector entry, and any call is the explicit entry
  `["*"]`. A config request that would leave a destination without an entry is refused,
  so changing one destination's list cannot lift the limit on another.
- An address given twice in `allowed_selectors`, in two letter cases, is refused, so
  `["*"]` under one spelling cannot widen the list under the other.
- `chain_ids` takes exactly one chain id: a key signs for one chain, so a destination
  allowed on one chain is not allowed on another.
- A transaction over 128 KB is refused.
- The recommended policy for turning export on now allows the `exportable` parameter
  only, so that token cannot change the signing rules.
- A refusal is a 400 that names the rule. Also refused: a contract deploy, an access
  list, a signed transaction, and every type but EIP-1559 (type 2).
- The decoder is strict: trailing bytes, a leading zero in a number and any other
  non-canonical encoding are refused.
- **`POST keys/<name>/sign` is now refused unless `allow_raw_digest` is set in the key's
  config.** It is false by default, also for keys stored by an earlier build: after
  installing this build, such a key signs digests again only once `allow_raw_digest` is
  set, or the caller moves to `sign-tx`.
- `GET keys/<name>/config` returns every setting, the rules included. The config answer
  has every setting too. `GET keys/<name>` does not show the rules.
- The stored record gains the rules and `allow_raw_digest`. No migration is needed. An
  earlier build drops them on any write to a key, as it does `exportable`.
- No new dependency: the decoder is the plugin's own code.
- The live job sends transactions on Anvil signed through `sign-tx`, checks each refusal
  and the sign-tx policy, and checks 200 random allowed transactions built with viem
  against viem's own hash.

**Added (no change to the plugin's behaviour or binary):**
- CI on every pull request: unit tests, vulnerability scan, a build-twice hash comparison
  (`make repro`), and a live job that runs the built binary in OpenBao 2.7.4 and signs
  transactions for Anvil (`make live`, `test/live/`).
- A weekly vulnerability scan and a release workflow that attaches the binary and its
  sha256 to a tag.
- `make up` / `make down`: the live stack left running, with its tokens written to a local
  file, to try the plugin by hand. `make audit`: staticcheck and gosec, also a CI job.
- A test used a deprecated curve call (`S256()`); it now uses `Params()`. Tests only.
- Tests assert the exact fields of every response and that the stored private key appears
  in none of them; the live checks assert the reason for each refusal, and run the
  upgrade steps of `UPGRADING.md` with a plugin restart after each.
- The release workflow refuses a tag that is not on `master` and runs the vulnerability
  scan, the static analysis and the live job before it publishes.
- `.dockerignore`, so the build does not depend on local files; `UPGRADING.md`.

## 1.0.0 (unreleased)

Hardened fork of `pelipas/vault-plugin-secp256k1` (commit `777c140`), maintained by
deltaDAO. Not backwards compatible with the upstream plugin.

**Changed (Apache-2.0 §4(b) notice of modifications):**
- New API: `keys` (LIST, POST to generate), `keys/<address>` (GET, DELETE),
  `keys/<address>/sign` (POST `{digest}`). Signing is an `update` operation in policies.
- Ported from the HashiCorp Vault SDK to the OpenBao SDK (`openbao/sdk/v2`, `openbao/api/v2`).
- Signing uses `github.com/decred/dcrd/dcrec/secp256k1/v4` (RFC 6979, low-S) instead of
  go-ethereum. The response format is r || s || v with v the recovery id (0/1).
- Addresses must be lower-case and 0x-prefixed; digests must be exactly 32 bytes; requests
  with unexpected fields are refused.
- Nothing about keys, inputs or payloads is logged.

**Removed:**
- Key import (`privateKey` on create): keys are only generated inside OpenBao.
- Key export (`export/accounts/<address>`) and the RSA/PGP export helper.
- The transaction-building `sign` endpoint (legacy/EIP-155 transactions).
- Bitcoin and TRON address types, and with them go-ethereum, btcd and the OKX wallet SDK.

**Security:**
- `github.com/go-jose/go-jose/v4` v4.1.4 → v4.1.6 (CVE-2026-116587). Compiled in via the
  `openbao/api/v2` client; not on the key-handling or signing path.
- `golang.org/x/net` v0.60.0 → v0.62.0 (CVE-2026-78661). The affected package is not
  vendored, so the binary was not exposed; bumped to keep dependency scanners clean.
- `golang.org/x/net` v0.62.0 → v0.64.0 (CVE-2026-97044 / GO-2026-7051, IDNA processing;
  CVE-2026-97047 / GO-2026-7052, `httputil` trailers). Trivy rates both HIGH for the binary.
  x/net v0.64.0 raises `golang.org/x/crypto` to v0.60.0 (past GO-2026-5932, the unmaintained
  `openpgp` package, which is not vendored), `golang.org/x/sys` to v0.50.0 and
  `golang.org/x/text` to v0.44.0.

**Fixed (upstream issues):**
- An import with a malformed key logged the raw key input.
- A key-generation error was ignored.
