# Security

Report vulnerabilities privately through the repository's security advisories ("Report a vulnerability"). Do not open public issues.

## Security model

- Keys are generated inside OpenBao (`POST keys/<name>`) and stored in the plugin's storage,
  which OpenBao encrypts with its barrier key (AES-256-GCM) and seal-wraps where the seal
  supports it. One stored record holds every version of a name.
- A private key is returned by one path only, `export`, and only for a key whose
  `exportable` flag is on (see below). A key that is deleted can only come
  back from a raft snapshot taken before the delete or, for a key that was imported or
  exported, from whoever still holds it outside OpenBao and may import. Deleting or
  retiring such a key in OpenBao does not stop it signing outside OpenBao: move the funds
  and the on-chain roles to a new key first.
- A key can be imported once, as version 1 of a new name (`POST keys/<name>/import`). It
  must be wrapped to the mount's wrapping key (RSA-4096 OAEP with SHA-256, then AES-KWP),
  so it is never in a request in clear; a plain key is refused. An imported key is marked
  `imported: true` for good, because it has existed outside OpenBao and this plugin cannot
  vouch for where it has been. Prefer a key made inside OpenBao.
- The wrapping key's private half is stored like the keys are and is never returned. It is
  made on first use and is not rotated.
- **An import ciphertext works once.** The plugin stores the SHA-256 of each ciphertext it
  accepts and refuses that ciphertext from then on, under any name, also after the key is
  deleted. So a leftover ciphertext file cannot bring back a deleted or retired key. Two
  limits: the key itself, wrapped again, is a new ciphertext and is accepted; and a raft
  snapshot restore brings back the older list, so a ciphertext accepted after that
  snapshot would work again. Destroy the ciphertext and the key file once the import is
  checked, and keep `import` away from every token that does not need it.
- A caller who may only import and has no valid ciphertext gets the same refusal for a
  name that exists and one that does not. A caller with a valid ciphertext that has not been used is told when
  the name is taken.
- **Export.** `exportable` is false by default. It is turned on through `config`, or when
  the key is made, and this API never turns it off, so a key that reads `exportable: true`
  may exist outside OpenBao from then on. `GET export/<name>/<version>` returns the
  private key of a live version; a retired one is refused. A version has one spelling in
  that path: `1` is accepted, `01` is refused. This follows the built-in Transit engine,
  with one difference: a request to turn the flag off is refused, where Transit ignores
  it silently.
- **`exportable: false` does not prove that a key never left OpenBao.** Two things outside
  this API clear the flag after an export: restoring a raft snapshot taken before the flag
  was turned on, and going back to a build from before export existed and then writing to
  the key (a rotate or a config change), because that build drops the field. The audit
  log is the record of what was exported, not the flag.
- **The protection against export is the policy, not the plugin.** Two requests turn
  export on: `config` with `exportable`, and a create (`POST keys/<name>`) with
  `exportable`. Whoever may send either, and also holds `export`, can take the key,
  including a key made long before. No running service gets any of these paths, and the
  key ceremony policy below denies the `exportable` parameter on both. Each call is in
  the audit log by its path and the caller's policies. Alert on any request to `export/`,
  on any `config` request, and on any create request whose data has `exportable`.
- **The exported key is in the audit log only as an HMAC, on two conditions:** no audit
  device is set to `log_raw`, and `private_key` is not in the mount's
  `audit_non_hmac_response_keys`. A raw audit device writes the exported key in clear.
  Check both before granting `export` (`bao audit list -detailed` and
  `bao read sys/mounts/secp/tune`).
- A key has numbered versions. `rotate` adds a version; it does not change the old ones.
  **A new version is a new address.** Fund it and grant it its on-chain roles before the
  service switches to it. Then move the funds off the old address, and only then raise
  `min_version`.
- **Signing must name a version.** A request with no version is refused. A default of
  "latest" would, after a rotation, sign with a key the caller did not expect while the
  caller still used the old address. The caller should also check that the `address` in
  the response is the one it expects.
- `min_version` only goes up. A version below it is refused by this API from then on,
  unless a raft snapshot taken before the change is restored. A restore brings back
  whatever the snapshot held: the old `min_version`, the old `deletion_allowed`, the old
  `exportable`, the old signing rules, the old `allow_raw_digest`, and any key deleted
  since. A destination removed since then is signed for again, and so is a bare digest if
  `allow_raw_digest` was on then. So guard snapshots as you guard the keys. After a
  restore, set `min_version`, the rules and `allow_raw_digest` again, and set
  `exportable` again on every key the audit log shows was exported.
  Its key stays in the stored record until the whole key is deleted.
- A key cannot be deleted until `deletion_allowed` is set through `keys/<name>/config`.
  Keep `config` and `delete` away from the signing service.
- **A key signs only what its rules allow.** `sign-tx` takes the unsigned EIP-1559
  transaction, decodes it strictly, and refuses it unless the chain, the destination, the
  selector, the value, the fee per gas and the gas limit all pass the key's rules. A rule
  that is not set refuses, so a new key signs nothing until every rule is set on purpose.
  A key signs for one chain: the destinations and caps are checked for that chain only,
  because the same address can be a different contract on another chain. An address
  that must act on two chains is two keys, each with its own rules.
  Every destination has its own selector entry: a config request that would leave one
  without an entry is refused, and "any call" has to be written out as `["*"]`. Contract
  deploys, access lists, already signed transactions, transactions over 128 KB and every
  other transaction type are refused. A stolen signing token can therefore only send
  transactions to the listed contracts, within the caps.
- **What the rules do not limit.**
  - The caps are per transaction, and the plugin does not count transactions. The most a
    stolen token can spend is (`max_gas` × `max_fee_per_gas_wei` + `max_value_wei`) for
    each transaction it gets signed. On a rollup that charges an L1 data fee outside the
    gas limit, that fee is on top and outside the caps.
  - An OpenBao rate-limit quota on the `sign-tx` path slows this down but does not limit
    a token: it is a rate, not a total, and it is counted per source address, so every
    token from one address shares it and the same token from another address gets a
    fresh allowance. Bind the signing token to the service's address
    (`token_bound_cidrs`) so that a stolen token cannot be used from elsewhere, give it a
    short TTL, keep the caps tight, and keep only working funds on the address.
  - The rules do not look inside the call data beyond the selector, so the listed
    contracts must be safe to call with any arguments from this key. With `["*"]` for a
    destination, any call to it is signed.
- The rules are changed through `config` only. The signing service does not get that
  path, so a stolen signing token cannot loosen the rules. It can work them out, though:
  a refusal names the rule that failed, so by trying transactions a caller learns each
  list and cap. The named refusals stay because the service needs them.
- In the audit log a refusal is a `sign-tx` entry with `error` set; the reason is there
  only as an HMAC, as the transaction is. Alert on any such entry, because a working
  service is never refused, and have the calling service report the reason it was given.
  To have the log show what was signed, tune the mount with
  `audit_non_hmac_request_keys=transaction`: a transaction is not secret.
- **A bare digest is signed only when the key allows it.** `sign` signs any 32-byte digest,
  which no rule can check, so it is refused for every key until `allow_raw_digest` is set
  in its config. Leave it off for a key that holds funds. Where it is on, authorisation of
  what is signed is the caller's job: give the `sign` path only to a service that computes
  the digest itself after its own check, never to end users.
- Residual risk: while OpenBao is unsealed, the key is in its process memory during
  signing. An attacker with root on the OpenBao host can read it. An HSM removes this risk;
  this plugin does not.

## Recommended policies

Signing service (the relayer), one key:

```hcl
path "secp/keys/<name>/sign-tx" { capabilities = ["update"] }
path "secp/keys/<name>"         { capabilities = ["read"] }
```

This token can sign transactions that the key's rules allow and read its addresses. It
cannot create, rotate, configure, delete, list or export keys, read or change the rules,
or sign a bare digest, and it cannot use another key. Do not use a `*` in
the signing service's paths: `secp/keys/*` would also match `rotate`, `config`,
`import` and `sign`, and `config` can turn export on and loosen the rules.

Key ceremony (administrators, short-lived token), per key:

```hcl
path "secp/keys" { capabilities = ["list"] }
path "secp/keys/<name>" {
  capabilities      = ["create", "read"]
  denied_parameters = { "exportable" = [] }
}
path "secp/keys/<name>/rotate" { capabilities = ["update"] }
path "secp/keys/<name>/config" {
  capabilities      = ["read", "update"]
  denied_parameters = { "exportable" = [] }
}
```

`denied_parameters` makes OpenBao refuse (403) any create or config request that carries
`exportable`, whatever its value. So this token can make a key, set its rules and change
its other settings, and it cannot make any key exportable. Whoever holds `config` sets
what the key may sign: it is as sensitive as the key.

Add `delete` on `secp/keys/<name>` only for the session that retires a key.

Importing a key (a separate, short-lived token, for the one session that needs it):

```hcl
path "secp/wrapping_key"       { capabilities = ["read"] }
path "secp/keys/<name>/import" { capabilities = ["update"] }
```

The signing service never gets either line.

Turning export on (a separate, short-lived token, for the rare session that needs it):

```hcl
path "secp/keys/<name>/config" {
  capabilities       = ["update"]
  allowed_parameters = { "exportable" = [] }
}
```

`allowed_parameters` lets this token send `exportable` and nothing else, so it cannot
change the signing rules or turn bare-digest signing on.

Exporting a key (another separate, short-lived token), one line per version:

```hcl
path "secp/export/<name>/<version>" { capabilities = ["read"] }
```

Name the version. `secp/export/<name>/*` would also cover every version made later by a
rotation. Keep the two policies on different tokens, so that taking a key needs both.
The first must be on a token of its own: on a token that also has the key ceremony
policy, that policy's `denied_parameters` still applies and the request is refused.
