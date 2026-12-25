# Security

Report vulnerabilities privately through the repository's security advisories ("Report a vulnerability"). Do not open public issues.

## Security model

- Keys are generated inside OpenBao (`POST keys/<name>`) and stored in the plugin's storage,
  which OpenBao encrypts with its barrier key (AES-256-GCM) and seal-wraps where the seal
  supports it. One stored record holds every version of a name.
- A private key is returned by one path only, `export`, and only for a key whose
  `exportable` flag is on (see below). A key that is deleted can only come
  back from a raft snapshot taken before the delete or, for an imported key, from whoever
  still holds the key outside OpenBao and may import.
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
  the key is made, and it can never be turned off, so a key that reads `exportable: true`
  may exist outside OpenBao from then on. `GET export/<name>/<version>` returns the
  private key of a live version; a retired one is refused. This follows the built-in
  Transit engine, with one difference: a request to turn the flag off is refused, where
  Transit ignores it silently.
- **The protection against export is the policy, not the plugin.** Whoever holds `config`
  on a key can turn export on, and whoever also holds `export` can then take the key,
  including a key made long before. No running service gets either path. Each call is in
  the audit log by its path and the caller's policies; the exported key is there only as
  an HMAC. Alert on any request to `export/` and on any `config` request.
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
  whatever the snapshot held: the old `min_version`, the old `deletion_allowed`, and any
  key deleted since. So guard snapshots as you guard the keys, and after a restore set
  `min_version` again.
  Its key stays in the stored record until the whole key is deleted.
- A key cannot be deleted until `deletion_allowed` is set through `keys/<name>/config`.
  Keep `config` and `delete` away from the signing service.
- The plugin signs any 32-byte digest it is given. **Authorisation of *what* is signed is
  the caller's job:** give the `sign` path only to a service that computes the digest itself
  after its own policy check (e.g. the nautilus-mcp signer), never to end users.
- Residual risk: while OpenBao is unsealed, the key is in its process memory during
  signing. An attacker with root on the OpenBao host can read it. An HSM removes this risk;
  this plugin does not.

## Recommended policies

Signing service (the relayer), one key:

```hcl
path "secp/keys/<name>/sign" { capabilities = ["update"] }
path "secp/keys/<name>"      { capabilities = ["read"] }
```

This token can sign with that key and read its addresses. It cannot create, rotate,
configure, delete, list or export keys, and it cannot use another key. Do not use a `*` in
the signing service's paths: `secp/keys/*` would also match `rotate`, `config` and
`import`, and `config` is what turns export on.

Key ceremony (administrators, short-lived token), per key:

```hcl
path "secp/keys"               { capabilities = ["list"] }
path "secp/keys/<name>"        { capabilities = ["create", "read"] }
path "secp/keys/<name>/rotate" { capabilities = ["update"] }
path "secp/keys/<name>/config" { capabilities = ["update"] }
```

Add `delete` on `secp/keys/<name>` only for the session that retires a key.

Importing a key (a separate, short-lived token, for the one session that needs it):

```hcl
path "secp/wrapping_key"       { capabilities = ["read"] }
path "secp/keys/<name>/import" { capabilities = ["update"] }
```

The signing service never gets either line.

Exporting a key (a separate, short-lived token, for the one session that needs it):

```hcl
path "secp/export/<name>/*" { capabilities = ["read"] }
```

Turning `exportable` on needs `update` on `secp/keys/<name>/config`, which the key
ceremony policy above has. Keep the two on different tokens where you can, so that taking
a key needs both.
