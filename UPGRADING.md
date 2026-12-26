# Upgrading OpenBao with this plugin mounted

The plugin is a separate binary that OpenBao starts and talks to. It is built against one
version of the OpenBao SDK and registered by its sha256. An OpenBao upgrade can change how
the server talks to plugins, so check the plugin against the new version before production.

## On every OpenBao upgrade

1. In `test/live/run.sh`, set `BAO_IMAGE` to the new OpenBao image, pinned by digest.
2. Run `make build`, then `make live`. If it passes, the current binary works on the new
   server and nothing has to be rebuilt.
3. If it fails, or the release notes mention a plugin or SDK change: raise
   `github.com/openbao/openbao/sdk/v2` and `api/v2` in `go.mod`, run `make deps`, read the
   `vendor/` diff, then run `make test`, `make vuln`, `make repro` and `make live`.
4. A rebuilt binary has a new sha256. Tag a release, then install it **under a new file
   name**, so the running binary is never replaced in place:

   ```sh
   # a. On every node: copy the new binary next to the old one. Do not overwrite the old file.
   cp secp256k1 /openbao/plugins/secp256k1-v1.1.0
   # b. Only when it is on every node: point the plugin at the new file name and hash.
   bao plugin register -sha256="$(cat secp256k1.sha256)" -command=secp256k1-v1.1.0 secret secp256k1
   # c. Switch the running plugin to it.
   bao plugin reload -plugin=secp256k1
   # d. Sign once with an existing key. Then, and only then, remove the old file on every node.
   ```

   Why the order matters: OpenBao checks the file against the registered hash each time it
   starts the plugin process. Overwriting `secp256k1` first means a plugin restart before the
   register step is refused with "checksums did not match", and signing stops. With a new file
   name there is no such gap, and the way back is to register the old name and hash again.
   Registering before the file is on every node breaks the nodes that lack it.

   Going back to an earlier build has one side effect: that build does not know the
   fields added since (`exportable`, `allow_raw_digest`, the sign-tx rules) and drops them
   on any write to a key (a rotate or a config change). A key that lost its rules signs
   nothing through `sign-tx` until they are set again. And while an earlier build is
   registered, `sign-tx` does not exist (404), and any token with the `sign` path gets any
   digest signed, whatever `allow_raw_digest` says: that build does not know the switch.
   Before going back, take the `sign` path away from every token that should not have it. Such a key reads `exportable: false` afterwards, even if it was exported. While
   an older build is registered, do not write to an exportable key; if one was written,
   set `exportable` again after returning to this build.

5. Upgrade a non-production OpenBao first and sign one transaction with an existing key
   before upgrading production. Take a raft snapshot before each upgrade.

## What must hold after an upgrade

- A key made before the upgrade still signs, and its address is unchanged. One exception,
  on purpose: a key stored by a build from before `sign-tx` refuses `sign` after this
  build is installed, until `allow_raw_digest` is set in its config or its rules are set
  and the caller uses `sign-tx`. Do one of the two in the same maintenance window.
- A binary whose sha256 differs from the registered one is still refused.
- A sign-only token is still refused on every path except its own key.

`make live` checks the last two, and runs step 4 with a plugin restart after each part. The
first needs a server that held a key before the upgrade.
