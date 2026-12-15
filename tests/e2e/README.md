# Disposable Vaultwarden tests

These opt-in tests build the Go executable, launch two or three independent
`vaultwarden/server:1.35.4` containers, register synthetic accounts, and run the real
Bitwarden CLI. They take their structure from `../upstream-rs/tests/framework`:
isolated state, bounded commands and readiness checks, real mutations followed by
persisted readbacks, and cleanup on failures.

Prerequisites: Go 1.26+, a running Docker or Podman engine, and `bw` on PATH
(CI and the application image pin `@bitwarden/cli@2025.12.0`). Pull the image first
if your connection is slow:

```sh
docker pull vaultwarden/server:1.35.4
go test -tags=e2e ./tests/e2e -v -count=1 -timeout=25m
# Select Podman explicitly:
SYNCWARDEN_TEST_ENGINE=podman go test -tags=e2e ./tests/e2e -v -count=1 -timeout=25m
```

The environment variable selects an executable, not a vault endpoint. Tests never
load your settings.json or accept production vault URLs. Containers publish random
ports on 127.0.0.1, use unique names and labels, and have no host mounts. Account
keys, CLI profiles, config, backups, binary, and plaintext recovery outputs are
generated under a private temporary directory. Cleanup removes only the owned
containers and their anonymous volumes. Container logs are printed on failures.
Each Vaultwarden endpoint has a loopback HTTPS proxy and a fixture CA trusted
by the Go client and Bitwarden CLI for the test.
Interrupted or forcibly killed test processes may leave containers named
`syncwarden-e2e-*`; inspect and remove those specific containers manually.

The scenarios verify dry runs, all five supported item types, persisted SSH keys
and passkeys, same-name binary attachments, repeat-run deduplication, additive
sync, revision checks, and watcher shutdown. They also exercise the safeguards
around live writes:

- Restore uses the same preview and confirmation service as the Web UI. It
  rejects a truncated archive and a stale preview, preserves a newer item, and
  verifies restored fields, passkeys, and attachment bytes against the original.
- Edit propagation preserves competing versions, rejects a stale conflict
  selection, and applies a fresh selection in place.
- Deletion propagation runs across three separate servers. It checks that preview
  and backup failure leave the vaults untouched, that missing and edited items are
  preserved, that every moved copy appears in Trash under its original ID, and
  that the fresh encrypted backup contains the login and its recovery attachment.
  It also verifies that emptying the source Trash leaves the other Trash copies intact.

Fixture-side `edit` and `delete --permanent` commands operate on generated
account profiles.

Normal `go test ./...` never starts containers. CI runs the disposable-vault suite
as a separate job. Failure to find a working runtime is an error when this suite
is explicitly enabled, so a missing prerequisite cannot silently count as a pass.

Provisioning follows Bitwarden's PBKDF2 master-key/password hash, HKDF expansion,
and type-2 AES-CBC/HMAC encrypted user-key format. RSA and passkey material are
generated at runtime. No real credentials or large fixture binaries are committed.
The fixture uses Vaultwarden's [identity registration route](https://github.com/dani-garcia/vaultwarden/blob/1.35.4/src/api/identity.rs)
and [account API-key route](https://github.com/dani-garcia/vaultwarden/blob/1.35.4/src/api/core/accounts.rs).

CI runs all combinations of CLI `2025.12.0` / `2026.1.0` and Vaultwarden `1.34.3` /
`1.35.4`. Select another container image locally with, for example,
`SYNCWARDEN_TEST_IMAGE=vaultwarden/server:1.34.3`. This changes only the image used
for newly created owned containers; external vault URLs remain unsupported.
