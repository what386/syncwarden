# Configuration reference

[Documentation](../README.md#documentation) · [Usage guide](usage.md)

Use **Endpoints** to configure vaults and **Settings** to set the sync schedule
and backup retention. Use **Change password** in the profile menu to update
the Syncwarden admin password.

## Endpoints

Each vault needs its server URL, personal API client ID and secret, and vault
master password. Double-click an endpoint name to rename it or choose
**Add endpoint** to connect another vault. **Test connection** checks the
values currently in the form. Choose **Save endpoints** to apply them.

Find your personal API key in the vault under **Settings → Security → Keys → View API key**.
[Bitwarden instructions](https://bitwarden.com/help/personal-api-key/)

For a server using a private CA, choose **+** next to **Custom CA certificate**
and upload the issuing CA in PEM or DER format. Save the endpoint with that
certificate selected. Manage uploads in **Settings → CA certificates**. Choose
**Use system certificates** to use the system trust store for an endpoint.

## Synchronization and backups

| Setting | What it controls |
| --- | --- |
| **Automatic synchronization** | Checks vaults and captures scheduled backups. Paused on first setup. |
| **Check interval** | Time between watcher checks. Defaults to `60s`. Use values such as `30s` or `5m`. |
| **Propagate item edits** and **Propagate deletions** | Optional changes to linked copies. Both are off by default. [Sync behavior](usage.md#propagate-edits-and-deletions) |
| **Backup encryption password** | Password for new archives. Older archives keep the password used to create them. |
| **Retention policy** | How many daily, weekly, and monthly snapshots to keep. Set all counts to zero to disable backups. [Retention and recovery](backups.md) |
| **Advanced settings** | CLI timeout, login attempts, retry delay, and the per-type item limit for a run. |

Choose **Save settings** to apply changes.

## Docker Compose

Compose publishes port 8787 on the Docker host. Edit the `ports` entry to change
the host port or bind to a specific interface. Restrict access before creating
the admin account. For HTTPS access through a reverse proxy, preserve the public
`Host` header and send `X-Forwarded-Proto: https`.

| Host directory | Container directory | Contents |
| --- | --- | --- |
| `./config` | `/config` | Settings, admin password hash, and uploaded certificates |
| `./state` | `/data/state` | Sync and backup records, CLI profiles, and working files |
| `./backups` | `/data/backups` | Completed encrypted archives |

Create the host directories with write access for UID and GID 1000 before
starting the release image. To keep archives on a separate disk, replace
`./backups` in the Compose file with a path such as `/mnt/backups/syncwarden`.
If you used the earlier named-volume Compose file, copy its data into these
directories before switching.

Increase `stop_grace_period` if syncs or backups need more than five minutes to
finish during shutdown.

## Settings file

The Web UI and CLI share `config/settings.json`. Use
`syncwarden --config /path/to/settings.json` before any command to select another
file. Relative paths in the file are resolved from its directory. Restart
Syncwarden after editing the file outside the Web UI.

The file has an `endpoints` array and `sync` and `backup` objects. Each
endpoint uses `name`, `server`, `client_id`, `client_secret`, and `password`,
with optional `ca_cert` and `cli` paths. Credentials can be strings or
references such as `{"file":"secrets/vault-password"}` and
`{"env":"BW_PASS_SOURCE"}`. Mount referenced files in the container or define
the referenced environment variable for the service. Leave an existing
credential input blank in the Web UI to keep the saved value or reference.

Set `sync.state_dir` or `backup.directory` to select different storage paths.
A local binary with `config/settings.json` uses sibling `state/` and `backups/`
directories. With a settings file outside a directory named `config`, the
defaults are beside that file. The local Web UI listens on `127.0.0.1:8787`
unless you set `SYNCWARDEN_WEB_LISTEN`.
