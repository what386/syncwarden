# Usage guide

[Documentation](../README.md#documentation) · [Configuration reference](config.md)

## Preview and sync

Choose **Preview changes** on **Overview** to see the current plan, including
which vault receives each item or attachment. The preview leaves vaults and
archives untouched. Choose **Sync now** to apply changes. Open **History** for
sync results, watcher checks, backup runs, and errors.

Each connected vault receives missing personal items, folders, and attachments
from the others. By default, Syncwarden adds changed items as separate copies and
preserves existing copies. Supported items include logins, secure notes, cards,
identities, and SSH keys. Syncwarden copies active personal items and keeps
organization items, Trash, and account settings outside sync.

Logins keep their passkeys. Different passkeys can produce separate copies.
Attachments with the same filename can coexist when their contents differ.
Check that the destination vault supports attachment uploads before syncing files.
[Bitwarden CLI attachment documentation](https://bitwarden.com/help/cli/#create-attachment)

## Sync automatically

Choose **Enable watcher** on **Overview**, or turn on **Automatic
synchronization** in **Settings → Synchronization**. Syncwarden checks at the
configured interval, syncs changed vaults, and captures backups when due.
Use **Pause watcher** to pause scheduled work. You can still preview or sync
manually.

## Propagate edits and deletions

Both options are off by default. Run a sync after enabling either option to
establish links between matching items.

- **Propagate item edits** updates linked copies in place across vaults. It
  links exact, unique matches and copies created by Syncwarden. Edits can
  include field changes, renames, and folder moves.
- **Propagate deletions** moves unchanged linked copies to Trash after an
  endpoint confirms the original is in Trash. Syncwarden verifies a fresh
  encrypted backup before moving any copies. A missing item alone leaves the
  other copies intact. Each vault manages its own Trash cleanup and restores.

Choose **Resolve conflicts** on **Overview** when linked copies diverge.
Review the versions, then choose **Keep selected version** for an edit conflict
you can resolve in the Web UI. Refresh the preview if an item changes before you
confirm. Resolve deletion conflicts, differing passkeys, and differing item
types directly in the vaults.

## Use the CLI

The CLI shares the Web UI's settings. Pause automatic sync before running a
separate CLI sync against the same state directory.

Use `syncwarden --version` to print the running version and short Git commit.
The same build information appears at the bottom of **Settings**.

| Command | What it does |
| --- | --- |
| `syncwarden doctor` | Checks vault credentials, TLS, CLI access, and item compatibility |
| `syncwarden sync --dry-run` | Lists planned vault changes and handles due backups |
| `syncwarden sync` | Runs one sync immediately |
| `syncwarden run` | Runs the watcher without the Web UI |
| `syncwarden run --dry-run` | Runs the watcher in preview mode and handles due backups |

Add `--json` to `doctor`, `sync`, or `run` for structured output. In Docker,
run commands against the service's mounted settings.

```sh
docker compose exec syncwarden syncwarden doctor
docker compose logs -f syncwarden
```

## Check a failing sync

- Use **Test connection** in **Endpoints** to check credentials and certificates
  before saving changes.
- Choose **Run diagnostics** from the **Overview** actions menu to check all
  configured vaults. Review the failing run in **History**.
- After a partial run, inspect the items already added and preview again.
  Syncwarden checks current vault contents on the next run.
