# Backups and recovery

[Documentation](../README.md#documentation) · [Configuration reference](config.md)

## Create and download backups

Set a password under **Settings → Encrypted backups**. Keep it somewhere you
can access if your vaults are unavailable. Each encrypted `.swb` archive
contains one vault's personal items, folders, passkeys, and attachment files.
Changing the password applies to new archives. Keep the original password for
any older archive you still need.

Choose **Back up now** on **Backups** to capture all configured vaults. The page
shows backup health, storage, and retained archives. Use **Download** on an
archive to save it separately. An encrypted archive and its password are
enough to recover its contents.

## Set the schedule and retention

The watcher captures backups on the first successful check after a new
scheduled period, even when the vaults have no changes. The most frequent
enabled tier determines the schedule.

| Enabled retention | Capture schedule |
| --- | --- |
| Daily, with or without weekly or monthly | Daily |
| Weekly, with daily disabled | Weekly |
| Monthly only | Monthly |
| All counts set to zero | Backups disabled |

The default retention is seven daily, four weekly, and one monthly snapshot per
vault. A single archive can satisfy several tiers. **Max age (days)** limits
retention for its own tier. The latest snapshot per vault is kept even if the
age limit has passed. Calendar periods use UTC, with weeks starting Monday.
Syncwarden resumes from the current period when it restarts.

A manual sync also captures a backup if one is due. CLI dry runs follow the
backup schedule. The Web UI's **Preview changes** leaves archives untouched.

## Restore to a vault

1. Open **Backups** and choose **Restore** on the archive you want.
2. Choose a configured destination vault and select **Preview**.
3. Review the item counts and any entries flagged for review, then choose
   **Restore** to add the missing items.

Syncwarden leaves existing items intact and skips possible duplicates for
review. If the destination changes before confirmation, preview again. Check
**History** for the outcome. If a restore stops partway through, review what
was added before retrying. Later syncs may copy restored items to other vaults.

## Recover to local files

Replace the example archive path and choose a new JSON file and attachment
directory. The recovered files contain decrypted vault data.

```sh
syncwarden decrypt-backup backups/archive.swb \
  --output recovered.json --attachments-dir recovered-files
```

If the original settings are unavailable, create a private JSON file containing
`{"backup":{"password":"your-backup-password"}}`. Pass its path as
`syncwarden --config /path/to/recovery.json decrypt-backup …`. The attachment
directory contains a `manifest.json` that matches recovered files to items.
Keep the JSON output outside the attachment directory.
