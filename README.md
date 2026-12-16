# Syncwarden

Sync personal Bitwarden and Vaultwarden vaults, including attachments and passkeys.
Use the web interface to preview changes, sync vaults, and manage encrypted backups.

## Installation

### Docker Compose

Run these commands in the directory where you want to store Syncwarden’s data.

```sh
curl -fsSLO https://raw.githubusercontent.com/what386/syncwarden/main/docker-compose.yaml
sudo install -d -m 0700 -o 1000 -g 1000 config state backups
docker compose up -d
```

Docker pulls the latest stable image. Open [http://localhost:8787](http://localhost:8787)
on the Docker host or use the host's address from a trusted network. Limit
access to port 8787 before creating the admin account.
For remote access and storage paths, see the [configuration reference](docs/config.md#docker-compose).

To update, run `docker compose pull` followed by `docker compose up -d`.

### Run locally

Install Go 1.26 or later and put the Bitwarden CLI (`bw`) on your PATH.

```sh
go build -o bin/syncwarden ./cmd/syncwarden
./bin/syncwarden web
```

Open [http://localhost:8787](http://localhost:8787).

## First setup

1. Choose a password for the `admin` account.
2. In **Endpoints**, add at least two vaults. Enter each server URL, personal
   API client ID and secret, and vault master password. Find the API key in the
   web vault under **Settings → Security → Keys → View API key**.
3. Use **Test connection** for each vault, then choose **Save endpoints**.
4. In **Settings**, set a backup encryption password or set all three
   retention counts to zero to disable backups.
5. On **Overview**, choose **Preview changes** and review the plan. Choose
   **Sync now** to apply it, or **Enable watcher** for automatic sync and
   scheduled backups.

## Documentation

- [Usage guide](docs/usage.md) for sync behavior, conflicts, and CLI commands
- [Configuration reference](docs/config.md) for endpoints, certificates, and deployment settings
- [Backups and recovery](docs/backups.md) for retention, downloads, and restores
- [Development and testing](docs/development.md)
