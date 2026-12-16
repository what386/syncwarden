FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG TARGETOS
ARG TARGETARCH
ARG REVISION
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -w -X syncwarden/internal/version.revision=$REVISION" \
    -o /syncwarden ./cmd/syncwarden

FROM node:26-bookworm-slim
ARG BW_CLI_VERSION=2026.11.2
ARG APP_UID=1000
ARG APP_GID=1000
ENV SYNCWARDEN_DEFAULT_STATE_DIR=/data/state \
    SYNCWARDEN_DEFAULT_BACKUP_DIR=/data/backups \
    SYNCWARDEN_WEB_LISTEN=:8787
RUN npm install --global @bitwarden/cli@${BW_CLI_VERSION} \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupmod --new-name syncwarden node \
    && usermod --login syncwarden --home /home/syncwarden --move-home node \
    && groupmod --gid ${APP_GID} syncwarden \
    && usermod --uid ${APP_UID} --gid syncwarden syncwarden \
    && install -d -m 0700 -o syncwarden -g syncwarden \
        /config "$SYNCWARDEN_DEFAULT_STATE_DIR" "$SYNCWARDEN_DEFAULT_BACKUP_DIR"
COPY --from=builder /syncwarden /usr/local/bin/syncwarden
WORKDIR /
USER syncwarden
ENTRYPOINT ["syncwarden"]
CMD ["web"]
