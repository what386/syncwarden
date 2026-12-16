# Show available recipes.
default:
    @just --list

build:
    go build -o bin/syncwarden ./cmd/syncwarden

run *args: build
    ./bin/syncwarden {{args}} 

start: build
    ./bin/syncwarden web

fmt:
    gofmt -w cmd internal fuzz tests/e2e

fmt-check:
    #!/usr/bin/env sh
    set -eu
    unformatted=$(gofmt -l cmd internal fuzz tests/e2e)
    if [ -n "$unformatted" ]; then
        printf 'Run just fmt to format:\n%s\n' "$unformatted"
        exit 1
    fi

# Run the default tests without starting containers.
test:
    go test ./...

# Run the default tests with race detection.
test-race:
    go test -race ./...

# Fuzz each vault-content target for the given duration.
[positional-arguments]
fuzz duration="10s":
    #!/usr/bin/env sh
    set -eu
    for target in FuzzVaultPlan FuzzVaultLogin FuzzVaultAttachmentPlan FuzzVaultAttachmentRecovery; do
        go test ./fuzz -run '^$' -fuzz "^$target$" -fuzztime "$1" -fuzzminimizetime 500ms -parallel 2
    done

# Check all packages, including the integration harness.
vet:
    go vet -tags=e2e ./...

# Check account setup without copying vault data.
doctor: build
    ./bin/syncwarden doctor

# Run formatting, static analysis, race tests, and the build.
check: fmt-check vet test-race build

# Run real CLI tests against disposable Vaultwarden containers.
test-e2e:
    go test -tags=e2e ./tests/e2e -v -count=1 -timeout=25m

verify-release: check

[positional-arguments]
prepare version:
    scripts/release/prepare.sh "$1"

promote:
    scripts/release/promote.sh

[positional-arguments]
publish version:
    scripts/release/publish.sh "$1"
    git switch dev
    printf "ready" > .release-state

resync:
    scripts/release/resync.sh
