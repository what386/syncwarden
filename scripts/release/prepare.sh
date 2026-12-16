#!/usr/bin/env bash
set -euo pipefail

readonly RED="\033[0;31m"
readonly GREEN="\033[0;32m"
readonly NC="\033[0m"

if [[ $# == 0 ]] || (( $# > 1 )); then
    echo -e "${RED}Usage: prepare <version>${NC}"
    exit 1
fi

version="${1}"

if [[ ! $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$ || ${#version} -gt 128 ]]; then
    echo -e "${RED}Unsupported release tag: ${version}${NC}"
    exit 1
fi

if [[ -s .release-state ]] && { [[ ! -r .release-state ]] || [[ "$(<.release-state)" != "ready" ]]; }; then
    echo -e "${RED}Invalid release state: should be 'ready'${NC}"
    exit 1
fi

if [[ "$(git branch --show-current)" != "dev" ]]; then
    echo -e "${RED}Not on dev branch${NC}"
    exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
    echo -e "${RED}Working tree must be clean before preparing a release.${NC}"
    exit 1
fi

project_version=$(sed -n 's/^const Value = "\([^"]*\)"$/\1/p' internal/version/version.go)
if [[ "${version#v}" != "$project_version" ]]; then
    echo -e "${RED}Version ${version} does not match internal/version/version.go version ${project_version:-<missing>}.${NC}"
    exit 1
fi

just verify-release

tally semver "${version}"

if [[ "$(tally list --released "${version}")" == "No released tasks found." ]]; then
    echo -e "${RED}No completed tasks for version ${version}.${NC}"
    exit 1
fi

git add CHANGELOG.md TODO.md
if ! git diff --cached --quiet; then
    git commit -m "Update changelog for release ${version}"
fi

printf "prepared" > .release-state

echo -e "${GREEN}Release ${version} prepared.${NC}"
