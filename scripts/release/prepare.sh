#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/release/common.sh
source "${BASH_SOURCE[0]%/*}/common.sh"

if [[ $# != 1 ]]; then
    release_error 'Usage: prepare vMAJOR.MINOR.PATCH'
fi
version=$1
valid_release_tag "$version" || release_error "Unsupported release tag: $version"

release_root
require_release_branch
require_clean_tree
commit=$(git rev-parse HEAD)
just check
require_clean_tree
if [[ $(git rev-parse HEAD) != "$commit" ]]; then
    release_error 'HEAD changed during checks. Prepare the release again.'
fi
save_release_state prepared
printf 'Prepared %s at %s.\n' "$version" "$commit"
