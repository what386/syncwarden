#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/release/common.sh
source "${BASH_SOURCE[0]%/*}/common.sh"

if [[ $# != 1 ]]; then
    release_error 'Usage: publish vMAJOR.MINOR.PATCH'
fi
release_root
require_clean_tree
read_release_state promoted
if [[ $1 != "$version" ]]; then
    release_error "Prepared release is $version."
fi

if tagged_commit=$(git rev-parse --verify --quiet "refs/tags/$version^{commit}"); then
    if [[ $tagged_commit != "$commit" ]]; then
        release_error "Tag $version already points to another commit."
    fi
else
    git tag "$version" "$commit"
fi
git push origin "refs/tags/$version"
save_release_state published
printf 'Pushed %s. GitHub Actions will build the release.\n' "$version"
