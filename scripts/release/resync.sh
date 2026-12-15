#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/release/common.sh
source "${BASH_SOURCE[0]%/*}/common.sh"

if [[ $# != 0 ]]; then
    release_error 'Usage: resync'
fi
release_root
require_release_branch
if [[ $branch != dev ]]; then
    release_error 'Switch to dev to resync it with origin/main.'
fi
require_clean_tree
commit=$(git rev-parse HEAD)
git push --atomic origin "$commit:refs/heads/dev" "$commit:refs/heads/main"
printf 'Updated origin/dev and origin/main from dev.\n'
