#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/release/common.sh
source "${BASH_SOURCE[0]%/*}/common.sh"

if [[ $# != 0 ]]; then
    release_error 'Usage: promote'
fi
release_root
require_release_branch
require_clean_tree
read_release_state prepared

if [[ $branch == dev ]]; then
    git push --atomic origin "$commit:refs/heads/dev" "$commit:refs/heads/main"
else
    git push origin "$commit:refs/heads/main"
fi
save_release_state promoted
printf 'Promoted %s to origin/main.\n' "$version"
