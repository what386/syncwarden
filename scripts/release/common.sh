#!/usr/bin/env bash

release_state=.release-state

release_root() {
    local root
    root=$(git rev-parse --show-toplevel)
    cd "$root"
}

release_error() {
    printf '%s\n' "$*" >&2
    exit 1
}

valid_release_tag() {
    [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$ && ${#1} -le 128 ]]
}

require_clean_tree() {
    if [[ -n $(git status --porcelain) ]]; then
        release_error 'The working tree must be clean.'
    fi
}

require_release_branch() {
    branch=$(git branch --show-current)
    case $branch in
        main|dev) ;;
        *) release_error 'Switch to main or dev to continue.' ;;
    esac
}

read_release_state() {
    local expected=$1
    if [[ ! -r $release_state ]] ||
        ! read -r phase version commit < "$release_state" ||
        [[ $phase != "$expected" || -z $commit ]] ||
        ! valid_release_tag "$version"; then
        release_error "Release state must be $expected."
    fi
    if [[ $(git rev-parse HEAD) != "$commit" ]]; then
        release_error 'HEAD changed. Prepare the release again for this commit.'
    fi
}

save_release_state() {
    printf '%s %s %s\n' "$1" "$version" "$commit" > "$release_state"
}
