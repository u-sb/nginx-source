#!/bin/bash
# Fetch only the pinned release. The destination must be a fresh build directory.
set -euo pipefail
cd "$(dirname "$0")"
source ./upstream.lock
work=${1:?Usage: fetch.sh ABSOLUTE_WORK_DIR}
[[ $work == /* && -d $work && ! -e $work/git && ! -e $work/src ]]

git init --quiet "$work/git"
git -C "$work/git" fetch --quiet --depth=1 --no-tags "$UPSTREAM_URL" "refs/tags/$UPSTREAM_TAG"
actual=$(git -C "$work/git" rev-parse --verify 'FETCH_HEAD^{commit}')
if [[ $actual != "$UPSTREAM_COMMIT" ]]; then
    echo "Refusing $UPSTREAM_TAG: expected $UPSTREAM_COMMIT, got $actual" >&2
    exit 1
fi

mkdir "$work/src"
git -C "$work/git" archive "$actual" lib | tar -x -C "$work/src"
echo "Verified $UPSTREAM_TAG ($actual)"
