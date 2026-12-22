#!/bin/bash
# Usage: bash build.sh [WORK_PARENT] on the development host.
set -euo pipefail
parent=$(realpath "${1:-/root/tmp}")
cd "$(dirname "$0")"
source ./upstream.lock
work=$(mktemp -d "$parent/lua-resty-core.XXXXXXXX")
export TMPDIR="$work" LC_ALL=C
echo "Build directory: $work"
version=$(dpkg-parsechangelog -ldebian/changelog -SVersion)
# Keep the existing 0.1.99.* package series. A release sorts after its RCs.
upstream=${UPSTREAM_TAG#v}
release=${upstream#0.1.}
if [[ $upstream != 0.1.* || ${version%-*} != "0.1.99.${release/rc/~rc}" ]]; then
    echo "debian/changelog version $version does not match $UPSTREAM_TAG" >&2
    exit 1
fi

bash ./fetch.sh "$work"
base="$work/src/lib/resty/core/base.lua"
grep -Fxq "_M.version = \"${upstream%%rc*}\"" "$base" || {
    echo "Unexpected resty.core version for $UPSTREAM_TAG" >&2
    exit 1
}
cp -R debian "$work/src/"
chmod 755 "$work/src/debian/rules"
(
    cd "$work/src"
    dpkg-buildpackage -us -uc -A -j1
)

deb="$work/lua-resty-core_${version#*:}_all.deb"
[[ $(dpkg-deb -f "$deb" Package) == lua-resty-core ]]
[[ $(dpkg-deb -f "$deb" Version) == "$version" ]]
[[ $(dpkg-deb -f "$deb" Architecture) == all ]]
dpkg-deb -x "$deb" "$work/check"
# Check for new upstream directories, missing files and changed payloads.
diff -r --exclude='*.md' "$work/src/lib" "$work/check/usr/share/lua/5.1"
dpkg-deb -f "$deb" Package Version Architecture Depends Provides
sha256sum "$deb"
