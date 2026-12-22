#!/bin/bash
# Usage: bash import.sh REPREPRO_BASE PACKAGE.deb CODENAME [CODENAME ...]
# Import after the matching Nginx packages are ready. Does not sync mirrors.
set -euo pipefail
if (( $# < 3 )); then
    echo "Usage: $0 REPREPRO_BASE PACKAGE.deb CODENAME [CODENAME ...]" >&2
    exit 2
fi
repo=$(realpath -e "$1")
deb=$(realpath -e "$2")
shift 2
cd "$(dirname "$0")"
version=$(dpkg-parsechangelog -ldebian/changelog -SVersion)
if [[ $(dpkg-deb -f "$deb" Package) != lua-resty-core ||
      $(dpkg-deb -f "$deb" Version) != "$version" ||
      $(dpkg-deb -f "$deb" Architecture) != all ]]; then
    echo "Expected lua-resty-core $version (all)" >&2
    exit 1
fi

# Check the entire target list before changing any distribution.
for dist in "$@"; do
    if [[ ! $dist =~ ^[a-z0-9][a-z0-9.-]*$ ]] ||
       ! grep -Fxq "Codename: $dist" "$repo/conf/distributions"; then
        echo "Unknown codename: $dist" >&2
        exit 1
    fi
done
for dist in "$@"; do
    reprepro -b "$repo" -C main includedeb "$dist" "$deb"
    installed=$(reprepro -b "$repo" -C main --list-format='${version}\n' list "$dist" lua-resty-core | sort -u)
    if [[ $installed != "$version" ]]; then
        echo "Unexpected version in $dist: $installed" >&2
        exit 1
    fi
    echo "$dist: lua-resty-core $version"
done
