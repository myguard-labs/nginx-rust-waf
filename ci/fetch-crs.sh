#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Puts the pinned OWASP Core Rule Set in .build/crs, for tests to read. The pin and the
# checksum of GitHub's archive of it are in .github/versions.env.
#
#   ci/fetch-crs.sh
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=ci/tools/versions-env.sh
source ci/tools/versions-env.sh
load_versions_env .github/versions.env

tarball=".build/crs-$CRS_VERSION.tar.gz"
mkdir -p .build
# One at a time: two stages may start in the same checkout.
exec 9>.build/crs.lock
flock 9
if [ ! -f "$tarball" ]; then
    curl -sSfL --retry 3 --max-time 300 -o "$tarball.part" \
        "https://github.com/coreruleset/coreruleset/archive/$CRS_VERSION.tar.gz"
    mv "$tarball.part" "$tarball"
fi
# A cached archive is checked like a new one.
if ! echo "$CRS_SHA256  $tarball" | sha256sum --check --status; then
    echo "error: sha256 mismatch for $tarball" >&2
    rm -f "$tarball"
    exit 1
fi
if [ "$(cat .build/crs/.version 2>/dev/null)" != "$CRS_VERSION" ]; then
    rm -rf .build/crs .build/crs.part
    mkdir .build/crs.part
    tar -xzf "$tarball" -C .build/crs.part --strip-components=1
    echo "$CRS_VERSION" >.build/crs.part/.version
    mv .build/crs.part .build/crs
fi
