#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Build a pinned compatibility server where the existing CI stages expect nginx.
set -euo pipefail
cd "$(dirname "$0")/../.."
source ci/tools/versions-env.sh
load_versions_env .github/versions.env
case "${1:-}" in
    stable)
        url=https://nginx.org/download/nginx-1.28.0.tar.gz
        digest=c6b5c6b086c0df9d3ca3ff5e084c1d0ef909e6038279c71c1c3e985f576ff76a
        ;;
    angie)
        url=https://codeload.github.com/webserver-llc/angie/tar.gz/a9dcca5ba28647feadf1a3c33f6a8df4d7e9fcd1
        digest=f0c8da3b5739801d26f015b487f9dd89f8431acc925a378efb89f7058654b818
        ;;
    *) echo 'usage: platform-build.sh stable|angie' >&2; exit 2 ;;
esac
[ "$#" -eq 1 ] || { echo 'error: expected one platform' >&2; exit 2; }
mkdir -p .build
dir="$PWD/.build/nginx-$NGINX_MAINLINE"
[ ! -e "$dir" ] || { echo "error: $dir already exists" >&2; exit 1; }
archive="$(mktemp)"
trap 'rm -f "$archive"' EXIT
curl -fsSL --retry 3 --max-time 300 -o "$archive" "$url"
echo "$digest  $archive" | sha256sum --check
mkdir "$dir"
tar -xzf "$archive" -C "$dir" --strip-components=1
(cd "$dir" && ./configure --with-compat --with-http_v2_module --with-http_addition_module \
    --with-http_auth_request_module --with-http_dav_module)
make -C "$dir" -j"${CARGO_BUILD_JOBS:-6}"
if [ "$1" = angie ]; then
    ln -s angie "$dir/objs/nginx"
fi
