#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Fails unless the pinned nginx is the newest mainline release, its tarball has the
# pinned checksum and nginx.org's signature of it was made with a pinned key.
#
#   ci/tools/check-nginx-pin.sh
#
# NGINX_INDEX_FILE: read the list of releases from a file, for ci/selftest.sh.
#
# A new signer makes this fail. Compare the key with https://nginx.org/en/pgp_keys.html,
# add it to ci/keys/ and its fingerprint below in one reviewed change.
set -euo pipefail

# Roman Arutyunyan.
SIGNERS='43387825DDB1BB97EC36BA5D007C8D7C15D87369'

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=ci/tools/versions-env.sh
source ci/tools/versions-env.sh
load_versions_env .github/versions.env

fetch() {
    curl -sSfL --proto '=https' --proto-redir '=https' --retry 3 --max-time 300 "$@"
}

if [ -n "${NGINX_INDEX_FILE:-}" ]; then
    index="$(cat "$NGINX_INDEX_FILE")"
else
    index="$(fetch https://nginx.org/download/)"
fi
# Mainline has an odd minor number.
newest="$({ grep -oE 'nginx-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz' <<<"$index" || true; } |
    sed -E 's/^nginx-//; s/\.tar\.gz$//' | awk -F. '$2 % 2 == 1' | sort -V | tail -n 1)"
if [ "$newest" != "$NGINX_MAINLINE" ]; then
    echo "error: nginx pin $NGINX_MAINLINE is not the newest mainline ${newest:-(none found)}" >&2
    exit 1
fi

name="nginx-$NGINX_MAINLINE.tar.gz"
tarball=".build/$name"
mkdir -p .build
# One at a time, also with the nginx stage of ci/run.sh: they share the download.
exec 9>.build/nginx.lock
flock 9
for file in "$name" "$name.asc"; do
    [ -f ".build/$file" ] && continue
    fetch -o ".build/$file.part" "https://nginx.org/download/$file"
    mv ".build/$file.part" ".build/$file"
done
if ! echo "$NGINX_MAINLINE_SHA256  $tarball" | sha256sum --check --status; then
    echo "error: sha256 mismatch for $tarball" >&2
    rm -f "$tarball"
    exit 1
fi

# A keyring of its own, with the keys of this repository only.
home="$(mktemp -d)"
trap 'gpgconf --homedir "$home" --kill all; rm -rf "${home:?}"' EXIT
gpg=(gpg --no-options --homedir "$home" --batch --no-tty --no-auto-key-retrieve)
"${gpg[@]}" --quiet --import ci/keys/*.asc
status="$("${gpg[@]}" --status-fd 1 --verify "$tarball.asc" "$tarball")" || status=""
# VALIDSIG ends with the fingerprint of the primary key. gpg also reports it for an
# expired or revoked one.
signer="$(awk '$2 == "VALIDSIG" { print $NF }' <<<"$status")"
if grep -qE '^\[GNUPG:\] (EXPSIG|EXPKEYSIG|REVKEYSIG) ' <<<"$status" ||
    [ -z "$signer" ] || [[ " $SIGNERS " != *" $signer "* ]]; then
    echo "error: $name is not signed by a pinned nginx key" >&2
    rm -f "$tarball.asc"
    exit 1
fi
echo "nginx $NGINX_MAINLINE: newest mainline, checksum and signature of $signer match"
