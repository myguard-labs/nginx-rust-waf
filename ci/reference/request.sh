#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The request values of crates/engine against libmodsecurity 3.0.19
# (request.cc, request_cases.py, vectors in crates/engine/tests/request_support/).
#
#   ci/reference/request.sh            regenerate, fail when the committed files differ
#   ci/reference/request.sh update     regenerate and replace the committed files
#   ci/reference/request.sh random [SEED [COUNT]]
#                                      compare the engine on COUNT new random requests
#
# Builds with run.sh and takes REFERENCE_DIR and REFERENCE_BUILD as it does.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
ROOT="$PWD"
SRC="$ROOT/ci/reference"
VECTORS="$ROOT/crates/engine/tests/request_support"
WORK="${REFERENCE_DIR:-$ROOT/.build/reference}"
[[ "$WORK" = /* ]] || WORK="$ROOT/$WORK"
# The committed random cases.
SEED=1
COUNT=300

build() {
    "$SRC/run.sh" build >/dev/null
    local -a libs
    if [ "${REFERENCE_BUILD:-0}" != 1 ] && pkg-config --exact-version=3.0.19 modsecurity; then
        read -r -a libs <<<"$(pkg-config --libs modsecurity)"
    else
        libs=("-L$WORK/prefix/lib" "-Wl,-rpath,$WORK/prefix/lib" -lmodsecurity)
    fi
    g++ -std=c++17 -O1 -Wall -Wextra -Werror -isystem "$WORK/src" -isystem "$WORK/src/headers" \
        -isystem "$WORK/src/others" "$SRC/request.cc" -o "$WORK/request" "${libs[@]}"
}

# vectors NAME ARGUMENTS...: the cases of request_cases.py with their results.
vectors() {
    local name="$1"
    shift
    mkdir -p "$WORK/cases/request"
    python3 -I "$SRC/request_cases.py" "$@" >"$WORK/cases/request/$name.in"
    {
        echo "# libmodsecurity 3.0.19. Format: ci/reference/request.cc. Written by ci/reference/request.sh."
        "$WORK/request" <"$WORK/cases/request/$name.in"
    } >"$WORK/cases/request/$name.tv"
}

build
case "${1:-check}" in
    check | update)
        vectors fixed fixed
        vectors random random "$SEED" "$COUNT"
        for name in fixed random; do
            if [ "${1:-check}" = update ]; then
                mkdir -p "$VECTORS"
                cp "$WORK/cases/request/$name.tv" "$VECTORS/$name.tv"
            else
                diff -q "$VECTORS/$name.tv" "$WORK/cases/request/$name.tv"
            fi
        done
        ;;
    random)
        vectors more random "${2:-2}" "${3:-20000}"
        WAF_REQUEST_CASES="$WORK/cases/request/more.tv" \
            cargo test -q -p waf-engine --test request -- --nocapture more_cases
        ;;
    *)
        echo "usage: request.sh [check | update | random [SEED [COUNT]]]" >&2
        exit 2
        ;;
esac
