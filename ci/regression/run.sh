#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# CRS regression run, request side. See README.md.
#
#   ci/regression/run.sh            run, fail when the result differs from the expectation
#   ci/regression/run.sh update     run and rewrite the expectation
#   ci/regression/run.sh selftest   check the runner itself, no CRS or engine needed
#   ci/regression/run.sh decisions [update]   compare what is refused, REGRESSION_ENGINE with
#             libmodsecurity, against expected-decisions.txt (decisions.py)
#
# REGRESSION_ENGINE  engine command (default: the libmodsecurity tool of ci/reference)
# EXPECTED  expectation file (default: expected-libmodsecurity.txt)
# CRS_DIR   CRS source tree (default: the one ci/fetch-crs.sh puts in .build/crs)
# UNICODE_MAP  unicode.mapping of ModSecurity (default: from the source that
#           ci/reference unpacks; set it empty to run without one)
# REGRESSION_JOBS  engine processes (default 4)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
here=ci/regression

mode="${1:-check}"
extra=()
case "$mode" in
    check) ;;
    update) extra=(--update) ;;
    selftest) exec python3 -I -B "$here/selftest.py" ;;
    decisions)
        [ -n "${REGRESSION_ENGINE:-}" ] || { echo "error: set REGRESSION_ENGINE" >&2; exit 2; }
        case "${2:-}" in
            "") ;;
            update) extra=(--update) ;;
            *) echo "usage: ci/regression/run.sh decisions [update]" >&2; exit 2 ;;
        esac ;;
    *) echo "usage: ci/regression/run.sh [update|selftest|decisions [update]]" >&2; exit 2 ;;
esac

python3 -I -c 'import yaml' || { echo "error: install python3-yaml" >&2; exit 1; }
if [ -z "${CRS_DIR:-}" ]; then
    ci/fetch-crs.sh
    CRS_DIR=.build/crs
fi
# The reference build also unpacks unicode.mapping, so another engine needs it too.
if [ "$mode" = decisions ] || [ -z "${REGRESSION_ENGINE:-}" ] || [ -z "${UNICODE_MAP+set}" ]; then
    tool="$(ci/reference/run.sh build)"
    REGRESSION_ENGINE="${REGRESSION_ENGINE:-$(printf '%q' "$tool") request}"
fi

map="${UNICODE_MAP-${REFERENCE_DIR:-.build/reference}/src/unicode.mapping}"
[ -z "$map" ] || extra+=(--unicode-map "$map")

if [ "$mode" = decisions ]; then
    # decisions.py splits it with shlex, which does not know all that printf %q writes.
    reference="$(python3 -I -c 'import shlex, sys; print(shlex.quote(sys.argv[1]))' "$tool")"
    exec python3 -I -B "$here/decisions.py" --crs "$CRS_DIR" --engine "$REGRESSION_ENGINE decision" \
        --reference "$reference decision" \
        --ordinary crates/engine/tests/vectors/transaction-crs/crs.tv \
        --expected "${EXPECTED:-$here/expected-decisions.txt}" \
        --jobs "${REGRESSION_JOBS:-4}" "${extra[@]}"
fi

python3 -I -B "$here/run.py" --crs "$CRS_DIR" --engine "$REGRESSION_ENGINE" \
    --expected "${EXPECTED:-$here/expected-libmodsecurity.txt}" \
    --jobs "${REGRESSION_JOBS:-4}" "${extra[@]}"
