#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The module may export only the names nginx needs. Anything else lands in the symbol
# table that nginx and every other module share.
#
#   ci/tools/check-symbols.sh <module.so>
set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: $0 <module.so>" >&2; exit 2; }
allowed=(ngx_http_waf_module ngx_module_names ngx_module_order ngx_modules)

exported="$(nm -D --defined-only -- "$1" | awk '{print $NF}')"
status=0
for name in "${allowed[@]}"; do
    grep -qxF -- "$name" <<<"$exported" || { echo "error: missing export: $name" >&2; status=1; }
done
while IFS= read -r name; do
    [ -z "$name" ] && continue
    [[ " ${allowed[*]} " == *" $name "* ]] || { echo "error: unexpected export: $name" >&2; status=1; }
done <<<"$exported"
[ "$status" -ne 0 ] || echo "symbol check: ok"
exit "$status"
