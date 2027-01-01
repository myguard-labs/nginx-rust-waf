#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
set -euo pipefail

[ "$#" -eq 2 ] || {
  echo "usage: $0 <nginx> <module.so>" >&2; exit 2
}
ci="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
nginx="$(realpath -e -- "$1")"
module="$(realpath -e -- "$2")"
source_dir="$(dirname "$(dirname "$nginx")")"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

# Use the same generated headers and configure flags as the test nginx.
# shellcheck disable=SC2016  # make expands $(ALL_INCS).
includes="$(make -s -C "$source_dir" -f objs/Makefile --eval 'callback-includes: ; @echo $(ALL_INCS)' callback-includes)"
# shellcheck disable=SC2086  # the generated flags are a list of words.
(cd "$source_dir" && "${CC:-cc}" -shared -fPIC -Wall -Wextra -Werror $includes "$ci/callback/destination.c" -o "$work/destination.so")
python3 -B "$ci/backend/test_recorders.py"
python3 -B "$ci/callback/check.py" "$nginx" "$module" "$work/destination.so"
