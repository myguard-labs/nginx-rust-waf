#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Checks .github/versions.env, then sources it.
#
#   source ci/tools/versions-env.sh
#   load_versions_env .github/versions.env
#
# The file is sourced, so any other line would run as shell. Only comments, empty lines
# and version or checksum pins pass. A name such as PATH does not.

load_versions_env() {
    local file="$1" line
    local pin='^(NGINX_MAINLINE|[A-Z0-9_]+_(VERSION|SHA256))=[A-Za-z0-9._-]*$'
    [ -f "$file" ] || { echo "error: $file not found" >&2; return 1; }
    # The second test reads a last line that has no newline.
    while IFS= read -r line || [ -n "$line" ]; do
        [[ -z $line || $line == \#* || $line =~ $pin ]] && continue
        echo "error: malformed line in $file: $line" >&2
        return 1
    done <"$file"
    # shellcheck source=/dev/null
    source "$file"
}
