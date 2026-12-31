#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The verdict of the gate job. NEEDS is its toJSON(needs). Green only when there is at
# least one job and every job succeeded: failed, cancelled and skipped are red.
set -euo pipefail

command -v jq >/dev/null || { echo "error: jq is not installed" >&2; exit 2; }
needs="${NEEDS-}"
# Empty input gives no verdict, which is not green.
verdict="$(jq -r 'if type == "object" and length > 0 and all(.[]; .result == "success")
    then "green" else "red" end' <<<"$needs")" || verdict=red
jq -r 'to_entries[] | "\(.key): \(.value.result)"' <<<"$needs" || true
if [ "$verdict" != green ]; then
    echo "gate: red" >&2
    exit 1
fi
echo "gate: green"
