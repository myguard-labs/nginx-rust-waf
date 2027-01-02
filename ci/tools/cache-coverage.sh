#!/usr/bin/env bash
# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Run the ignored allocation controls in separate instrumented processes.
set -euo pipefail

profile_dir="${CARGO_TARGET_DIR:?set the coverage target directory}/llvm-cov-target"
shopt -s nullglob
for control in table_reserve_fails byte_reserve_fails table_reserve_succeeds byte_reserve_succeeds; do
  test_name="transaction::eval::tests::cache_alloc::$control"
  profile_prefix="cache-$control"
  output="$(LLVM_PROFILE_FILE_NAME="$profile_prefix-%p-%m.profraw" \
    cargo llvm-cov test --locked --package waf-engine --lib --no-report -- \
    --ignored --exact "$test_name" --nocapture --color never)" || {
      printf '%s\nerror: cache control failed: %s\n' "$output" "$test_name" >&2
      exit 1
    }
  printf '%s\n' "$output"
  if ! grep -Fxq "test $test_name ... ok" <<<"$output"; then
    printf 'error: expected cache control did not pass: %s\n' "$test_name" >&2
    exit 1
  fi
  profiles=("$profile_dir/$profile_prefix-"*.profraw)
  if [[ ${#profiles[@]} -ne 1 || ! -s ${profiles[0]} ]]; then
    printf 'error: expected one nonempty cache profile: %s\n' "$profile_prefix" >&2
    exit 1
  fi
  printf 'Cache coverage profile: %s\n' "${profiles[0]}"
done
