#!/usr/bin/env bash
# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Rust source coverage and a separate GCC/gcov report for the C shim.
set -euo pipefail
if [ "$EUID" -eq 0 ]; then
    echo "error: run coverage as the unprivileged build user, not root" >&2
    exit 1
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
: "${NGINX_BUILD_DIR:?run ci/run.sh nginx before coverage}"
: "${WAF_CRS_DIR:?the coverage tests need the pinned CRS}"
[ -x "$NGINX_BUILD_DIR/nginx" ] || { echo 'error: nginx is not built' >&2; exit 1; }
mkdir -p "$ROOT/.build" "$ROOT/.build/coverage"
WORK="$(mktemp -d "$ROOT/.build/coverage-run.XXXXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
export CARGO_TARGET_DIR="$WORK/target"
LLVM_BIN="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
export LLVM_COV="$LLVM_BIN/llvm-cov" LLVM_PROFDATA="$LLVM_BIN/llvm-profdata"
[ -x "$LLVM_COV" ] && [ -x "$LLVM_PROFDATA" ] || { echo 'error: install rustup component llvm-tools-preview' >&2; exit 1; }
command -v gcc >/dev/null
command -v gcov >/dev/null
CARGO_TARGET_DIR="$WORK/scope" cargo build --locked --manifest-path ci/tools/coverage-scope/Cargo.toml
SCOPE_HELPER="$WORK/scope/debug/coverage-scope"
python3 -I ci/tools/test-coverage-lines.py ci/tools/coverage-lines.py "$SCOPE_HELPER"
python3 -I ci/tools/test-report-c-coverage.py
# Both packages' unit and integration test binaries are included in the Rust report.
cargo llvm-cov --locked --package waf-engine --package waf-module --no-report
./ci/tools/cache-coverage.sh
cargo llvm-cov report --package waf-engine --json --output-path "$WORK/engine-unit.json"
python3 -I ci/tools/check-engine-coverage.py "$WORK/engine-unit.json"
cargo llvm-cov report --package waf-engine --package waf-module --json --output-path "$WORK/unit.json"
cargo llvm-cov report --package waf-engine --package waf-module \
    --no-default-ignore-filename-regex --lcov --output-path "$WORK/unit.lcov"
# Rust and GCC use independent profile formats. Never link Clang's profiling
# runtime into a Rust module: differing LLVM versions can crash nginx at exit.
eval "$(cargo llvm-cov show-env --sh)"
export CARGO_TARGET_DIR="$WORK/normal"
CC=gcc CFLAGS=--coverage CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc \
    RUSTFLAGS='-C linker=gcc -C link-arg=--coverage' cargo build --locked --package waf-module
MODULE="$CARGO_TARGET_DIR/debug/libngx_http_waf_module.so"
# One debug build serves both the panic and allocation-failure fixtures.
export CARGO_TARGET_DIR="$WORK/panic"
CC=gcc CFLAGS=--coverage CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc \
    RUSTFLAGS='-C linker=gcc -C link-arg=--coverage' cargo build --locked --package waf-module --features test-panic,test-alloc-failure
PANIC_SO="$CARGO_TARGET_DIR/debug/libngx_http_waf_module.so"
# Unit-test profiles alone must not qualify as live nginx execution.
shopt -s nullglob
unit_profiles=("$WORK"/target/llvm-cov-target/*.profraw)
[ "${#unit_profiles[@]}" -gt 0 ] || { echo 'error: no unit-test profiles' >&2; exit 1; }
"$LLVM_PROFDATA" merge -sparse "${unit_profiles[@]}" -o "$WORK/unit.profdata"
"$LLVM_COV" export "$MODULE" -instr-profile "$WORK/unit.profdata" > "$WORK/unit-as-live.json"
if python3 -I ci/tools/check-live-coverage.py "$WORK/unit-as-live.json" >/dev/null 2>&1; then
    echo 'error: unit profiles were accepted as live nginx coverage' >&2
    exit 1
fi
mkdir -p "$WORK/live-profiles"
export LLVM_PROFILE_FILE="$WORK/live-profiles/normal-%p-%m.profraw"
export WAF_FAULT_LLVM_PROFILE_FILE="$WORK/live-profiles/fault-%p-%m.profraw"
./ci/nginx-tests-coverage.sh "$NGINX_BUILD_DIR/nginx" "$MODULE"
./ci/module-test.sh "$NGINX_BUILD_DIR/nginx" "$MODULE" "$WAF_CRS_DIR" "$PANIC_SO"
./ci/module-log-test.sh "$NGINX_BUILD_DIR/nginx" "$MODULE"
CLIENT_BUILD_DIR="$WORK/testkit" ./ci/module-client-test.sh "$NGINX_BUILD_DIR/nginx" "$MODULE"
LEAK_BUILD_DIR="$WORK/testkit" LEAK_ALLOCATION_MODULE="$PANIC_SO" \
    ./ci/module-leak-test.sh "$NGINX_BUILD_DIR/nginx" "$MODULE" "$WAF_CRS_DIR"
shopt -s nullglob
normal_profiles=("$WORK"/live-profiles/normal-*.profraw)
fault_profiles=("$WORK"/live-profiles/fault-*.profraw)
[ "${#normal_profiles[@]}" -gt 0 ] || { echo 'error: no normal live Rust profiles' >&2; exit 1; }
[ "${#fault_profiles[@]}" -gt 0 ] || { echo 'error: no fault live Rust profiles' >&2; exit 1; }
profiles=("${normal_profiles[@]}" "${fault_profiles[@]}")
for family in normal fault; do
    if [ "$family" = normal ]; then
        family_profiles=("${normal_profiles[@]}")
        family_module="$MODULE"
    else
        family_profiles=("${fault_profiles[@]}")
        family_module="$PANIC_SO"
    fi
    "$LLVM_PROFDATA" merge -sparse "${family_profiles[@]}" -o "$WORK/$family.profdata"
    "$LLVM_COV" export "$family_module" -instr-profile "$WORK/$family.profdata" > "$WORK/$family.json"
    python3 -I ci/tools/check-live-coverage.py "$WORK/$family.json"
    "$LLVM_COV" export "$family_module" -instr-profile "$WORK/$family.profdata" --format=lcov > "$WORK/$family.lcov"
done
# Prove both C objects were instrumented and flushed, then merge their lines.
objects=("$WORK"/{normal,panic}/debug/build/waf-module-*/out/*-request.gcno)
[ "${#objects[@]}" -eq 2 ] || { echo 'error: expected two instrumented C shim objects' >&2; exit 1; }
for i in "${!objects[@]}"; do
    [ -s "${objects[$i]%.gcno}.gcda" ] || { echo "error: missing C profile for ${objects[$i]}" >&2; exit 1; }
    (cd crates/module && gcov -b -c -j -t "${objects[$i]}") > "$WORK/shim-$i.json"
done
python3 -I ci/tools/report-c-coverage.py "$WORK/shim-0.json" "$WORK/shim-1.json" > "$ROOT/.build/coverage/shim-summary.txt"
cp "${profiles[@]}" "$WORK/target/llvm-cov-target/"
export CARGO_TARGET_DIR="$WORK/target"
unset CARGO_LLVM_COV_SHOW_ENV CARGO_LLVM_COV_TARGET_DIR CARGO_LLVM_COV_BUILD_DIR
cargo llvm-cov report --package waf-engine --package waf-module --object "$MODULE" --object "$PANIC_SO" \
    --html --output-dir "$ROOT/.build/coverage"
cargo llvm-cov report --package waf-engine --package waf-module --object "$MODULE" --object "$PANIC_SO" \
    | tee "$ROOT/.build/coverage/summary.txt"
cargo llvm-cov report --package waf-engine --package waf-module --object "$MODULE" --object "$PANIC_SO" \
    --no-default-ignore-filename-regex --lcov --output-path "$WORK/combined.lcov"
cp "$WORK/"{combined.lcov,unit.lcov,normal.lcov,fault.lcov,engine-unit.json,unit.json,normal.json,fault.json,unit-as-live.json} "$ROOT/.build/coverage/"
python3 -I ci/tools/coverage-lines.py "$WORK/combined.lcov" "$ROOT/.build/coverage" \
    --source-root "$ROOT" --scope-helper "$SCOPE_HELPER" \
    --profile "unit=$WORK/unit.lcov" --profile "normal=$WORK/normal.lcov" \
    --profile "fault-test-features=$WORK/fault.lcov"
cat "$ROOT/.build/coverage/shim-summary.txt"
