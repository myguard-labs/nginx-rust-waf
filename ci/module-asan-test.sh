#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# nginx and the module with AddressSanitizer: nginx built with clang, the module with the
# pinned nightly Rust, and one runtime for both, linked statically into nginx. Each allocation
# from a pool is one of its own. The requests are those of the Valgrind part of the leak test,
# with the CRS. A planted overflow in a copy of the module shows that the runtime is there and
# that the test can fail.
#
#   ci/module-asan-test.sh <directory of the CRS>
#
# It needs the nginx source that ci/run.sh has fetched, clang with its sanitizer runtime and
# the nightly of versions.env. LeakSanitizer reports what is lost at the end too.
# ASAN_LIMIT_SECONDS (900) is the limit for the whole test.
set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: $0 <crs directory>" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/.build/asan"
mkdir -p "$BUILD"

# As in the leak test: a hang guard, and one test at a time.
if [ -z "${ASAN_GUARDED:-}" ]; then
    limit="${ASAN_LIMIT_SECONDS:-900}"
    status=0
    exec 9>"$BUILD.lock"
    flock 9
    ASAN_GUARDED=1 timeout -k 30 "$limit" "$BASH" "$0" "$@" 9>&- || status=$?
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        echo "error: hang guard: the ASan test did not end within $limit seconds" >&2
    fi
    exit "$status"
fi

CRS="$(realpath -e -- "$1")"
# shellcheck source=ci/tools/versions-env.sh
source "$ROOT/ci/tools/versions-env.sh"
load_versions_env "$ROOT/.github/versions.env"
# shellcheck source=ci/tools/nginx-instance.sh
source "$ROOT/ci/tools/nginx-instance.sh"

fail() {
    echo "error: $*" >&2
    exit 1
}

# shellcheck source=ci/tools/leak-build.sh
source "$ROOT/ci/tools/leak-build.sh"

RULES="$WORK/rules.conf"
request_parts

echo "-- nginx with AddressSanitizer"
NGINX_ASAN="$BUILD/nginx-$NGINX_MAINLINE"
# The programs that configure builds and runs must not fail for what they leave behind.
ASAN_OPTIONS=detect_leaks=0 build_nginx "$NGINX_ASAN" --with-compat --with-cc=clang \
    '--with-cc-opt=-fsanitize=address -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC=1' \
    --with-ld-opt=-fsanitize=address

# The module: our C with clang, our Rust with the nightly, and no runtime of its own.
TARGET=x86_64-unknown-linux-gnu
export NGINX_BUILD_DIR="$NGINX_ASAN/objs"
export CC=clang CFLAGS='-fsanitize=address -fno-omit-frame-pointer'
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=clang
# With --target, build scripts and macros are built without these. The module stays loaded:
# unloaded, what only its static data points at would count as lost, without a name.
export RUSTFLAGS='-Zsanitizer=address -Zexternal-clangrt -Cforce-frame-pointers=yes -C link-arg=-Wl,-z,nodelete'
CONTROL_BUILD=(cargo "+$RUST_NIGHTLY_VERSION" build --target "$TARGET")
CONTROL_OUT="$TARGET/debug"

echo "-- the module with AddressSanitizer"
CARGO_TARGET_DIR="$ROOT/target/asan" "${CONTROL_BUILD[@]}" --manifest-path "$ROOT/Cargo.toml" \
    --locked --release --package waf-module >"$BUILD/build.log" 2>&1 ||
    fail "the module did not build: $(tail -n30 "$BUILD/build.log")"
MODULE_SO="$ROOT/target/asan/$TARGET/release/libngx_http_waf_module.so"

# One runtime: nginx defines it, the module only asks for it.
nm "$NGINX_ASAN/objs/nginx" >"$WORK/nginx.symbols"
nm -D "$MODULE_SO" >"$WORK/module.symbols"
grep -qE ' [Tt] __asan_init$' "$WORK/nginx.symbols" || fail "nginx has no AddressSanitizer runtime"
grep -qE ' U __asan_report_' "$WORK/module.symbols" || fail "the module is not instrumented"
if grep -qE ' [TtWw] __asan_init$' "$WORK/module.symbols"; then
    fail "the module has a runtime of its own"
fi

# nginx turns its stderr into the error log, so the findings get files of their own.
export ASAN_OPTIONS="detect_leaks=1:exitcode=99:log_path=$WORK/finding"
# asan_run <module.so>: the requests. The status is 99 after a finding, and report prints it.
asan_run() {
    rm -f "$WORK/finding".*
    single_run "$1" "$NGINX_ASAN/objs/nginx"
}
report() {
    cat "$WORK/finding".* 2>/dev/null | head -n60
}

echo "-- requests, with the CRS"
printf 'Include %s/crs-setup.conf.example\nInclude %s/rules/*.conf\n' "$CRS" "$CRS" >"$RULES"
status=0
asan_run "$MODULE_SO" || status=$?
[ "$status" -eq 0 ] || fail "AddressSanitizer gave status $status: $(report)"
grep -qF 'waf: rule matched [id "941' "$WORK/error.log" || fail "the module did not inspect"
echo "ok: no finding of AddressSanitizer"

echo "-- a planted overflow, in a copy of the module"
echo 'SecRule ARGS "@contains script" "id:941000,phase:2,pass,log"' >"$RULES"
build_control 'unsafe { nginx_sys::ngx_pnalloc((*r).pool, 7).cast::<u8>().add(7).write_volatile(1) };'
status=0
asan_run "$CONTROL_SO" >"$WORK/red.log" 2>&1 || status=$?
if [ "$status" -ne 99 ] || ! grep -qF 'AddressSanitizer: heap-buffer-overflow' <<<"$(report)" ||
    ! grep -qE '#[0-9]+ .*(waf_module|handler\.rs)' <<<"$(report)"; then
    fail "a planted overflow: status $status: $(report)"
fi
echo "ok: a planted pool overflow is reported"
echo "module ASan test: ok"
