# shellcheck shell=bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# What ci/module-leak-test.sh builds, sourced. It needs ROOT, BUILD, NGINX_BUILD_DIR, the
# versions of .github/versions.env and fail().

# The testkit at its pinned commit, its probe as a module for our nginx, and its prober.
# Sets PROBE_SO and PROBER.
build_testkit() {
    local kit="$BUILD/testkit-$TESTKIT_VERSION"
    local nginx="$kit-nginx-$NGINX_MAINLINE"
    local url="${TESTKIT_URL:-https://github.com/myguard-labs/nginx-module-testkit}"
    PROBE_SO="$nginx/objs/ngx_http_test_ref_module.so"
    PROBER="$kit/ci/prober/prober"
    if [ ! -x "$PROBER" ]; then
        rm -rf "${kit:?}" "${nginx:?}"
        git init -q "$kit"
        timeout 120 git -C "$kit" fetch -q --depth 1 "$url" "$TESTKIT_VERSION"
        # git checks that the content has this id.
        git -C "$kit" -c advice.detachedHead=false checkout -q "$TESTKIT_VERSION"
        "$kit/ci/prober/build.sh" >"$BUILD/prober-build.log" 2>&1 ||
            fail "the prober did not build: $(tail -n20 "$BUILD/prober-build.log")"
    fi
    [ -f "$PROBE_SO" ] && return 0
    # The source that ci/run.sh has built nginx from, checked again.
    local tarball="$ROOT/.build/nginx-$NGINX_MAINLINE.tar.gz"
    echo "$NGINX_MAINLINE_SHA256  $tarball" | sha256sum --check --status ||
        fail "no $tarball with the pinned checksum"
    rm -rf "${nginx:?}"
    mkdir -p "$nginx"
    tar -xzf "$tarball" -C "$nginx" --strip-components=1
    (
        # With && because set -e does not work on the left of ||.
        cd "$nginx" &&
        # The same options as our nginx, so that it can load the module.
        ./configure --with-compat ${WAF_CC:+"--with-cc=$WAF_CC"} \
            "--add-dynamic-module=$kit/t/module" >configure.log 2>&1 &&
        make -j"${CARGO_BUILD_JOBS:-4}" modules >make.log 2>&1
    ) || fail "the probe module did not build: $(tail -qn20 "$nginx/"{configure,make}.log 2>/dev/null)"
}

# build_control <line or nothing> [line to take out]: a debug build of the module from a copy of
# the working tree, with the line at the start of the inspection of a request, and without the
# one line of handler.rs that is the second argument. Sets CONTROL_SO.
build_control() {
    local copy="$BUILD/control-src" target="$ROOT/target/leak-control${WAF_CC:+-$WAF_CC}" file
    rm -rf "${copy:?}"
    mkdir -p "$copy"
    # New times, so that cargo builds again what an earlier control has changed. A file that is
    # deleted but not staged is still in the list of git.
    (cd "$ROOT" && git ls-files -z -co --exclude-standard |
        while IFS= read -r -d '' file; do [ ! -e "$file" ] || printf '%s\0' "$file"; done |
        xargs -0 cp --parents --no-preserve=timestamps -t "$copy" --)
    file="$copy/crates/module/src/handler.rs"
    if [ -n "$1" ]; then
        LINE="$1" awk '{ print } index($0, "unsafe fn start(r: ") == 1 { print ENVIRON["LINE"] }' \
            "$file" >"$file.new"
        mv "$file.new" "$file"
        [ "$(grep -cxF -- "$1" "$file")" -eq 1 ] || fail "no place to plant a leak in handler.rs"
    fi
    if [ -n "${2:-}" ]; then
        [ "$(grep -cxF -- "$2" "$file")" -eq 1 ] || fail "not one line \"$2\" in handler.rs"
        grep -vxF -- "$2" "$file" >"$file.new"
        mv "$file.new" "$file"
    fi
    CARGO_TARGET_DIR="$target" cargo build --manifest-path "$copy/Cargo.toml" --locked \
        --package waf-module >"$BUILD/control-build.log" 2>&1 ||
        fail "the copy did not build: $(tail -n30 "$BUILD/control-build.log")"
    # shellcheck disable=SC2034  # the test reads it
    CONTROL_SO="$target/debug/libngx_http_waf_module.so"
}
