# shellcheck shell=bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# What ci/module-leak-test.sh and ci/module-asan-test.sh build and send, sourced. It needs
# ROOT, BUILD, the versions of .github/versions.env and fail(); single_run also what
# ci/tools/nginx-instance.sh gives.

# unpack_nginx <directory>: a fresh copy of the source that ci/run.sh has built nginx from,
# checked again.
unpack_nginx() {
    local tarball="$ROOT/.build/nginx-$NGINX_MAINLINE.tar.gz"
    echo "$NGINX_MAINLINE_SHA256  $tarball" | sha256sum --check --status ||
        fail "no $tarball with the pinned checksum"
    rm -rf "${1:?}"
    mkdir -p "$1"
    tar -xzf "$tarball" -C "$1" --strip-components=1
}

# build_nginx <directory> <configure option>...: an nginx of our version with these options,
# kept for the next run with the same ones.
build_nginx() {
    local dir="$1"
    shift
    local stamp="$NGINX_MAINLINE_SHA256 $*"
    [ ! -x "$dir/objs/nginx" ] || [ "$(cat "$dir/.stamp" 2>/dev/null)" != "$stamp" ] || return 0
    unpack_nginx "$dir"
    (
        # With && because set -e does not work on the left of ||.
        cd "$dir" &&
        ./configure "$@" >configure.log 2>&1 &&
        make -j"${CARGO_BUILD_JOBS:-4}" >make.log 2>&1
    ) || fail "nginx did not build: $(tail -qn20 "$dir/"{configure,make}.log 2>/dev/null)"
    echo "$stamp" >"$dir/.stamp"
}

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
    unpack_nginx "$nginx"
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
# one line of handler.rs that is the second argument. Sets CONTROL_SO. CONTROL_BUILD, the
# cargo command, and CONTROL_OUT, the directory of its result below the target directory,
# can be set for another kind of build.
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
    local cargo_build=(cargo build)
    [ -z "${CONTROL_BUILD:-}" ] || cargo_build=("${CONTROL_BUILD[@]}")
    CARGO_TARGET_DIR="$target" "${cargo_build[@]}" --manifest-path "$copy/Cargo.toml" --locked \
        --package waf-module >"$BUILD/control-build.log" 2>&1 ||
        fail "the copy did not build: $(tail -n30 "$BUILD/control-build.log")"
    # shellcheck disable=SC2034  # the test reads it
    CONTROL_SO="$target/${CONTROL_OUT:-debug}/libngx_http_waf_module.so"
}

# What the requests of single_run are made of, also for other tests. Needs WORK. Sets ATTACK,
# FORM and CHUNKED, and writes the bodies $WORK/small, which stays in the buffer, and
# $WORK/large, which goes to a temporary file.
request_parts() {
    printf 'a=%s' "$(head -c 100 /dev/zero | tr '\0' x)" >"$WORK/small"
    printf 'a=%s' "$(head -c 32768 /dev/zero | tr '\0' x)" >"$WORK/large"
    ATTACK='/?q=%3Cscript%3Ealert(1)%3C/script%3E'
    FORM='POST /post HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n'
    CHUNKED="${FORM}Transfer-Encoding: chunked\r\n\r\n"
}

# A short mix of requests, three times each, and two bodies that are aborted or refused.
request_mix() {
    local i
    local post=(curl -sS --fail --max-time 60 -o /dev/null --unix-socket "$WORK/http.sock")
    for i in 1 2 3; do
        "${post[@]}" 'http://localhost/?q=hello' &&
        "${post[@]}" "http://localhost$ATTACK" &&
        "${post[@]}" --data-binary "@$WORK/small" http://localhost/ &&
        "${post[@]}" -H 'Expect:' --data-binary "@$WORK/large" http://localhost/ &&
        "${post[@]}" -H 'Content-Type: application/json' --data-binary '{"a":"<script>"}' http://localhost/ &&
        "${post[@]}" -F a=hello -F "f=@$WORK/small" http://localhost/ ||
            return 1
    done
    for i in "${FORM}Content-Length: 100\r\n\r\n" "${CHUNKED}zz\r\n"; do
        timeout 60 python3 -I "$ROOT/ci/tools/live-client.py" raw "$WORK/http.sock" --leave "$i" ||
            return 1
    done
}

# single_run <module.so> <command>...: nginx in one process, which the command starts (the
# program last, without its options), with the module and the rules of $RULES, then
# request_mix, then the end of nginx. The status is that of the command, or 1 when only a
# request failed.
single_run() {
    local module="$1" pid tries status=0 mixed=0
    shift
    cat >"$WORK/single.conf" <<CONF
load_module $module;
daemon off;
master_process off;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events {}
http {
    access_log off;
    $TEMP_PATHS
    client_body_buffer_size 4k;
    client_max_body_size 64k;
    waf_rules_file $RULES;
    server { listen unix:$WORK/up.sock; location / { return 200 'served\n'; } }
    server {
        listen unix:$WORK/http.sock;
        waf on;
        location / { proxy_pass http://unix:$WORK/up.sock; }
    }
}
CONF
    : >"$WORK/error.log"
    rm -f "$WORK/http.sock" "$WORK/up.sock"
    "$@" -p "$WORK" -e "$WORK/error.log" -c "$WORK/single.conf" 2>"$WORK/start.log" 9>&- &
    pid=$!
    for ((tries = 0; ; tries++)); do
        [ ! -S "$WORK/http.sock" ] || [ ! -s "$WORK/nginx.pid" ] || break
        if [ "$tries" -ge 600 ] || ! kill -0 "$pid" 2>/dev/null; then
            fail "nginx did not start in one process: $(tail -n20 "$WORK/start.log")"
        fi
        sleep 0.2
    done
    request_mix || mixed=1
    # nginx in one process can miss the signal: one that comes just before it waits for events
    # is only seen after the next event. So it is sent again until the process is gone, or was
    # gone already because an error has ended it. A guard over this is the limit of the whole
    # test.
    for ((tries = 0; ; tries++)); do
        kill -0 "$pid" 2>/dev/null || break
        [ "$((tries % 25))" -ne 0 ] || kill -QUIT "$pid" 2>/dev/null || true
        sleep 0.2
    done
    wait "$pid" || status=$?
    rm -f "$WORK/nginx.pid"
    if [ "$mixed" -ne 0 ]; then
        echo "a request of the mix failed" >&2
        [ "$status" -ne 0 ] || status=1
    fi
    return "$status"
}
