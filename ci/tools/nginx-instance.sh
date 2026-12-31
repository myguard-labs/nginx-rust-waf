# shellcheck shell=bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# For the tests with a real nginx, sourced. It needs NGINX, the program, and makes WORK, the
# directory of the test, which goes away with nginx when the test ends.

# Short, because a Unix socket path has a length limit.
WORK="$(mktemp -d /tmp/waf-test.XXXXXX)"
# What nginx makes when it starts, in WORK and not in its prefix.
# shellcheck disable=SC2034  # the tests use it
TEMP_PATHS="client_body_temp_path $WORK/client_body;
    proxy_temp_path $WORK/proxy;
    fastcgi_temp_path $WORK/fastcgi;
    uwsgi_temp_path $WORK/uwsgi;
    scgi_temp_path $WORK/scgi;"

nginx() {
    "$NGINX" -p "$WORK" -e "$WORK/error.log" "$@"
}

# get <path>: the body of a request over the socket, once nginx accepts it.
get() {
    curl -sS --fail --max-time 10 --retry 20 --retry-delay 1 --retry-all-errors \
        --unix-socket "$WORK/http.sock" "http://localhost$1"
}

stop_nginx() {
    local pid
    [ -s "$WORK/nginx.pid" ] || return 0
    pid="$(cat "$WORK/nginx.pid")"
    kill -QUIT "$pid" 2>/dev/null || return 0
    # The master removes its pid file when it exits. kill -0 also succeeds on a zombie,
    # which stays where nothing reaps orphans, as in many containers.
    for _ in {1..100}; do
        [ -e "$WORK/nginx.pid" ] || return 0
        sleep 0.1
    done
    echo "error: nginx $pid did not stop" >&2
    kill -KILL "$pid" 2>/dev/null || true
    return 1
}
cleanup() {
    stop_nginx || true
    rm -rf "${WORK:?}"
}
trap cleanup EXIT
