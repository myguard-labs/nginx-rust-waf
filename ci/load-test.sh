#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Loads the module into nginx and serves one request. Then shows that the same check
# fails, with nginx's own reason, for two broken modules.
#
#   ci/load-test.sh <nginx> <module.so>
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <nginx> <module.so>" >&2; exit 2; }
NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
# Short, because a Unix socket path has a length limit.
WORK="$(mktemp -d /tmp/load-test.XXXXXX)"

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

write_conf() {
    cat >"$WORK/nginx.conf" <<CONF
load_module $1;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events {}
http {
    access_log off;
    client_body_temp_path $WORK/client_body;
    proxy_temp_path $WORK/proxy;
    fastcgi_temp_path $WORK/fastcgi;
    uwsgi_temp_path $WORK/uwsgi;
    scgi_temp_path $WORK/scgi;
    server {
        listen unix:$WORK/http.sock;
        location / {
            return 200 "served\n";
        }
    }
}
CONF
}

# check_module <module.so>: nginx -t, start, one request, stop. Prints nginx's error.
check_module() {
    local body children maps=""
    write_conf "$1"
    "$NGINX" -p "$WORK" -e "$WORK/error.log" -c "$WORK/nginx.conf" -t || return 1
    "$NGINX" -p "$WORK" -e "$WORK/error.log" -c "$WORK/nginx.conf" || return 1
    body="$(curl -sS --fail --max-time 10 --retry 20 --retry-delay 1 --retry-all-errors \
        --unix-socket "$WORK/http.sock" http://localhost/)" || return 1
    [ "$body" = served ] || { echo "error: unexpected body: $body" >&2; return 1; }
    # A worker must have the module mapped, or the request proves nothing about it.
    children="$(cat "/proc/$(cat "$WORK/nginx.pid")/task/"*/children)"
    for pid in $children; do
        maps+="$(cat "/proc/$pid/maps")"
    done
    grep -qF -- "$1" <<<"$maps" || { echo "error: no worker has $1 mapped" >&2; return 1; }
    stop_nginx || return 1
    if grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log"; then
        echo "error: nginx logged the above" >&2
        return 1
    fi
}

# must_fail <module.so> <text of nginx's error>
must_fail() {
    local output
    if output="$(check_module "$1" 2>&1)"; then
        echo "error: the load test passed with the broken module $1" >&2
        return 1
    fi
    if ! grep -E -- "$2" <<<"$output"; then
        echo "error: $1 failed, but without \"$2\":" >&2
        echo "$output" >&2
        return 1
    fi
}

check_module "$MODULE_SO"
echo "load test: ok, nginx loaded the module and served a request"

echo "negative control: a shared object without ngx_modules"
echo 'int not_a_module;' | cc -shared -fPIC -x c - -o "$WORK/no_table.so"
must_fail "$WORK/no_table.so" 'dlsym\(\) ".*no_table\.so", "ngx_modules" failed'

echo "negative control: the module with another binary signature"
cp "$MODULE_SO" "$WORK/bad_signature.so"
# The signature is a string such as "8,4,8,0011..."; change its first field.
offset="$(LC_ALL=C grep -aboE '[0-9],[0-9],[0-9],[01]{30,}' "$WORK/bad_signature.so" | head -n1)"
offset="${offset%%:*}"
[ -n "$offset" ] || { echo "error: no signature in the module" >&2; exit 1; }
printf '9' | dd of="$WORK/bad_signature.so" bs=1 seek="$offset" conv=notrunc status=none
must_fail "$WORK/bad_signature.so" 'module ".*bad_signature\.so" is not binary compatible'

echo "load test: ok, both broken modules fail it"
