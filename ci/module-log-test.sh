#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The limit of lines per second that requests cause in the error log, with a real nginx:
# nothing is dropped up to it, the lines over it are counted, and no count is lost.
#
#   ci/module-log-test.sh <nginx> <module.so>
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <nginx> <module.so>" >&2; exit 2; }
NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
# shellcheck source=ci/tools/nginx-instance.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools/nginx-instance.sh"

# MAX_LINES_PER_SECOND in crates/module/src/rate.rs.
MAX=500
# Lines of a request: the engine reports no more events about one request.
EACH=100

fail() {
    echo "error: $*" >&2
    exit 1
}

mkdir "$WORK/html"
echo served >"$WORK/html/index.html"
# As root, the workers run as another user, who must be able to read the page.
chmod 711 "$WORK"
chmod -R a+rX "$WORK/html"

for ((id = 1; id <= EACH; id++)); do
    echo "SecRule ARGS:limit \"@streq x\" \"id:$id,phase:1,pass,log\""
done >"$WORK/rules.conf"

# start <level of the error log> [level of the main one]: a new nginx with an empty log. Both
# are the same file. A worker that ends uses the main one.
start() {
    cat >"$WORK/nginx.conf" <<CONF
load_module $MODULE_SO;
env LLVM_PROFILE_FILE;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/error.log ${2:-$1};
events {}
http {
    error_log $WORK/error.log $1;
    access_log off;
    $TEMP_PATHS
    root $WORK/html;
    waf on;
    waf_rules_file $WORK/rules.conf;
    server { listen unix:$WORK/http.sock; }
}
CONF
    : >"$WORK/error.log"
    nginx -c "$WORK/nginx.conf"
}

# request <count>: this many requests, which nginx serves. They are sent in one piece over one
# connection, so nginx handles them in one turn of its event loop, in one second of its time.
request() {
    python3 -I - "$WORK/http.sock" "$1" <<'CLIENT' || fail "$1 requests were not all served"
import socket, sys, time

path, count = sys.argv[1], int(sys.argv[2])
get = b"GET /?limit=x HTTP/1.1\r\nHost: localhost\r\n"
for _ in range(100):
    client = socket.socket(socket.AF_UNIX)
    try:
        client.connect(path)
        break
    except OSError:
        client.close()
        time.sleep(0.1)
else:
    sys.exit("no nginx")
client.settimeout(10)
client.sendall((get + b"\r\n") * (count - 1) + get + b"Connection: close\r\n\r\n")
answer = b""
while chunk := client.recv(65536):
    answer += chunk
sys.exit(answer.count(b"HTTP/1.1 200 ") != count or answer.count(b"served\n") != count)
CLIENT
}

stop() {
    stop_nginx || fail "nginx did not stop"
    ! grep -E '\[(alert|crit|emerg)\]|exited on signal' "$WORK/error.log" ||
        fail "nginx logged the above"
}

# The lines of rules in the log, and the counts that it reports, one a line.
lines() {
    grep -c ' waf: rule matched ' "$WORK/error.log" || true
}
counts() {
    sed -nE "s/.* waf: ([0-9]+) log lines over the limit of $MAX per second were dropped.*/\1/p" \
        "$WORK/error.log"
}

# want <what> <lines> <counts, separated by spaces>
want() {
    local got
    got="$(lines)"
    [ "$got" -eq "$2" ] || fail "$1: $got lines of rules, not $2"
    got="$(counts | paste -sd ' ')"
    [ "$got" = "$3" ] || fail "$1: the counts are \"$got\", not \"$3\""
    echo "ok: $1"
}

full=$((MAX / EACH))

start warn
request "$full"
stop
want 'as many lines as the limit' "$MAX" ''

start warn
request "$((full + 1))"
want 'over the limit, before anything else is logged' "$MAX" ''
stop
want 'a quiet worker reports its count at its end' "$MAX" "$EACH"

start warn
request "$((full + 1))"
sleep 1.1
request 1
want 'the count comes with the first line of a later second' "$((MAX + EACH))" "$EACH"
[ "$(grep ' waf: ' "$WORK/error.log" | grep -A1 -m1 'were dropped' | wc -l)" -eq 2 ] ||
    fail "the count is not followed by a line of a rule"
stop
want 'and only once' "$((MAX + EACH))" "$EACH"

# Over several seconds: every line is written or counted.
start warn
sent=0
for _ in 1 2 3; do
    for _ in 1 2 3 4; do
        request "$((full + 2))"
        sent=$((sent + (full + 2) * EACH))
    done
    sleep 1.1
done
stop
dropped=0
for count in $(counts); do
    dropped=$((dropped + count))
done
[ "$dropped" -gt 0 ] || fail "a flood: nothing was dropped"
[ "$(($(lines) + dropped))" -eq "$sent" ] ||
    fail "a flood: $(lines) lines and $dropped dropped are not $sent"
# The time in front of a line is the time that the limit goes by.
busiest="$(grep ' waf: rule matched ' "$WORK/error.log" | cut -c1-19 | uniq -c |
    sort -rn | awk 'NR == 1 { print $1 }')"
[ "$busiest" -le "$MAX" ] || fail "a flood: $busiest lines in one second"
echo "ok: a flood of $sent lines: $(lines) written, $dropped dropped, at most $busiest a second"

# A main log that takes only more severe lines gets the count too.
start warn crit
request "$((full + 1))"
stop_nginx || fail "nginx did not stop"
want 'the count at the end, with a main log at level crit' "$MAX" "$EACH"

# Lines that the log does not take are no lines: they take no place and are not counted.
start error
request "$((full + 1))"
stop
want 'a level that the log does not take' 0 ''
