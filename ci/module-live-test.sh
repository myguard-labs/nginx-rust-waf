#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Requests against a real nginx with the module, each with the status, the body and the rule
# ids it must give. An event is a line in the error log with [id "N"].
#
#   ci/module-live-test.sh <nginx> <module.so> <directory of the CRS> serve|detect
#
# serve   checks status and body only.
# detect  checks the ids too. It goes on after a failure and lists every one.
#
# nginx needs http_v2 and http_addition. Cases marked "step c" are about request bodies.
set -euo pipefail

[ "$#" -eq 4 ] || { echo "usage: $0 <nginx> <module.so> <crs directory> serve|detect" >&2; exit 2; }
NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
CRS="$(realpath -e -- "$3")"
MODE="$4"
[ "$MODE" = serve ] || [ "$MODE" = detect ] || { echo "error: no mode $MODE" >&2; exit 2; }
TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")/tools" && pwd)"
# shellcheck source=ci/tools/nginx-instance.sh
source "$TOOLS/nginx-instance.sh"

die() {
    echo "error: $*" >&2
    exit 1
}

configured="$("$NGINX" -V 2>&1)"
for module in http_v2_module http_addition_module; do
    [[ $configured == *"--with-$module"* ]] || die "nginx was not configured with --with-$module"
done

FAILED=0
CASES=0

# Attacks in a body: no event yet, because the module does not read bodies. A case in this
# list that does give one is red, so the change that reads them has to take it out.
declare -A SILENT=(
    ['step c: form, attack']=1
    ['step c: JSON, attack']=1
    ['step c: multipart field, attack']=1
    ['step c: multipart file name, attack']=1
    ['step c: HTTP/2 form, attack']=1
    ['step c: split body, attack across the split']=1
    ['step c: split chunked body, attack across the split']=1
    ['step c: temporary file, attack at the end']=1
)

# --- configuration ---------------------------------------------------------------------

mkdir "$WORK/etc" "$WORK/html" "$WORK/html/dir" "$WORK/html/try" "$WORK/files"
for name in page index before after fallback; do
    echo "$name" >"$WORK/html/$name.html"
done
echo "page" >"$WORK/html/wrapped.html"
echo "custom 404" >"$WORK/html/404.html"
echo "custom 403" >"$WORK/html/403.html"
# Nobody can log in: the 401 is what is tested.
echo 'nobody:!' >"$WORK/etc/htpasswd"
# As root, the workers run as another user, who must be able to read these.
chmod 711 "$WORK"
chmod -R a+rX "$WORK/html" "$WORK/etc"

cat >"$WORK/etc/rules.conf" <<'RULES'
SecRule REQUEST_HEADERS:Content-Type "@contains json" "id:900,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule ARGS_GET "@contains attackquery" "id:1001,phase:1,pass,log"
SecRule REQUEST_HEADERS:X-Test "@contains attackheader" "id:1002,phase:1,pass,log"
SecRule ARGS_POST "@contains attackbody" "id:1003,phase:2,pass,log"
SecRule FILES "@contains attackfile" "id:1004,phase:2,pass,log"
RULES
printf 'Include %s/crs-setup.conf.example\nInclude %s/rules/*.conf\n' "$CRS" "$CRS" >"$WORK/etc/crs.conf"

SOCK="$WORK/http.sock"
CRS_SOCK="$WORK/crs.sock"
PROXY="proxy_pass http://unix:$WORK/up.sock;"
cat >"$WORK/etc/nginx.conf" <<CONF
load_module $MODULE_SO;
worker_processes 2;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events {}
http {
    $TEMP_PATHS
    log_format short '\$status \$uri';
    access_log $WORK/access.log short;
    root $WORK/html;
    types { text/html html; }

    server {
        listen unix:$SOCK;
        http2 on;
        waf on;
        waf_rules_file rules.conf;
        client_body_buffer_size 8k;
        client_max_body_size 64k;

        location / { index index.html; }
        location = /wrapped.html { add_before_body /before.html; add_after_body /after.html; }
        location = /any-allowed.html { satisfy any; allow all; alias $WORK/html/page.html; }
        location = /any-denied.html {
            satisfy any;
            deny all;
            auth_basic "test";
            auth_basic_user_file htpasswd;
            alias $WORK/html/page.html;
        }
        location = /forbidden.html { deny all; error_page 403 /403.html; }
        location /missing { error_page 404 /404.html; }
        location /try/ { try_files \$uri /fallback.html; }
        location /proxy { $PROXY }
        location /post { $PROXY }
    }
    server {
        listen unix:$CRS_SOCK;
        waf on;
        waf_rules_file crs.conf;
    }
    server {
        listen unix:$WORK/up.sock;
        location / { return 200 "backend \$content_length\n"; }
    }
}
CONF

# --- the checks ------------------------------------------------------------------------

# log_lines: the number of lines in the error log.
log_lines() {
    wc -l <"$WORK/error.log"
}

# ids_since <log> <lines before>: the rule ids of the new events, sorted, on one line.
ids_since() {
    tail -n "+$(($2 + 1))" "$1" | grep -oE '\[id "[0-9]+"\]' | grep -oE '[0-9]+' | sort -n |
        paste -sd ' ' - || true
}

# ids_match <expected> <seen>: "" is no event, "+N" is at least rule N, else exactly these.
ids_match() {
    case "$1" in
        +*) [[ " $2 " == *" ${1#+} "* ]] ;;
        *) [ "$1" = "$2" ] ;;
    esac
}

# judge <status> <body> <expected status> <expected body, a pattern>: prints what differs.
judge() {
    [ "$1" = "$3" ] || { echo "status $1, not $3"; return 1; }
    # shellcheck disable=SC2053  # the right side is a pattern
    [[ $2 == $4 ]] || { echo "body \"${2:0:200}\", not \"$4\""; return 1; }
}

report() { # <name> <what is wrong, or nothing>
    CASES=$((CASES + 1))
    if [ -z "$2" ]; then
        echo "ok: $1"
        return
    fi
    echo "RED: $1: $2"
    FAILED=$((FAILED + 1))
    [ "$MODE" = detect ] || die "stopped at the first failure"
}

# check_ids <expected> <lines before>: prints what differs. Only detect looks.
check_ids() {
    local seen=""
    [ "$MODE" = detect ] || return 0
    # A line can be written just after the answer.
    for _ in {1..10}; do
        seen="$(ids_since "$WORK/error.log" "$2")"
        ! ids_match "$1" "$seen" || return 0
        [ -n "$1" ] || break
        sleep 0.1
    done
    echo "ids \"$seen\", not \"$1\""
    return 1
}

# expect <name> <status> <body pattern> <ids> <command>...: the command prints the body and
# then the status on a line of its own.
expect() {
    local name="$1" status="$2" body="$3" ids="$4" out before wrong
    shift 4
    if [ -n "${SILENT[$name]:-}" ]; then
        ids=""
        unset "SILENT[$name]"
        name="$name (listed as silent)"
    fi
    before="$(log_lines)"
    if ! out="$("$@")"; then
        report "$name" "the request failed"
        return
    fi
    # The body of $(...) has lost its last line breaks; the patterns are written without.
    local got="${out##*$'\n'}" text=""
    [[ $out != *$'\n'* ]] || text="${out%$'\n'*}"
    while [[ $text == *$'\n' ]]; do text="${text%$'\n'}"; done
    text="${text//$'\r'/}"
    wrong="$(judge "$got" "$text" "$status" "$body")" || { report "$name" "$wrong"; return; }
    wrong="$(check_ids "$ids" "$before")" || true
    report "$name" "$wrong"
}

# req <socket> <path> <curl option>...
req() {
    local socket="$1" path="$2"
    shift 2
    curl -sS --max-time 10 --unix-socket "$socket" -w '\n%{http_code}' "$@" "http://localhost$path"
}
get_() { req "$SOCK" "$@"; }
crs_() { req "$CRS_SOCK" "$@"; }
h2_() { # also proves that it was HTTP/2
    local out
    out="$(req "$SOCK" "$@" --http2-prior-knowledge -w '\n%{http_version}\n%{http_code}')" || return 1
    [[ $out == *$'\n2\n'* ]] || { echo "not HTTP/2: $out" >&2; return 1; }
    echo "${out%$'\n2\n'*}"
    echo "${out##*$'\n'}"
}
client() { python3 -I "$TOOLS/live-client.py" "$@"; }

# What the checks cannot fail proves nothing.
selftest() {
    local log="$WORK/selftest.log"
    printf 'one [id "7"]\nx [id "1002"] y\nz [id "1001"]\n' >"$log"
    [ "$(ids_since "$log" 1)" = "1001 1002" ] || die "selftest: ids are not read from the log"
    ids_match "+1002" "1001 1002" || die "selftest: a present id is missed"
    ! ids_match "1001" "" || die "selftest: a missing event passes"
    ! ids_match "" "1001" || die "selftest: an unexpected event passes"
    ! ids_match "1001" "1001 1001" || die "selftest: a double event passes"
    judge 200 page 200 page >/dev/null || die "selftest: a right answer fails"
    ! judge 404 page 200 page >/dev/null || die "selftest: a wrong status passes"
    ! judge 200 other 200 page >/dev/null || die "selftest: a wrong body passes"
}
selftest

# --- start -----------------------------------------------------------------------------

: >"$WORK/error.log"
output="$(nginx -c "$WORK/etc/nginx.conf" -t 2>&1)" || die "nginx -t: $output"
if grep -E "waf: $WORK/etc/rules.conf" <<<"$output"; then
    die "a rule of the test was skipped"
fi
if grep -E 'rule 930120 skipped' <<<"$output"; then
    die "the CRS rule of the test was skipped"
fi
nginx -c "$WORK/etc/nginx.conf" 2>"$WORK/start.log" ||
    die "nginx did not start: $(tail -n5 "$WORK/start.log")"
for _ in {1..100}; do
    [ -S "$SOCK" ] && [ -s "$WORK/nginx.pid" ] && break
    sleep 0.1
done

echo "== mode $MODE"
echo "-- a query, and ordinary requests"
expect 'ordinary request' 200 page '' get_ '/page.html?q=hello'
expect 'query attack' 200 page 1001 get_ '/page.html?q=attackquery'
expect 'proxied, ordinary' 200 'backend ' '' get_ '/proxy?q=hello'
expect 'proxied, query attack' 200 'backend ' 1001 get_ '/proxy?q=attackquery'

echo "-- redirects, error pages, access and subrequests: one event for one request"
expect 'redirect to the directory, ordinary' 301 '*301 Moved Permanently*' '' get_ '/dir?q=hello'
expect 'redirect to the directory, attack' 301 '*301 Moved Permanently*' 1001 get_ '/dir?q=attackquery'
expect 'internal redirect to the index, attack' 200 index 1001 get_ '/?q=attackquery'
expect 'error_page for a missing file, ordinary' 404 'custom 404' '' get_ '/missing?q=hello'
expect 'error_page for a missing file, attack' 404 'custom 404' 1001 get_ '/missing?q=attackquery'
expect 'error_page for a denied request, attack' 403 'custom 403' 1001 get_ '/forbidden.html?q=attackquery'
expect 'satisfy any, allowed, ordinary' 200 page '' get_ '/any-allowed.html'
expect 'satisfy any, allowed, attack' 200 page 1001 get_ '/any-allowed.html?q=attackquery'
expect 'satisfy any, denied, ordinary stays denied' 401 '*401 Authorization Required*' '' get_ '/any-denied.html'
expect 'satisfy any, denied, attack stays denied' 401 '*401 Authorization Required*' 1001 get_ '/any-denied.html?q=attackquery'
expect 'try_files fallback, ordinary' 200 fallback '' get_ '/try/none?q=hello'
expect 'try_files fallback, attack' 200 fallback 1001 get_ '/try/none?q=attackquery'
expect 'subrequests, ordinary' 200 $'before\npage\nafter' '' get_ '/wrapped.html'
expect 'subrequests, attack' 200 $'before\npage\nafter' 1001 get_ '/wrapped.html?q=attackquery'

echo "-- headers"
expect 'repeated headers, ordinary' 200 page '' get_ /page.html -H 'X-Test: a' -H 'X-Test: b'
expect 'repeated headers, attack in the second' 200 page 1002 get_ /page.html -H 'X-Test: a' -H 'X-Test: attackheader'
expect 'repeated headers, attack in the first' 200 page 1002 get_ /page.html -H 'X-Test: attackheader' -H 'X-Test: b'

echo "-- HTTP/2"
expect 'HTTP/2, ordinary' 200 page '' h2_ '/page.html?q=hello'
expect 'HTTP/2, query attack' 200 page 1001 h2_ '/page.html?q=attackquery'
expect 'HTTP/2, repeated headers' 200 page 1002 h2_ /page.html -H 'X-Test: a' -H 'X-Test: attackheader'

# Three requests on one connection: only the first makes one.
keepalive() {
    local out
    out="$(curl -sS --max-time 10 --unix-socket "$SOCK" -w '%{num_connects} %{http_code}\n' \
        'http://localhost/page.html?q=attackquery' 'http://localhost/page.html?q=hello' \
        'http://localhost/page.html?q=attackquery')" || return 1
    echo "$out"
    echo 200
}
echo "-- keep-alive and concurrency"
expect 'keep-alive, three requests on one connection' 200 \
    $'page\n1 200\npage\n0 200\npage\n0 200' '1001 1001' keepalive

# Twenty at the same time, every other one an attack.
concurrent() {
    local i pids=() failed=0
    for i in {1..20}; do
        if ((i % 2)); then query=attackquery; else query=hello; fi
        req "$SOCK" "/proxy?q=$query" >"$WORK/files/c$i" &
        pids+=("$!")
    done
    for i in "${pids[@]}"; do wait "$i" || failed=1; done
    [ "$failed" -eq 0 ] || return 1
    for i in {1..20}; do
        [ "$(cat "$WORK/files/c$i")" = $'backend \n\n200' ] || return 1
    done
    echo all
    echo 200
}
expect 'concurrent requests' 200 all "$(printf '1001 %.0s' {1..9})1001" concurrent

echo "-- the pinned CRS"
expect 'CRS, ordinary' 200 page '' crs_ '/page.html?file=notes.txt'
expect 'CRS, path to a system file' 200 page +930120 crs_ '/page.html?file=/etc/passwd'

# --- step c: request bodies ------------------------------------------------------------

# fds: open descriptors of all workers.
fds() {
    local pid pids total=0
    read -ra pids <<<"$(cat "/proc/$(cat "$WORK/nginx.pid")/task/"*/children)"
    for pid in "${pids[@]}"; do
        total=$((total + $(find "/proc/$pid/fd" -mindepth 1 | wc -l)))
    done
    echo "$total"
}
# settled_fds <count>: waits for this many, prints what there is.
settled_fds() {
    local now=0
    for _ in {1..100}; do
        now="$(fds)"
        [ "$now" -ne "$1" ] || break
        sleep 0.1
    done
    echo "$now"
}
sleep 0.5
baseline="$(fds)"
# The count must see a connection that stays open.
python3 -I -c 'import socket,sys,time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.send(b"GET "); time.sleep(3)' "$SOCK" &
holder=$!
for _ in {1..20}; do
    [ "$(fds)" -eq "$baseline" ] || break
    sleep 0.1
done
[ "$(fds)" -gt "$baseline" ] || die "selftest: an open connection is not counted"
wait "$holder"
[ "$(settled_fds "$baseline")" -eq "$baseline" ] || die "the workers did not return to $baseline descriptors"

echo "-- step c: body forms"
form='Content-Type: application/x-www-form-urlencoded'
post_() { req "$SOCK" /post "$@"; }
expect 'step c: form, ordinary' 200 'backend 11' '' post_ -H "$form" --data-binary 'a=1&b=hello'
expect 'step c: form, attack' 200 'backend 16' 1003 post_ -H "$form" --data-binary 'a=1&b=attackbody'
expect 'step c: JSON, ordinary' 200 'backend 13' '' post_ -H 'Content-Type: application/json' --data-binary '{"b":"hello"}'
expect 'step c: JSON, attack' 200 'backend 18' 1003 post_ -H 'Content-Type: application/json' --data-binary '{"b":"attackbody"}'
echo content >"$WORK/files/upload"
expect 'step c: multipart field, ordinary' 200 'backend [0-9]*' '' post_ -F b=hello
expect 'step c: multipart field, attack' 200 'backend [0-9]*' 1003 post_ -F b=attackbody
expect 'step c: multipart file name, attack' 200 'backend [0-9]*' 1004 post_ -F "f=@$WORK/files/upload;filename=attackfile.txt"
expect 'step c: HTTP/2 form, attack' 200 'backend 12' 1003 h2_ /post -H "$form" --data-binary 'b=attackbody'

head="POST /post HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n$form\r\n"
echo "-- step c: a body split over reads"
expect 'step c: split body, ordinary' 200 'backend 7' '' \
    client raw "$SOCK" "${head}Content-Length: 7\r\n\r\nb=he" 'llo'
expect 'step c: split body, attack across the split' 200 'backend 12' 1003 \
    client raw "$SOCK" "${head}Content-Length: 12\r\n\r\nb=atta" 'ckbody'
expect 'step c: split chunked body, attack across the split' 200 'backend 12' 1003 \
    client raw "$SOCK" "${head}Transfer-Encoding: chunked\r\n\r\n6\r\nb=atta\r\n" '6\r\nckbody\r\n0\r\n\r\n'

echo "-- step c: a body in a temporary file"
filler="$(head -c 32768 /dev/zero | tr '\0' a)"
printf 'a=%s&b=hello' "$filler" >"$WORK/files/large-ordinary"
printf 'a=%s&b=attackbody' "$filler" >"$WORK/files/large-attack"
buffered() { grep -c 'request body is buffered to a temporary file' "$WORK/error.log" || true; }
before="$(buffered)"
expect 'step c: temporary file, ordinary' 200 'backend 32778' '' post_ -H "$form" --data-binary "@$WORK/files/large-ordinary"
expect 'step c: temporary file, attack at the end' 200 'backend 32783' 1003 post_ -H "$form" --data-binary "@$WORK/files/large-attack"
[ "$(($(buffered) - before))" -eq 2 ] || die "the large bodies did not go to a temporary file"

echo "-- step c: bodies that nginx refuses or that do not arrive"
expect 'step c: over the size limit, by its length' 413 '*413 Request Entity Too Large*' '' \
    client raw "$SOCK" "${head}Content-Length: 70000\r\n\r\nb=hello"
printf '11170\r\nb=%s' "$(head -c 69998 /dev/zero | tr '\0' a)" >"$WORK/files/large-chunk"
expect 'step c: over the size limit, chunked' 413 '*413 Request Entity Too Large*' '' \
    client raw "$SOCK" "${head}Transfer-Encoding: chunked\r\n\r\n" "@$WORK/files/large-chunk" '\r\n0\r\n\r\n'
expect 'step c: a bad chunk' 400 '*400 Bad Request*' '' \
    client raw "$SOCK" "${head}Transfer-Encoding: chunked\r\n\r\n" 'zz\r\nhello\r\n'

# gone <command>...: for a client that gets no answer. The status is from the access log.
gone() {
    local lines line=""
    lines="$(wc -l <"$WORK/access.log")"
    "$@" || return 1
    for _ in {1..50}; do
        line="$(tail -n "+$((lines + 1))" "$WORK/access.log" | grep -m1 ' /post$')" && break
        sleep 0.1
    done
    echo "${line%% *}"
}
expect 'step c: a client that leaves' 400 '' '' \
    gone client raw "$SOCK" --leave "${head}Content-Length: 100\r\n\r\nb=hello"
expect 'step c: a short HTTP/2 body' 400 '' '' gone client h2-short "$SOCK" /post 100 b=hello

now="$(settled_fds "$baseline")"
wrong=""
[ "$now" -eq "$baseline" ] || wrong="$now open descriptors, $baseline before"
report "step c: open descriptors are back at $baseline" "$wrong"
expect 'still served after the bodies' 200 page '' get_ /page.html

# --- reload ----------------------------------------------------------------------------

echo "-- reload while requests run"
# Forty requests, one after another, every other one an attack; no retry.
stream() {
    local i out query
    for i in {1..40}; do
        if ((i % 2)); then query=attackquery; else query=hello; fi
        out="$(req "$SOCK" "/proxy?q=$query")" || return 1
        [ "$out" = $'backend \n\n200' ] || return 1
        : >"$WORK/files/sent$i"
        sleep 0.05
    done
}
reloading() {
    local i pid master
    master="$(cat "$WORK/nginx.pid")"
    stream &
    pid=$!
    for i in 5 15 25; do
        for _ in {1..300}; do
            [ -e "$WORK/files/sent$i" ] && break
            sleep 0.05
        done
        kill -HUP "$master"
    done
    wait "$pid" || return 1
    echo all
    echo 200
}
starts="$(grep -c 'start worker process ' "$WORK/error.log")"
expect 'reload while requests run' 200 all "$(printf '1001 %.0s' {1..19})1001" reloading
[ "$(grep -c 'start worker process ' "$WORK/error.log")" -gt "$starts" ] || die "nginx did not reload"

stop_nginx
if grep -E '\[(alert|crit|emerg)\]|exited on signal' "$WORK/error.log"; then
    die "nginx logged the above"
fi
[ "${#SILENT[@]}" -eq 0 ] || die "no such case, but listed as silent: ${!SILENT[*]}"
echo "== mode $MODE: $CASES cases, $FAILED red"
[ "$FAILED" -eq 0 ]
