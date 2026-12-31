#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Requests that rules refuse, against a real nginx with the module: what the client gets, the
# one line about it in the error log, and that neither a backend nor a content handler sees
# the request. ci/module-live-test.sh runs it.
#
#   ci/module-refuse-test.sh <nginx> <module.so>
#
# nginx needs http_v2, http_addition, http_auth_request and http_dav.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <nginx> <module.so>" >&2; exit 2; }
NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
# shellcheck source=ci/tools/nginx-instance.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools/nginx-instance.sh"

fail() {
    echo "error: $*" >&2
    exit 1
}

# --- configuration ---------------------------------------------------------------------

mkdir "$WORK/etc" "$WORK/html" "$WORK/html/blocked" "$WORK/dav"
echo page >"$WORK/html/page.html"
echo own page >"$WORK/html/403.html"
echo own page >"$WORK/html/blocked/index.html"
# As root, the workers run as another user, who must be able to use these.
chmod 711 "$WORK"
chmod -R a+rX "$WORK/html"
chmod 777 "$WORK/dav"

cat >"$WORK/etc/rules" <<'RULES'
SecRule ARGS:q "@contains fixture-deny" "id:1,phase:1,deny,log"
SecRule ARGS:q "@contains teapot" "id:2,phase:1,deny,status:418,nolog"
SecRule ARGS:q "@contains late" "id:3,phase:2,deny,log"
SecRule ARGS:q "@streq drop" "id:4,phase:1,drop,nolog"
SecRule ARGS:to "@unconditionalMatch" "id:5,phase:1,redirect:'%{ARGS.to}',nolog"
SecRule ARGS:q "@streq moved" "id:6,phase:1,status:301,redirect:'http://other.test/',nolog"
SecRule ARGS:q "@streq empty" "id:7,phase:1,deny,status:204,nolog"
SecRule ARGS:q "@streq fine" "id:8,phase:1,deny,status:200,nolog"
SecRule ARGS:q "@streq fixture-log" "id:9,phase:1,pass,log"
RULES
# Another file than the others: rules that refuse everything.
printf 'SecRuleEngine On\nSecAction "id:100,phase:1,deny,status:410,nolog"\n' >"$WORK/etc/strict.conf"
for mode in On DetectionOnly Off; do
    printf 'SecRuleEngine %s\nInclude rules\n' "$mode" >"$WORK/etc/$mode.conf"
done
cp "$WORK/etc/rules" "$WORK/etc/unset.conf"

cat >"$WORK/etc/nginx.conf" <<CONF
load_module $MODULE_SO;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events {}
http {
    $TEMP_PATHS
    log_format short '\$status \$request_uri';
    access_log off;
    root $WORK/html;

    server {
        listen unix:$WORK/http.sock;
        http2 on;
        waf on;
        waf_rules_file On.conf;
        location / { }
        location /proxy { proxy_pass http://unix:$WORK/up.sock; }
        location /dav/ { alias $WORK/dav/; dav_methods DELETE; }
        location /detect { waf_rules_file DetectionOnly.conf; proxy_pass http://unix:$WORK/up.sock; }
        location /off { waf_rules_file Off.conf; proxy_pass http://unix:$WORK/up.sock; }
        location /own/ { error_page 403 /403.html; proxy_pass http://unix:$WORK/up.sock; }
        location /own-strict/ { error_page 403 /strict/403.html; proxy_pass http://unix:$WORK/up.sock; }
        location /own-index/ { error_page 403 /blocked/; proxy_pass http://unix:$WORK/up.sock; }
        location /own-named/ { error_page 403 @named; proxy_pass http://unix:$WORK/up.sock; }
        location /own-200/ { error_page 403 =200 /403.html; proxy_pass http://unix:$WORK/up.sock; }
        location /own-away/ { error_page 403 http://other.test/blocked; proxy_pass http://unix:$WORK/up.sock; }
        location /blocked/ { waf_rules_file strict.conf; index index.html; }
        location @named { waf_rules_file strict.conf; root $WORK/html; try_files /none /403.html; }
        location /strict/ { waf_rules_file strict.conf; alias $WORK/html/; }
        # Into a location with other rules.
        location /try/ { try_files /none /strict/page.html; }
        location /try-off/ { waf off; try_files /none /strict/page.html; }
        location /try-same/ { waf_rules_file DetectionOnly.conf; try_files /none /page.html; }
        location /try-repeat/ { try_files /none /page.html; }
        location /try-own/ { try_files /none /strict-own/page.html; }
        location /strict-own/ { waf_rules_file strict.conf; error_page 410 /403.html; alias $WORK/html/; }
        location /missing/ { error_page 404 /strict/page.html; }
        location /auth/ { auth_request /allowed; proxy_pass http://unix:$WORK/up.sock; }
        location = /allowed { internal; waf_rules_file strict.conf; proxy_pass http://unix:$WORK/up.sock; }
        location /wrapped/ { alias $WORK/html/; add_before_body /strict/page.html; types { text/html html; } }
        location /unset { waf_rules_file unset.conf; proxy_pass http://unix:$WORK/up.sock; }
    }
    # The backend: it counts what it gets.
    server {
        listen unix:$WORK/up.sock;
        access_log $WORK/up.log short;
        location / { return 200 "backend\n"; }
    }
}
CONF

# --- the checks ------------------------------------------------------------------------

# req <path> <curl option>...: the body, then the status on a line of its own.
req() {
    local path="$1"
    shift
    curl -sS --globoff --max-time 10 --unix-socket "$WORK/http.sock" -w '\n%{http_code}' "$@" \
        "http://localhost$path"
}

# new_lines: what the module has logged since the last call, without what nginx adds. nginx
# itself has logged no error.
new_lines() {
    ! grep -E '\[(alert|crit|emerg)\]|exited on signal' "$WORK/error.log" >&2 || fail "nginx logged the above"
    sed -nE 's/, client: .*//; s/.* waf: (.*)/\1/p' "$WORK/error.log"
    # nginx has it open for appending.
    : >"$WORK/error.log"
}

# expect <name> <status> <text in the body> <lines in the log> <command>...
expect() {
    local name="$1" status="$2" text="$3" lines="$4" out got
    shift 4
    out="$("$@")" || fail "$name: no answer"
    [ "${out##*$'\n'}" = "$status" ] || fail "$name: not status $status: $out"
    [[ $out == *"$text"* ]] || fail "$name: no \"$text\" in: $out"
    got="$(new_lines)"
    [ "$got" = "$lines" ] || fail "$name: \"$got\" in the log, not \"$lines\""
    echo "ok: $name"
}

# backend_saw <number>: since the last call. nginx writes the line after the answer.
SEEN=0
backend_saw() {
    local now=0
    for _ in {1..20}; do
        now="$(wc -l <"$WORK/up.log")"
        [ "$((now - SEEN))" -lt "$1" ] || break
        sleep 0.1
    done
    [ "$((now - SEEN))" -eq "$1" ] || fail "the backend saw $((now - SEEN)) requests, not $1"
    SEEN="$now"
}

nginx -c "$WORK/etc/nginx.conf" 2>"$WORK/start.log" ||
    fail "nginx did not start: $(tail -n5 "$WORK/start.log")"
[ "$(get /page.html)" = page ] || fail "no answer"
new_lines >"$WORK/first.log"

echo "-- SecRuleEngine On, with a backend"
expect 'ordinary' 200 backend '' req '/proxy?q=hello'
backend_saw 1
expect 'refused' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/proxy?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/proxy?q=fixture-deny"]' req '/proxy?q=fixture-deny'
expect 'refused with a body' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/proxy?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/proxy?q=fixture-deny"]' req '/proxy?q=fixture-deny' --data a=1
expect 'refused with a status, by a rule with nolog' 418 '' \
    'refused with status 418 [rule "2"] [uri "/proxy?q=teapot"]' req '/proxy?q=teapot'
backend_saw 0
expect 'a rule of phase 2 does not refuse yet' 200 backend 'rule matched [id "3"] [uri "/proxy?q=late"]
not refused: the rule is in phase 2 [rule "3"] [uri "/proxy?q=late"]' req '/proxy?q=late'
backend_saw 1

echo "-- request argument limit"
args="$(printf 'a=1&%.0s' {1..999})a=1"
expect 'at the argument limit' 200 backend '' req "/proxy?$args"
expect 'over the argument limit' 200 backend \
    "not inspected in full [flag \"waf_arguments_limit\"] [uri \"/proxy?${args:0:393}...\"]" \
    req "/proxy?$args&b=2"
backend_saw 2

echo "-- SecRuleEngine On, with a content handler"
expect 'a file, ordinary' 200 page '' req '/page.html?q=hello'
expect 'a file, refused' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/page.html?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/page.html?q=fixture-deny"]' req '/page.html?q=fixture-deny'
echo x >"$WORK/dav/file"
expect 'DELETE, refused' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/dav/file?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/dav/file?q=fixture-deny"]' req '/dav/file?q=fixture-deny' -X DELETE
[ -e "$WORK/dav/file" ] || fail "the refused DELETE has removed the file"
expect 'DELETE, ordinary' 204 '' '' req '/dav/file' -X DELETE
[ ! -e "$WORK/dav/file" ] || fail "the ordinary DELETE did nothing"

echo "-- drop"
# closed <status of curl> <curl option>...: the client gets no answer.
closed() {
    local want="$1" status=0
    shift
    req '/proxy?q=drop' "$@" >"$WORK/closed" 2>/dev/null || status=$?
    echo "curl $status, status $(tail -n1 "$WORK/closed")"
    [ "$status" -ne "$want" ] || echo closed
}
dropped='refused with status 444 [rule "4"] [uri "/proxy?q=drop"]'
# 52 is an empty answer, 92 a reset stream.
expect 'drop' closed 'status 000' "$dropped" closed 52
expect 'drop with a body' closed 'status 000' "$dropped" closed 52 --data a=1
expect 'drop, HTTP/2' closed 'status 000' "$dropped" closed 92 --http2-prior-knowledge
backend_saw 0

echo "-- redirect"
location() { req "$@" -D - -o /dev/null; }
expect 'a fixed address, with its own status' 301 $'\nLocation: http://other.test/\r' \
    'refused with status 301 [rule "6"] [uri "/proxy?q=moved"]' location '/proxy?q=moved'
expect 'the address from the request' 302 $'\nLocation: http://other.test/a b\r' \
    'refused with status 302 [rule "5"] [uri "/proxy?to=http://other.test/a%20b"]' \
    location '/proxy?to=http://other.test/a%20b'
expect 'a path, with the host before it' 302 $'\nLocation: http://localhost/a?b\r' \
    'refused with status 302 [rule "5"] [uri "/proxy?to=/a?b"]' location '/proxy?to=/a?b'
expect 'HTTP/2' 302 $'\nlocation: http://other.test/a\r' \
    'refused with status 302 [rule "5"] [uri "/proxy?to=http://other.test/a"]' \
    location '/proxy?to=http://other.test/a' --http2-prior-knowledge
# not_sent <name> <reason> <uri in the log> <curl option>...: 403, and no header of the client.
not_sent() {
    local name="$1" reason="$2" uri="$3"
    expect "$name" 403 'HTTP/1.1 403 Forbidden' \
        "refused with status 403 [rule \"5\"] [redirect not sent \"$reason\"] [uri \"$uri\"]" \
        location "$uri"
    ! location "$uri" | grep -iE '^location:' >&2 || fail "$name: the above is in the answer"
    new_lines >"$WORK/again"
}
# Control bytes are checked directly in crates/module/tests/request.rs.
not_sent 'nothing' 'the address is empty' '/proxy?to='
long="$(head -c 2047 /dev/zero | tr '\0' a)"
cut="/proxy?to=/${long:0:389}..."
expect 'the longest address' 302 "Location: http://localhost/$long"$'\r' \
    "refused with status 302 [rule \"5\"] [uri \"$cut\"]" location "/proxy?to=/$long"
expect 'one byte more' 403 'HTTP/1.1 403 Forbidden' \
    "refused with status 403 [rule \"5\"] [redirect not sent \"the address is too long\"] [uri \"$cut\"]" \
    location "/proxy?to=/a$long"
backend_saw 0

echo "-- other statuses"
expect 'a status without a body' 204 'HTTP/1.1 204 No Content' \
    'refused with status 204 [rule "7"] [uri "/proxy?q=empty"]' location '/proxy?q=empty'
expect 'status 200 is not a refusal' 403 '403 Forbidden' \
    'refused with status 403 [rule "8"] [uri "/proxy?q=fine"]' req '/proxy?q=fine'

echo "-- error pages: one refusal for a request, also where the page has other rules"
for name in own own-strict own-index own-named; do
    expect "error_page, $name" 403 'own page' "rule matched [id \"1\"] [uri \"/$name/?q=fixture-deny\"]
refused with status 403 [rule \"1\"] [uri \"/$name/?q=fixture-deny\"]" req "/$name/?q=fixture-deny"
done
expect 'error_page with status 200' 200 'own page' 'rule matched [id "1"] [uri "/own-200/?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/own-200/?q=fixture-deny"]' req '/own-200/?q=fixture-deny'
expect 'error_page with an address' 302 $'\nLocation: http://other.test/blocked\r' \
    'rule matched [id "1"] [uri "/own-away/?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/own-away/?q=fixture-deny"]' location '/own-away/?q=fixture-deny'
expect 'error_page for a POST' 403 'own page' 'rule matched [id "1"] [uri "/own-strict/?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/own-strict/?q=fixture-deny"]' req '/own-strict/?q=fixture-deny' --data a=1
backend_saw 0

echo "-- internal redirects: each file of rules sees the request once"
gone() { echo "refused with status 410 [rule \"100\"] [uri \"$1\"]"; }
expect 'try_files into stricter rules' 410 '410 Gone' "$(gone /try/x)" req /try/x
expect 'the same with a body' 410 '410 Gone' "$(gone /try/x)" req /try/x --data a=1
expect 'from waf off into rules' 410 '410 Gone' "$(gone /try-off/x)" req /try-off/x
expect 'into stricter rules with an own page' 410 'own page' "$(gone /try-own/x)" req /try-own/x
expect 'the error page of a missing file has stricter rules' 410 '410 Gone' \
    "$(gone /missing/x)" req /missing/x
expect 'from detection into On' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/try-same/?q=fixture-deny"]
rule matched [id "1"] [uri "/try-same/?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/try-same/?q=fixture-deny"]' req '/try-same/?q=fixture-deny'
expect 'an ordinary request there' 200 page '' req '/try-same/?q=hello'
expect 'the same rules run once' 200 page 'rule matched [id "9"] [uri "/try-repeat/?q=fixture-log"]' \
    req '/try-repeat/?q=fixture-log'

echo "-- subrequests: rules refuse the request, never a part of it"
expect 'auth_request, ordinary' 200 backend '' req /auth/x
backend_saw 2
expect 'auth_request, refused' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/auth/x?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/auth/x?q=fixture-deny"]' req '/auth/x?q=fixture-deny'
backend_saw 0
expect 'a page before the page' 200 $'page\npage' '' req /wrapped/page.html
expect 'the same, refused' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/wrapped/page.html?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/wrapped/page.html?q=fixture-deny"]' req '/wrapped/page.html?q=fixture-deny'

echo "-- HEAD"
# curl fails when there is a body behind the headers, or when it waits for one.
head_twice() {
    curl -sS --max-time 10 --unix-socket "$WORK/http.sock" -I -w '%{num_connects} %{http_code}\n' \
        "http://localhost$1" "http://localhost$1"
}
for name in proxy own/; do
    line="rule matched [id \"1\"] [uri \"/$name?q=fixture-deny\"]
refused with status 403 [rule \"1\"] [uri \"/$name?q=fixture-deny\"]"
    expect "HEAD, two on one connection, /$name" '0 403' 'HTTP/1.1 403 Forbidden' "$line
$line" head_twice "/$name?q=fixture-deny"
done
backend_saw 0

echo "-- connections"
# An ordinary request goes on over the connection of a refused one, whose body nobody read.
goes_on() {
    curl -sS --max-time 10 --unix-socket "$WORK/http.sock" -w '%{num_connects} %{http_code}\n' \
        --data a=1 'http://localhost/proxy?q=fixture-deny' 'http://localhost/proxy?q=hello'
}
expect 'keep-alive after a refusal' '0 200' backend 'rule matched [id "1"] [uri "/proxy?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/proxy?q=fixture-deny"]' goes_on
backend_saw 1
baseline="$(settled_fds 0)"
for _ in {1..20}; do
    req '/proxy?q=fixture-deny' >"$WORK/many"
    req '/own-strict/?q=fixture-deny' --data a=1 >"$WORK/many"
    req '/proxy?to=/a' >"$WORK/many"
    closed 52 >"$WORK/many"
    closed 92 --http2-prior-knowledge >"$WORK/many"
done
now="$(settled_fds "$baseline")"
[ "$now" -eq "$baseline" ] || fail "$now open descriptors after 100 refusals, $baseline before"
echo "ok: 100 refusals leave the $baseline open descriptors"
new_lines >"$WORK/many"
[ "$(grep -c '^refused with ' "$WORK/many")" -eq 100 ] || fail "not one line for each of 100 refusals"
backend_saw 0

echo "-- other modes"
expect 'DetectionOnly' 200 backend 'rule matched [id "1"] [uri "/detect?q=fixture-deny"]' req '/detect?q=fixture-deny'
expect 'no SecRuleEngine' 200 backend 'rule matched [id "1"] [uri "/unset?q=fixture-deny"]' req '/unset?q=fixture-deny'
expect 'Off' 200 backend '' req '/off?q=fixture-deny'
backend_saw 3

stop_nginx
[ -z "$(new_lines)" ] || fail "a line in the log that no request explains"
echo "== refusals: all as expected"
