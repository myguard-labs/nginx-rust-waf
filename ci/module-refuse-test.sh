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
CI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ci/tools/nginx-instance.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools/nginx-instance.sh"

fail() {
    echo "error: $*" >&2
    exit 1
}

# --- configuration ---------------------------------------------------------------------

mkdir "$WORK/etc" "$WORK/html" "$WORK/html/blocked"
mkdir -m 700 "$WORK/dav"
echo page >"$WORK/html/page.html"
echo own page >"$WORK/html/403.html"
echo own page >"$WORK/html/blocked/index.html"
# As root, the workers run as another user, who must be able to use these.
chmod 711 "$WORK"
chmod -R a+rX "$WORK/html"

cat >"$WORK/etc/rules" <<'RULES'
SecRule ARGS:skip "@streq rule" "id:99,phase:1,pass,nolog,ctl:ruleRemoveById=1"
SecRule ARGS:q "@contains fixture-deny" "id:1,phase:1,deny,log"
SecRule ARGS:q "@contains teapot" "id:2,phase:1,deny,status:418,nolog"
SecRule ARGS:q "@contains late" "id:3,phase:2,deny,log"
SecRule ARGS:q "@streq drop" "id:4,phase:1,drop,nolog"
SecRule ARGS:to "@unconditionalMatch" "id:5,phase:1,redirect:'%{ARGS.to}',nolog"
SecRule ARGS:q "@streq moved" "id:6,phase:1,status:301,redirect:'http://other.test/',nolog"
SecRule ARGS:q "@streq empty" "id:7,phase:1,deny,status:204,nolog"
SecRule ARGS:q "@streq fine" "id:8,phase:1,deny,status:200,nolog"
SecRule ARGS:q "@streq fixture-log" "id:9,phase:1,pass,log"
SecRule REQUEST_HEADERS:Content-Type "@streq application/json" "id:15,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@streq text/xml" "id:16,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule ARGS:fixture "@streq body-deny" "id:10,phase:2,deny,log"
SecRule ARGS:json.fixture "@streq body-deny" "id:11,phase:2,deny,log"
SecRule XML:/* "@contains body-deny" "id:12,phase:2,deny,log"
SecRule ARGS:fixture "@streq body-drop" "id:13,phase:2,drop,nolog"
SecRule ARGS:fixture "@streq body-moved" "id:14,phase:2,redirect:'/landing',nolog"
RULES
# Another file than the others: rules that refuse everything.
printf 'SecRuleEngine On\nSecAction "id:100,phase:1,deny,status:410,nolog"\n' >"$WORK/etc/strict.conf"
for mode in On DetectionOnly Off; do
    printf 'SecRuleEngine %s\nInclude rules\n' "$mode" >"$WORK/etc/$mode.conf"
done
cp "$WORK/etc/rules" "$WORK/etc/unset.conf"
printf 'SecRuleEngine On\nInclude %s\n' "$CI/../conf/waf-base.conf" >"$WORK/etc/body-limit.conf"
printf 'SecRuleEngine DetectionOnly\nInclude %s\n' "$CI/../conf/waf-base.conf" >"$WORK/etc/detect-limit.conf"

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
        location /file { client_body_in_file_only clean; proxy_pass http://unix:$WORK/up.sock; }
        location /unbuffered {
            proxy_request_buffering off;
            proxy_http_version 1.1;
            proxy_pass http://unix:$WORK/up.sock;
        }
        location /body-limit {
            client_max_body_size 14m;
            waf_rules_file body-limit.conf;
            proxy_pass http://unix:$WORK/up.sock;
        }
        location /detect-limit {
            client_max_body_size 14m;
            waf_rules_file detect-limit.conf;
            proxy_pass http://unix:$WORK/up.sock;
        }
        location /dav/ { alias $WORK/dav/; dav_methods DELETE PUT; }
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
        client_max_body_size 14m;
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
# A root master assigns its client-body directory to the configured worker.
if ((EUID == 0)); then
    chown --reference="$WORK/client_body" "$WORK/dav"
fi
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
expect 'phase 2 without a body' 403 '403 Forbidden' 'rule matched [id "3"] [uri "/proxy?q=late"]
refused with status 403 [rule "3"] [uri "/proxy?q=late"]' req '/proxy?q=late'
backend_saw 0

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
# closed <status of curl> <path> <curl option>...: the client gets no answer.
closed() {
    local want="$1" status=0
    shift
    req "$@" >"$WORK/closed" 2>/dev/null || status=$?
    echo "curl $status, status $(tail -n1 "$WORK/closed")"
    [ "$status" -ne "$want" ] || echo closed
}
dropped='refused with status 444 [rule "4"] [uri "/proxy?q=drop"]'
# 52 is an empty answer, 92 a reset stream.
expect 'drop' closed 'status 000' "$dropped" closed 52 '/proxy?q=drop'
expect 'drop with a body' closed 'status 000' "$dropped" closed 52 '/proxy?q=drop' --data a=1
expect 'drop, HTTP/2' closed 'status 000' "$dropped" closed 92 '/proxy?q=drop' --http2-prior-knowledge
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
pipeline() { python3 -I "$CI/tools/live-client.py" pipeline "$WORK/http.sock"; }
expect 'pipelined refusal then pass' ok ok 'rule matched [id "1"] [uri "/proxy?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/proxy?q=fixture-deny"]' pipeline
backend_saw 1
h2_refusal() { python3 -I "$CI/tools/client-cancel.py" refusal "$WORK/http.sock"; }
expect 'HTTP/2 refusal and passing stream' ok ok 'rule matched [id "1"] [uri "/proxy?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/proxy?q=fixture-deny"]' h2_refusal
backend_saw 1
baseline="$(settled_fds 0)"
for _ in {1..20}; do
    req '/proxy?q=fixture-deny' >"$WORK/many"
    req '/own-strict/?q=fixture-deny' --data a=1 >"$WORK/many"
    req '/proxy?to=/a' >"$WORK/many"
    closed 52 '/proxy?q=drop' >"$WORK/many"
    closed 92 '/proxy?q=drop' --http2-prior-knowledge >"$WORK/many"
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
expect 'per-request exclusion' 200 backend '' req '/proxy?q=fixture-deny&skip=rule'
backend_saw 1
expect 'exclusion does not persist' 403 '403 Forbidden' 'rule matched [id "1"] [uri "/proxy?q=fixture-deny"]
refused with status 403 [rule "1"] [uri "/proxy?q=fixture-deny"]' req '/proxy?q=fixture-deny'
backend_saw 0
expect 'DetectionOnly phase 2' 200 backend 'rule matched [id "3"] [uri "/detect?q=late"]' req '/detect?q=late'
expect 'DetectionOnly status' 200 backend '' req '/detect?q=teapot'
expect 'DetectionOnly drop' 200 backend '' req '/detect?q=drop'
expect 'DetectionOnly redirect' 200 backend '' req '/detect?to=/landing'
backend_saw 4

echo "-- phase 2 with a body"
body_denied() {
    local rule="$1" path="$2"
    printf 'rule matched [id "%s"] [uri "%s"]\nrefused with status 403 [rule "%s"] [uri "%s"]' \
        "$rule" "$path" "$rule" "$path"
}
form=(--data fixture=body-deny)
expect 'form refusal' 403 '403 Forbidden' "$(body_denied 10 /proxy)" req /proxy "${form[@]}"
expect 'JSON refusal' 403 '403 Forbidden' "$(body_denied 11 /proxy)" \
    req /proxy -H 'Content-Type: application/json' --data '{"fixture":"body-deny"}'
expect 'XML refusal' 403 '403 Forbidden' "$(body_denied 12 /proxy)" \
    req /proxy -H 'Content-Type: text/xml' --data '<fixture>body-deny</fixture>'
expect 'multipart refusal' 403 '403 Forbidden' "$(body_denied 10 /proxy)" req /proxy -F fixture=body-deny
expect 'file body refusal' 403 '403 Forbidden' "$(body_denied 10 /file)" req /file "${form[@]}"
expect 'chunked refusal' 403 '403 Forbidden' "$(body_denied 10 /proxy)" \
    req /proxy -H 'Transfer-Encoding: chunked' "${form[@]}"
expect 'unbuffered proxy refusal' 403 '403 Forbidden' "$(body_denied 10 /unbuffered)" \
    req /unbuffered "${form[@]}"
expect 'HTTP/2 body refusal' 403 '403 Forbidden' "$(body_denied 10 /proxy)" \
    req /proxy --http2-prior-knowledge "${form[@]}"
expect 'phase 2 drop with a body' closed 'status 000' 'refused with status 444 [rule "13"] [uri "/proxy"]' \
    closed 52 /proxy --data fixture=body-drop
expect 'phase 2 drop with a body, HTTP/2' closed 'status 000' \
    'refused with status 444 [rule "13"] [uri "/proxy"]' \
    closed 92 /proxy --http2-prior-knowledge --data fixture=body-drop
expect 'phase 2 redirect with a body' 302 $'\nLocation: http://localhost/landing\r' \
    'refused with status 302 [rule "14"] [uri "/proxy"]' location /proxy --data fixture=body-moved
expect 'phase 2 error_page' 403 'own page' "$(body_denied 10 /own-strict/)" \
    req /own-strict/ "${form[@]}"
expect 'phase 2 DAV refusal' 403 '403 Forbidden' "$(body_denied 10 /dav/body)" \
    req /dav/body -X PUT "${form[@]}"
[ ! -e "$WORK/dav/body" ] || fail 'the refused PUT created a file'
expect 'ordinary DAV request' 201 '' '' req /dav/body -X PUT --data fixture=ordinary
[ "$(cat "$WORK/dav/body")" = fixture=ordinary ] || fail 'the ordinary PUT did not write the body'
backend_saw 0

# The client sends ordinary bytes just over the module limit and under nginx's limit.
body_limit=13107200
head -c "$body_limit" /dev/zero >"$WORK/large"
octets=(-H 'Expect:' -H 'Content-Type: application/octet-stream' --data-binary "@$WORK/large")
expect 'the exact inspection size limit' 200 backend \
    'rule matched [id "200105"] [msg "No body processor for this Content-Type: no arguments read from the body"] [uri "/body-limit"]' \
    req /body-limit "${octets[@]}"
backend_saw 1
printf x >>"$WORK/large"
cut_lines='not inspected in full [flag "waf_inbound_data_error"] [uri "/body-limit"]
rule matched [id "200104"] [msg "The request body is too large to be inspected whole"] [uri "/body-limit"]
refused with status 413 [rule "200104"] [uri "/body-limit"]'
expect 'the inspection size cut reaches rule 200104' 413 '413 Request Entity Too Large' "$cut_lines" \
    req /body-limit "${octets[@]}"
backend_saw 0
expect 'DetectionOnly inspection size cut' 200 backend 'not inspected in full [flag "waf_inbound_data_error"] [uri "/detect-limit"]
rule matched [id "200104"] [msg "The request body is too large to be inspected whole"] [uri "/detect-limit"]
rule matched [id "200105"] [msg "No body processor for this Content-Type: no arguments read from the body"] [uri "/detect-limit"]' \
    req /detect-limit "${octets[@]}"
backend_saw 1

# Separate the headers and body across reads. With only the headers sent, nginx owns cleanup.
headers='POST /proxy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 17\r\n\r\n'
raw_body() { python3 -I "$CI/tools/live-client.py" raw "$WORK/http.sock" "$@"; }
expect 'body sent after the headers' 403 '403 Forbidden' "$(body_denied 10 /proxy)" \
    raw_body "$headers" fixture=body-deny
auth_headers='POST /auth/x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 17\r\n\r\n'
expect 'slow body before auth_request' 403 '403 Forbidden' "$(body_denied 10 /auth/x)" \
    raw_body "$auth_headers" fixture=body-deny
backend_saw 0
raw_body --leave "$headers" fixture=body
for _ in {1..20}; do
    grep -qF 'client prematurely closed connection' "$WORK/error.log" && break
    sleep 0.1
done
grep -qF 'client prematurely closed connection' "$WORK/error.log" || fail 'nginx did not observe the abort'
[ -z "$(new_lines)" ] || fail 'the module evaluated an aborted body'
backend_saw 0

# The abort log precedes connection finalization. Wait for its descriptor to close
# before the reload helper measures the idle worker and adds eight sockets.
now="$(settled_fds "$baseline")"
[ "$now" -eq "$baseline" ] || fail "$now open descriptors before reload, $baseline expected"

reload_in_flight() { python3 -I "$CI/tools/live-client.py" reload "$WORK/http.sock" "$(cat "$WORK/nginx.pid")"; }
off_line="$(grep -nF 'waf_rules_file Off.conf' "$WORK/etc/nginx.conf" | cut -d: -f1)"
reload_lines="$WORK/etc/Off.conf: SecRuleEngine Off: no rule of this file runs in $WORK/etc/nginx.conf:$off_line
$(for _ in {1..8}; do body_denied 10 /proxy; echo; done)"
expect 'reload with eight bodies in flight' ok ok "$reload_lines" reload_in_flight
backend_saw 0
expect 'ordinary body' 200 backend '' req /proxy --data fixture=ordinary
expect 'DetectionOnly body' 200 backend 'rule matched [id "10"] [uri "/detect"]' req /detect "${form[@]}"
expect 'Off body' 200 backend '' req /off "${form[@]}"
expect 'DetectionOnly body drop' 200 backend '' req /detect --data fixture=body-drop
expect 'DetectionOnly body redirect' 200 backend '' req /detect --data fixture=body-moved
backend_saw 5

after_body_refusal() {
    local socket="$WORK/http.sock" url='http://localhost/proxy'
    curl -sS --max-time 10 --unix-socket "$socket" -o /dev/null -w '%{num_connects} %{http_code}\n' "${form[@]}" "$url" \
        --next -sS --max-time 10 --unix-socket "$socket" -w '%{num_connects} %{http_code}\n' "$url"
}
expect 'keep-alive after a body refusal' '0 200' $'1 403\nbackend' "$(body_denied 10 /proxy)" after_body_refusal
backend_saw 1
now="$(settled_fds "$baseline")"
[ "$now" -eq "$baseline" ] || fail "$now open descriptors after the phase 2 cases, $baseline before"

stop_nginx
[ -z "$(new_lines)" ] || fail "a line in the log that no request explains"
echo "== refusals: all as expected"
