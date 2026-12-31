#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Tests the module with a real nginx. The directives: what loads, what nginx -t refuses and
# with which message, inheritance, and the memory of the master over reloads. The request
# handler: what it logs for a request, that nginx serves the request in any case, also after
# a failure in the module.
#
#   ci/module-test.sh <nginx> <module.so> <directory of the CRS> <module.so with test-panic>
set -euo pipefail

[ "$#" -eq 4 ] ||
    { echo "usage: $0 <nginx> <module.so> <crs directory> <module.so with test-panic>" >&2; exit 2; }
NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
CRS="$(realpath -e -- "$3")"
PANIC_SO="$(realpath -e -- "$4")"
# shellcheck source=ci/tools/nginx-instance.sh
source "$(dirname "${BASH_SOURCE[0]}")/tools/nginx-instance.sh"

# Not directly in the prefix, so that a path from the wrong directory is not found.
CONF="$WORK/etc/nginx.conf"
RULES="$WORK/etc/rules.conf"
mkdir "$WORK/etc" "$WORK/html"
echo served >"$WORK/html/index.html"
for name in page panic copy; do
    echo served >"$WORK/html/$name"
done
# As root, the workers run as another user, who must be able to read the pages.
chmod 711 "$WORK"
chmod -R a+rX "$WORK/html"

fail() {
    echo "error: $*" >&2
    exit 1
}

# conf <text in the http block>. $MODULE_SO is the module.
conf() {
    cat >"$CONF" <<CONF
load_module $MODULE_SO;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events {}
http {
    access_log off;
    $TEMP_PATHS
    root $WORK/html;
$1
}
CONF
}
# The same with one server.
server() {
    conf "server { listen unix:$WORK/http.sock;
$1
}"
}

# line <text>: where it is in nginx.conf.
line() {
    local found
    found="$(grep -nF -- "$1" "$CONF")" || fail "no \"$1\" in nginx.conf"
    echo "${found%%:*}"
}

# want <what> <0 or 1, the status of nginx -t> <regex of a line in its output>...
want() {
    local what="$1" want="$2" regex status=0
    shift 2
    output="$(nginx -c "$CONF" -t 2>&1)" || status=$?
    [ "$status" -eq "$want" ] || fail "$what: nginx -t gave status $status: $output"
    for regex in "$@"; do
        grep -qE -- "$regex" <<<"$output" || fail "$what: no \"$regex\" in: $output"
    done
    echo "ok: $what"
}

echo "-- what nginx -t accepts and refuses"
good='SecRule ARGS "@rx attack" "id:1,phase:2,pass"'
echo "$good" >"$RULES"
server 'waf on; waf_rules_file rules.conf;'
want 'a file next to nginx.conf' 0
! grep -q waf: <<<"$output" || fail "a message about good rules: $output"

# With "waf off": the error of a file must not depend on "waf on" without rules.
server "waf off;
waf_rules_file none.conf;"
want 'a missing file' 1 \
    "\[emerg\] .*waf: cannot read $WORK/etc/none.conf: No such file .* in $CONF:$(line none.conf)\$"

server 'waf off;
waf_rules_file rules.conf;'
printf '%s\nSecRule ARGS "@rx a\n' "$good" >"$RULES"
want 'broken syntax' 1 "\[emerg\] .*waf: $RULES:2: .* in $CONF:$(line rules.conf)\$"
printf '%s\nInclude more/*.conf\n' "$good" >"$RULES"
want 'an include that finds nothing' 1 "\[emerg\] .*waf: $RULES:2: cannot include .*: not found in "
mkdir "$WORK/etc/more"
printf 'SecRule ARGS "@pmFromFile words.data" "id:2,phase:2,pass"\n' >"$WORK/etc/more/a.conf"
want 'a missing data file' 1 "\[emerg\] .*waf: $WORK/etc/more/a.conf:1: cannot read words.data: "
echo attack >"$WORK/etc/more/words.data"
want 'the same with both files there' 0

# The names are text of somebody else in a log: no control bytes.
printf 'Include esc/*.conf\n' >"$RULES"
mkdir "$WORK/etc/esc"
echo 'SecRule ARGS' >"$WORK/etc/esc/a"$'\033'"[31mb.conf"
want 'an escape sequence in the name of a rules file' 1 "\[emerg\] .*waf: $WORK/etc/esc/a.*31mb\.conf:1: "
! grep -q $'\033' <<<"$output" || fail "the escape sequence is in the output"
server 'waf_rules_file "a\nb\033[31m.conf";'
want 'a line break in a path' 1 'waf: cannot read .*/a\\nb.*\.conf: No such file'

echo "$good" >"$RULES"
server 'waf maybe;'
want 'another value than on or off' 1 "\[emerg\] .*waf: invalid value \"maybe\" .* in $CONF:$(line maybe)\$"
server 'waf on; waf_rules_file rules.conf; waf off;'
want 'waf twice' 1 '\[emerg\] .*"waf" directive is duplicate'
server 'waf_rules_file rules.conf; waf_rules_file rules.conf;'
want 'waf_rules_file twice' 1 '\[emerg\] .*"waf_rules_file" directive is duplicate'

echo "-- rules that are not supported"
cat >"$RULES" <<'RULES'
SecRule ARGS "@rx attack" "id:1,phase:2,pass"
SecRule REMOTE_ADDR "@geoLookup" "id:2,phase:2,pass,chain"
    SecRule ARGS "@rx a"
SecRule ARGS "@rx (a)\1" "id:3,phase:2,pass"
SecAuditEngine On
RULES
server 'waf on;
waf_rules_file rules.conf;
location /a { waf_rules_file rules.conf; }
location /b { waf_rules_file rules.conf; }'
place="in $CONF:$(line 'waf_rules_file rules.conf;')\$"
want 'each has a warning' 0 \
    "\[warn\] .*waf: $RULES:2: rule 2 skipped: operator .*geoLookup is not supported $place" \
    "\[warn\] .*waf: $RULES:4: rule 3 skipped: @rx: .* $place" \
    "\[warn\] .*waf: $RULES:5: skipped: directive SecAuditEngine is not supported $place" \
    "\[warn\] .*waf: $RULES: skipped 3 of 4 SecRule and SecAction directives and 1 other directives $place"
[ "$(grep -c 'waf:' <<<"$output")" -eq 4 ] || fail "a file used three times was not loaded once: $output"

echo "-- inheritance"
echo "$good" >"$RULES"
unset_rules() { # <directive that is on>
    echo "\[emerg\] .*waf: \"waf on\" without \"waf_rules_file\" in $CONF:$(line "$1"):"
}
server 'waf on;'
want 'on without rules' 1 "$(unset_rules 'waf on;')"
server 'waf off;'
want 'off without rules' 0
server 'location /a {
waf on; }'
want 'on without rules in a location' 1 "$(unset_rules 'waf on;')"
server 'waf_rules_file rules.conf; location /a { waf on; location /a/b { } }'
want 'rules from the server' 0
one="listen unix:$WORK/http.sock;"
two="listen unix:$WORK/two.sock;"
conf "waf on;
server { $one waf_rules_file rules.conf; location / { } }
server { $two waf off; }"
want 'on from http, one server off' 0
conf "waf on;
server { $one waf_rules_file rules.conf; }
server { $two }"
want 'on from http, one server without rules' 1 "$(unset_rules 'waf on;')"
conf "waf_rules_file rules.conf;
server { $one location / { if (\$arg_a) { return 204; } limit_except GET { deny all; } } waf on; }"
want 'on and rules in if and limit_except' 0

# start: nginx runs and serves pages from a worker that has the module.
start() {
    local children path maps=""
    : >"$WORK/error.log"
    nginx -c "$CONF" 2>"$WORK/start.log" || fail "nginx did not start: $(tail -n5 "$WORK/start.log")"
    for path in / /page; do
        [ "$(get "$path")" = served ] || fail "no answer for $path"
    done
    children="$(cat "/proc/$(cat "$WORK/nginx.pid")/task/"*/children)"
    for pid in $children; do
        maps+="$(cat "/proc/$pid/maps")"
    done
    grep -qF -- "$MODULE_SO" <<<"$maps" || fail "no worker has the module"
}

# wait_for <count> <text>: until the error log has this many lines with the text.
wait_for() {
    for _ in {1..600}; do
        [ "$(grep -cF -- "$2" "$WORK/error.log")" -lt "$1" ] || return 0
        sleep 0.1
    done
    fail "fewer than $1 lines with \"$2\" in the log: $(tail -n5 "$WORK/error.log")"
}

started='start worker process '
refused='unknown directive "not_a_directive"'
# reload <times>: each time first with a configuration that has an error after the rules, then
# with a good one. When the new worker starts, the master has dropped both old cycles.
reload() {
    local master before
    master="$(cat "$WORK/nginx.pid")"
    for ((i = 0; i < $1; i++)); do
        before="$(grep -cF "$refused" "$WORK/error.log")" || true
        cp "$CONF" "$WORK/good.conf"
        echo 'not_a_directive;' >>"$CONF"
        kill -HUP "$master"
        wait_for "$((before + 1))" "$refused"
        cp "$WORK/good.conf" "$CONF"
        before="$(grep -cF "$started" "$WORK/error.log")"
        kill -HUP "$master"
        wait_for "$((before + 1))" "$started"
    done
}

# KiB of memory that the master has for itself.
memory() {
    awk '$1 == "RssAnon:" { print $2 }' "/proc/$(cat "$WORK/nginx.pid")/status"
}

# growth: of the master, in KiB, over ten reloads.
growth() {
    local before
    start
    # The allocator needs a few rounds to settle.
    reload 3
    before="$(memory)"
    reload 10
    [ "$(get /page)" = served ] || fail "no answer after the reloads"
    echo "$(($(memory) - before))"
    stop_nginx
}

# Empties the error log, after a look at what nginx said since the last time.
fresh_log() {
    ! grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log" || fail "nginx logged the above"
    : >"$WORK/error.log"
}

# request <what> <rule ids> <other messages> <status> <path> <curl option>...: nginx serves the
# page with this status, and logs these rules and messages, in this order, and nothing else.
# The log is complete by then: the handler runs before the answer.
request() {
    local what="$1" ids="$2" others="$3" status="$4" path="$5" got
    shift 5
    fresh_log
    got="$(curl -sS --globoff --max-time 10 --unix-socket "$WORK/http.sock" -w '%{http_code}' \
        "$@" "http://localhost$path")" || fail "$what: no answer"
    [ "$got" = "served"$'\n'"$status" ] || fail "$what: got \"$got\", not status $status and the page"
    got="$(sed -nE 's/.* waf: rule matched \[id "([0-9]+)"\].*/\1/p' "$WORK/error.log" | paste -sd ' ')"
    [ "$got" = "$ids" ] || fail "$what: rules \"$got\" in the log, not \"$ids\": $(grep waf: "$WORK/error.log")"
    # nginx adds the client and more to each line.
    got="$(sed -nE '/ waf: rule matched /d; s/, client: .*//; s/.* waf: (.*)/\1/p' "$WORK/error.log")"
    [ "$got" = "$others" ] || fail "$what: \"$got\" in the log, not \"$others\""
    echo "ok: $what"
}

echo "-- requests"
cat >"$RULES" <<'RULES'
SecRule ARGS "@contains attack" "id:1,phase:2,pass,log,msg:'in %{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}'"
SecRule REQUEST_HEADERS:X-Test "@contains attack" "id:2,phase:1,pass,log"
SecRule ARGS:quiet "@contains x" "id:3,phase:2,pass,nolog,multiMatch,t:none,t:lowercase"
SecRule &ARGS:show "@eq 1" "id:4,phase:1,pass,log,logdata:'%{UNIQUE_ID}'"
SecRule REQUEST_HEADERS:Content-Type "@contains json" "id:5,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@contains xml" "id:6,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:7,phase:2,pass,log,msg:'failed to parse the body'"
RULES
conf "waf_rules_file rules.conf;
server { listen unix:$WORK/up.sock; location / { return 200 'served\n'; } }
server { listen unix:$WORK/http.sock; waf on;
location / { add_header X-Id \$request_id; }
location /off { waf off; alias $WORK/html/page; }
location /gone { error_page 404 /page; }
location /gone-off { waf off; error_page 404 /page; }
location /mirrored { waf off; alias $WORK/html/page; mirror /copy; }
location /mirrored-on { alias $WORK/html/page; mirror /copy; }
location /proxy { proxy_pass http://unix:$WORK/up.sock; }
}"
want 'the rules of this test' 0
! grep -q waf: <<<"$output" || fail "a rule was skipped: $output"
start

unread='the request body is not inspected yet'
request 'an ordinary request' '' '' 200 '/page?q=hello'
request 'an attack in the query' '1' '' 200 '/page?q=attack'
request 'an attack where waf is off' '' '' 200 '/off?q=attack'
request 'an attack in the second of two headers' '2' '' 200 /page -H 'X-Test: a' -H 'X-Test: attack'
request 'an error page has the request again' '1' '' 404 '/gone?q=attack'
request 'an error page has waf, the first location not' '1' '' 404 '/gone-off?q=attack'
request 'a rule with nolog and multiMatch' '' '' 200 '/page?quiet=x'

request 'a name that looks like the end of a field' '1' '' 200 '/page?a%22]%20[id%20%22999%22]%0awaf:=attack'
! grep -vE '^[0-9/]+ [0-9:]+ \[' "$WORK/error.log" || fail "the name has made a line of its own"
grep -qF ' waf: rule matched [id "1"] [msg "in ARGS:a\"] [id \"999\"]\nwaf:"] [data "attack"] [uri "/page?a%22]%20' \
    "$WORK/error.log" || fail "the line is not as expected: $(cat "$WORK/error.log")"

request 'the id of the request' '4' '' 200 '/page?show=1' -D "$WORK/headers"
id="$(sed -nE 's/^X-Id: ([0-9a-f]{32})\r$/\1/p' "$WORK/headers")"
grep -qF "[data \"${id:?no X-Id header}\"]" "$WORK/error.log" ||
    fail "\$request_id is \"$id\": $(cat "$WORK/error.log")"

# nginx takes the second request from a connection when the first has ended, with its subrequests.
fresh_log
curl -sS --fail --max-time 10 --unix-socket "$WORK/http.sock" 'http://localhost/mirrored?q=attack' \
    'http://localhost/mirrored-on?q=attack' 'http://localhost/off' >"$WORK/mirrored" || fail "mirror: no answer"
[ "$(sort "$WORK/mirrored" | uniq -c | xargs)" = '3 served' ] || fail "mirror: $(cat "$WORK/mirrored")"
[ "$(grep -c 'waf:' "$WORK/error.log")" -eq 1 ] || fail "not one line: $(cat "$WORK/error.log")"
grep -F 'waf:' "$WORK/error.log" | grep -qF '[uri "/mirrored-on?' || fail "a subrequest was inspected"
echo "ok: a subrequest is not inspected"

request 'a body with a length' '1' "$unread" 200 '/proxy?q=attack' --data a=1
request 'a chunked body' '1' "$unread" 200 '/proxy?q=attack' -H 'Transfer-Encoding: chunked' --data a=1
request 'an empty body' '' '' 200 /proxy --data ''
request 'a JSON body' '' "$unread" 200 /proxy -H 'Content-Type: application/json' --data '{"a":1}'
request 'an XML body' '1' "$unread" 200 '/proxy?q=attack' -H 'Content-Type: text/xml' --data '<a>1</a>'
request 'a multipart body' '' "$unread" 200 /proxy -F a=1
request 'a path that is only special in the other module' '1' '' 200 '/panic?q=attack'
stop_nginx

echo "-- failures in the module"
SHIPPED_SO="$MODULE_SO"
use_module() { # <module.so>
    MODULE_SO="$1"
    sed -i "s|^load_module .*|load_module $1;|" "$CONF"
}
use_module "$PANIC_SO"
start
request 'a panic' '' 'not inspected: internal error, see the message on stderr' 200 '/panic?q=attack'
request 'the request after a panic' '1' '' 200 '/page?q=attack'
stop_nginx

# The module without memory for a request: its call for no bytes gets nothing.
sed 's/ngx_pool_cleanup_add\x00/ngx_pool_cleanup_adX\x00/g' "$SHIPPED_SO" >"$WORK/cleanup.so"
cc -shared -fPIC -x c - -o "$WORK/no_memory.so" <<'C'
#include <stddef.h>
void *ngx_pool_cleanup_add(void *pool, size_t size);
void *ngx_pool_cleanup_adX(void *pool, size_t size);
void *ngx_pool_cleanup_adX(void *pool, size_t size)
{
    return size == 0 ? NULL : ngx_pool_cleanup_add(pool, size);
}
C
use_module "$WORK/cleanup.so"
LD_PRELOAD="$WORK/no_memory.so" start
request 'no memory' '' 'not inspected: no memory' 200 '/page?q=attack'
stop_nginx
MODULE_SO="$SHIPPED_SO"

echo "-- the CRS, and reloads"
printf 'Include %s/crs-setup.conf.example\nInclude %s/rules/*.conf\n' "$CRS" "$CRS" >"$RULES"
server 'waf on; waf_rules_file rules.conf;
location /page { waf off; }
location /other { waf_rules_file rules.conf; alias '"$WORK"'/html/page; }
location /proxy { proxy_pass http://unix:'"$WORK"'/up.sock; } }
server { listen unix:'"$WORK"'/up.sock; location / { return 200 "served\n"; }'
want 'the CRS' 0 "\[warn\] .*waf: $RULES: skipped [0-9]+ of [0-9]+ SecRule "
start
request 'the CRS, an ordinary request' '' '' 200 '/other?q=hello'
request 'the CRS, an ordinary form' '' "$unread" 200 '/proxy?q=hello' --data a=1
request 'the CRS, an ordinary JSON body' '' "$unread" 200 /proxy -H 'Content-Type: application/json' --data '{"a":1}'
request 'the CRS, an ordinary multipart body' '' "$unread" 200 /proxy -F a=1
fresh_log
[ "$(get '/other?q=%3Cscript%3Ealert(1)%3C/script%3E')" = served ] || fail "the CRS: an attack is not served"
grep -qF ' waf: rule matched [id "941100"]' "$WORK/error.log" ||
    grep -qF ' waf: rule matched [id "941110"]' "$WORK/error.log" ||
    fail "the CRS does not see the script: $(cat "$WORK/error.log")"
echo "ok: the CRS, a script in the query"
stop_nginx
if grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log"; then
    fail "nginx logged the above"
fi
echo "ok: nginx with the CRS serves a request"

LIMIT=8192
grown="$(growth)"
[ "$grown" -lt "$LIMIT" ] || fail "the master grew by $grown KiB in ten reloads"
echo "ok: the master grew by $grown KiB in ten reloads"

# The same module, except that its cleanups come from here and never run.
sed 's/ngx_pool_cleanup_add\x00/ngx_pool_cleanup_adX\x00/g' "$MODULE_SO" >"$WORK/leak.so"
cc -shared -fPIC -x c - -o "$WORK/no_cleanup.so" <<'C'
#include <stdlib.h>
struct cleanup { void (*handler)(void *); void *data; struct cleanup *next; };
void *ngx_pool_cleanup_adX(void *pool, size_t size);
void *ngx_pool_cleanup_adX(void *pool, size_t size)
{
    struct cleanup *c = calloc(1, sizeof(*c));
    (void) pool;
    if (c != NULL) {
        c->data = calloc(1, size);
    }
    return c;
}
C
sed -i "s|^load_module .*|load_module $WORK/leak.so;|" "$CONF"
MODULE_SO="$WORK/leak.so"
grown="$(LD_PRELOAD="$WORK/no_cleanup.so" growth)"
[ "$grown" -ge "$((4 * LIMIT))" ] || fail "a planted leak grew the master by only $grown KiB"
echo "ok: the planted leak is seen, it grew the master by $grown KiB"
echo "module test: ok"
