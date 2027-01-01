#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Tests the module with a real nginx. The directives: what loads, what nginx -t refuses and
# with which message, inheritance, and the memory of the master over reloads. The request
# handler: what it logs for a request, that nginx serves the request in any case, also after
# a failure in the module; and that it inspects the body, wherever nginx has put it.
#
# nginx needs http_v2, http_auth_request and http_dav.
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
CLIENT="$(realpath -e -- "$(dirname "${BASH_SOURCE[0]}")/tools/live-client.py")"

# Not directly in the prefix, so that a path from the wrong directory is not found.
CONF="$WORK/etc/nginx.conf"
RULES="$WORK/etc/rules.conf"
mkdir "$WORK/etc" "$WORK/html" "$WORK/dav"
echo served >"$WORK/html/index.html"
for name in page panic copy; do
    echo served >"$WORK/html/$name"
done
# As root, the workers run as another user, who must be able to read the pages.
chmod 711 "$WORK"
chmod -R a+rX "$WORK/html"
chmod 777 "$WORK/dav"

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
    logged "$what" "$ids" "$others"
}

# raw <what> <rule ids> <other messages> <status> <part>...: the same for a request that curl
# cannot send, whose parts arrive one by one. The answer is not looked at.
raw() {
    local what="$1" ids="$2" others="$3" status="$4" got
    shift 4
    : >"$WORK/error.log"
    got="$(python3 "$CLIENT" raw "$WORK/http.sock" "$@")" || fail "$what: no answer"
    [ "${got##*$'\n'}" = "$status" ] || fail "$what: got \"$got\", not status $status"
    logged "$what" "$ids" "$others"
}

# logged <what> <rule ids> <other messages>: the log has these, in this order, and nothing else
# of the module, and nginx found no error of its own.
logged() {
    local what="$1" ids="$2" others="$3" got
    ! grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log" || fail "$what: nginx logged the above"
    got="$(sed -nE 's/.* waf: rule matched \[id "([0-9]+)"\].*/\1/p' "$WORK/error.log" | paste -sd ' ')"
    [ "$got" = "$ids" ] || fail "$what: rules \"$got\" in the log, not \"$ids\": $(grep waf: "$WORK/error.log")"
    # nginx adds the client and more to each line.
    got="$(sed -nE '/ waf: rule matched /d; s/, client: .*//; s/.* waf: (.*)/\1/p' "$WORK/error.log")"
    [ "$got" = "$others" ] || fail "$what: \"$got\" in the log, not \"$others\""
    echo "ok: $what"
}

# digits <count>: digits without a pattern that repeats, so that no part can be missing unseen.
digits() {
    local all
    all="$(seq -s '' 30000)"
    printf %s "${all:0:$1}"
}
sha1() {
    printf %s "$1" | sha1sum | cut -d ' ' -f 1
}

echo "-- requests"
# Rule 8 matches only when every byte of the field is there, in its place.
wholes="$(sha1 0123456789) $(sha1 "$(digits 9000)") $(sha1 "$(digits 90000)")"
cat >"$RULES" <<'RULES'
SecRule ARGS "@contains attack" "id:1,phase:2,pass,log,msg:'in %{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}'"
SecRule REQUEST_HEADERS:X-Test "@contains attack" "id:2,phase:1,pass,log"
SecRule ARGS:quiet "@contains x" "id:3,phase:2,pass,nolog,multiMatch,t:none,t:lowercase"
SecRule &ARGS:show "@eq 1" "id:4,phase:1,pass,log,logdata:'%{UNIQUE_ID}'"
SecRule REQUEST_HEADERS:Content-Type "@contains json" "id:5,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@contains xml" "id:6,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:7,phase:2,pass,log,msg:'failed to parse the body'"
RULES
cat >>"$RULES" <<RULES
SecRule ARGS:whole "@pm $wholes" "id:8,phase:2,pass,log,t:none,t:sha1,t:hexEncode"
SecRule TX:waf_inbound_data_error "@eq 1" "id:9,phase:2,pass,log"
RULES
conf "waf_rules_file rules.conf;
client_max_body_size 20m;
server { listen unix:$WORK/up.sock; location / { return 200 'served\n'; }
location = /nope { return 404; }
location /saved { client_body_in_file_only on; client_body_temp_path $WORK/saved; proxy_pass http://unix:$WORK/up.sock:/; } }
server { listen unix:$WORK/http.sock; waf on;
http2 on;
location / { add_header X-Id \$request_id; }
location /off { waf off; alias $WORK/html/page; }
location /gone { error_page 404 /page; }
location /gone-off { waf off; error_page 404 /page; }
location /mirrored { waf off; alias $WORK/html/page; mirror /copy; }
location /mirrored-on { alias $WORK/html/page; mirror /copy; }
location /proxy { proxy_pass http://unix:$WORK/up.sock; }
location /proxy-off { waf off; proxy_pass http://unix:$WORK/up.sock; }
location /saved { proxy_pass http://unix:$WORK/up.sock; }
location /file { client_body_in_file_only clean; proxy_pass http://unix:$WORK/up.sock; }
location /body-panic { proxy_pass http://unix:$WORK/up.sock; }
location /denied { error_page 403 /page; return 403; }
location /changed { waf off; alias $WORK/html/page; error_page 412 /page; }
location /mirror-body { mirror /copy; proxy_pass http://unix:$WORK/up.sock; }
location /mirror-off { waf off; mirror /copy; proxy_pass http://unix:$WORK/up.sock; }
location /copy-body { internal; proxy_pass http://unix:$WORK/up.sock; }
location /authorised { auth_request /auth; proxy_pass http://unix:$WORK/up.sock; }
location = /auth { internal; proxy_pass_request_body off; proxy_set_header Content-Length '';
proxy_pass http://unix:$WORK/up.sock; }
location /unauthorised { auth_request /no; proxy_pass http://unix:$WORK/up.sock; }
location = /no { internal; return 403; }
location /stream { proxy_request_buffering off; proxy_http_version 1.1; proxy_pass http://unix:$WORK/up.sock; }
location /dav-kept/ { alias $WORK/dav/; dav_methods PUT; client_body_in_file_only on; }
location /kept { client_body_in_file_only on; client_body_temp_path $WORK/kept; try_files /none @kept; }
location @kept { proxy_pass http://unix:$WORK/up.sock; }
location /small { client_max_body_size 8; alias $WORK/html/page; }
location /dav/ { alias $WORK/dav/; dav_methods PUT; }
location /then-on { waf off; client_body_in_file_only clean; proxy_intercept_errors on;
proxy_pass http://unix:$WORK/up.sock:/nope; error_page 404 /proxy; }
location /part { waf off; proxy_request_buffering off; proxy_http_version 1.1;
proxy_pass http://unix:$WORK/refused.sock; error_page 502 /page; }
}"
# A socket that nobody listens on.
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$WORK/refused.sock"
chmod 666 "$WORK/refused.sock"
want 'the rules of this test' 0
! grep -q waf: <<<"$output" || fail "a rule was skipped: $output"
start
# Before any request that could leave a descriptor behind.
sleep 0.5
descriptors="$(fds)"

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

echo "-- bodies"
form_type=(-H 'Content-Type: application/x-www-form-urlencoded')
json=(-H 'Content-Type: application/json')
xml=(-H 'Content-Type: text/xml')
chunked=(-H 'Transfer-Encoding: chunked')
bad_body='not inspected in full [flag "waf_body_error"]'
request 'a form' '' '' 200 /proxy --data a=1
request 'an attack in a form' '1' '' 200 /proxy --data 'a=1&b=attack'
grep -qF '[msg "in ARGS:b"] [data "attack"] [uri "/proxy"]' "$WORK/error.log" ||
    fail "the line is not as expected: $(cat "$WORK/error.log")"
request 'an attack in the query, with a form' '1' '' 200 '/proxy?q=attack' --data a=1
request 'an attack in a header, with a form' '2 1' '' 200 /proxy -H 'X-Test: attack' --data a=attack
request 'a chunked form' '' '' 200 /proxy "${chunked[@]}" --data a=1
request 'an attack in a chunked form' '1' '' 200 /proxy "${chunked[@]}" --data a=attack
request 'an empty body' '' '' 200 /proxy --data ''
request 'an empty chunked body' '1' '' 200 '/proxy?q=attack' "${chunked[@]}" --data ''
request 'a JSON body' '' '' 200 /proxy "${json[@]}" --data '{"a":1}'
request 'an attack in a JSON body' '1' '' 200 /proxy "${json[@]}" --data '{"a":["b","attack"]}'
request 'a JSON body with an error' '7' "$bad_body [uri \"/proxy\"]" 200 /proxy "${json[@]}" --data '{"a":'
request 'an XML body' '' '' 200 /proxy "${xml[@]}" --data '<a>1</a>'
request 'an XML body with client_body_in_file_only' '' '' 200 /file "${xml[@]}" --data '<a>1</a>'
empty=(-H 'Content-Type: text/xml' "${chunked[@]}" --data '')
request 'an empty chunked XML body' '7' "$bad_body [uri \"/proxy\"]" 200 /proxy "${empty[@]}"
request 'the same with client_body_in_file_only' '7' "$bad_body [uri \"/file\"]" 200 /file "${empty[@]}"
request 'a multipart body' '' '' 200 /proxy -F a=1
request 'an attack in a multipart body' '1' '' 200 /proxy -F a=1 -F b=attack
request 'a form where waf is off' '' '' 200 /proxy-off --data a=attack

buffered='a client request body is buffered to a temporary file'
# nginx has the start of this one in the buffer of the headers and the rest in another.
printf 'whole=%s&a=attack' "$(digits 9000)" >"$WORK/two"
request 'a body in two buffers' '1 8' '' 200 /proxy --data-binary "@$WORK/two"
! grep -qF "$buffered" "$WORK/error.log" || fail "this body was in a file"
printf 'whole=%s&a=attack' "$(digits 90000)" >"$WORK/long"
request 'a body in a temporary file' '1 8' '' 200 /saved --data-binary "@$WORK/long"
grep -qF "$buffered" "$WORK/error.log" || fail "this body was not in a file"
find "$WORK/saved" -type f -exec cat {} + | cmp - "$WORK/long" || fail "the backend got another body"
request 'a chunked body in a temporary file' '1 8' '' 200 /proxy "${chunked[@]}" --data-binary "@$WORK/long"
request 'client_body_in_file_only' '1' '' 200 /file --data a=attack

# upload <size> <text after the file>: a multipart body of this size, a file and then the text.
upload() {
    local head
    head=$'--b\r\nContent-Disposition: form-data; name="f"; filename="f"\r\n\r\n'
    printf %s "$head"
    head -c "$(($1 - ${#head} - ${#2}))" /dev/zero | tr '\0' x
    printf %s "$2"
}
BODY_LIMIT=13107200
field=$'\r\n--b\r\nContent-Disposition: form-data; name="a"\r\n\r\nattack\r\n--b--\r\n'
multipart=(-H 'Content-Type: multipart/form-data; boundary=b' --data-binary "@$WORK/upload")
cut='not inspected in full [flag "waf_inbound_data_error"] [uri "/proxy"]'
upload "$BODY_LIMIT" "$field" >"$WORK/upload"
request 'an attack at the end of the longest body' '1' '' 200 /proxy "${multipart[@]}"
upload "$((BODY_LIMIT + 1))" "$field" >"$WORK/upload"
# The parser gives the rules no part of a body without an end, as libmodsecurity 3.0.19.
request 'a body one byte longer than that' '9' "$cut" 200 /proxy "${multipart[@]}"
upload "$((BODY_LIMIT + ${#field}))" "$field" >"$WORK/upload"
request 'an attack after the limit' '9' "$cut" 200 /proxy "${multipart[@]}"

# A form over 131072 bytes is not split into arguments, as in libmodsecurity 3.0.19.
NO_FILES_LIMIT=131072
# form <size>: a form of this size whose last argument is an attack.
form_of() {
    printf 'p='
    head -c "$(($1 - 11))" /dev/zero | tr '\0' x
    printf '&a=attack'
}
form_of "$NO_FILES_LIMIT" >"$WORK/form"
request 'an attack at the end of the longest form' '1' '' 200 /proxy --data-binary "@$WORK/form"
form_of "$((NO_FILES_LIMIT + 1))" >"$WORK/form"
request 'a form one byte longer than that' '7 9' "$cut" 200 /proxy --data-binary "@$WORK/form"

# With one connection: nginx reads the second request when it has let go of the first.
: >"$WORK/error.log"
curl -sS --fail --max-time 10 --unix-socket "$WORK/http.sock" --data a=attack \
    'http://localhost/proxy' 'http://localhost/proxy' >"$WORK/answers" || fail "two bodies: no answer"
[ "$(uniq -c "$WORK/answers" | xargs)" = '2 served' ] || fail "two bodies: $(cat "$WORK/answers")"
logged 'two bodies over one connection' '1 1' ''

post='POST /proxy?q=attack HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Test: attack\r\n'
form='Content-Type: application/x-www-form-urlencoded\r\n'
# Without the attack in the query, so that rule 1 needs the last byte of the body.
raw 'a body in three parts' '2 1 8' '' 200 "${post/\?q=attack/}${form}Content-Length: 25\r\n\r\n" 'whole=01234' '56789&a=attac' k
# Without the module nginx throws this body away and serves the page.
raw 'a chunked body over client_max_body_size' '2' '' 413 \
    "${post/proxy/small}${form}Transfer-Encoding: chunked\r\n\r\n9\r\na=1234567\r\n0\r\n\r\n"
raw 'an error in a chunked body' '2' '' 400 "$post${form}Transfer-Encoding: chunked\r\n\r\n" '3\r\na=1\r\n' 'x\r\n'
raw 'the same at once' '2' '' 400 "$post${form}Transfer-Encoding: chunked\r\n\r\n3\r\na=1\r\nx\r\n"
: >"$WORK/error.log"
python3 "$CLIENT" raw "$WORK/http.sock" --leave "$post${form}Content-Length: 24\r\n\r\n" a=attack
wait_for 1 'client prematurely closed connection'
logged 'a client that leaves before the end of its body' '2' ''

# "return 403" leaves the body where it is, so waf still gets it in the location of the error page.
request 'an error page, with a body' '1' '' 403 /denied --data a=attack
request 'an error page, with a chunked body' '1' '' 403 /denied "${chunked[@]}" --data a=attack
request 'an error page, with a chunked JSON body' '' '' 403 /denied "${chunked[@]}" "${json[@]}" --data '{"a":1}'
request 'an error page, with a chunked XML body' '' '' 403 /denied "${chunked[@]}" "${xml[@]}" --data '<a>1</a>'
# Here nginx throws the body away for the file, then finds that the file is not the one of
# If-Match. An empty body is an error for the XML parser, but the client did not send that.
thrown_away=(-X GET -H 'If-Match: "x"' "${xml[@]}" --data '<a>1</a>')
request 'a body that was thrown away' '1' '' 412 '/changed?q=attack' "${thrown_away[@]}"
request 'a chunked body that was thrown away' '1' '' 412 '/changed?q=attack' "${thrown_away[@]}" "${chunked[@]}"
request 'an HTTP/2 body that was thrown away' '1' '' 412 '/changed?q=attack' "${thrown_away[@]}" --http2-prior-knowledge
request 'a path that is only special in the other module' '1' '' 200 '/panic?q=attack'

echo "-- bodies, other ways to get or pass them on"
h2=(--http2-prior-knowledge)
request 'an HTTP/2 form' '' '' 200 /proxy "${h2[@]}" --data a=1
request 'an attack in an HTTP/2 form' '1' '' 200 /proxy "${h2[@]}" --data a=attack
# curl sends what it reads from a pipe without its length.
printf 'a=attack' | request 'an HTTP/2 body without a length' '1' '' 200 /proxy "${h2[@]}" "${form_type[@]}" -X POST -T -
: >"$WORK/error.log"
python3 "$CLIENT" h2-short "$WORK/http.sock" '/proxy?show=1' 100 a=attack
wait_for 1 'client prematurely closed stream'
logged 'an HTTP/2 body shorter than its length' '4' ''

request 'mirror, with waf on' '1' '' 200 /mirror-body --data a=attack
request 'mirror, with waf off' '' '' 200 /mirror-off --data a=attack
request 'auth_request' '1' '' 200 /authorised --data a=attack
# The body is read before the access phase.
raw 'auth_request that refuses' '1' '' 403 \
    "POST /unauthorised HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n${form}Content-Length: 8\r\n\r\n" 'a=att' ack
request 'proxy_request_buffering off' '1' '' 200 /stream --data a=attack
request 'proxy_request_buffering off, a long chunked body' '1 8' '' 200 /stream "${chunked[@]}" --data-binary "@$WORK/long"

# put <what> <rule ids> <file> [<location>]: dav makes the file from the body, which was inspected.
put() {
    local what="$1" ids="$2" source="$3" place="${4:-dav}" got
    fresh_log
    got="$(curl -sS --max-time 10 --unix-socket "$WORK/http.sock" -X PUT "${form_type[@]}" \
        --data-binary "@$source" -o /dev/null -w '%{http_code}' "http://localhost/$place/file")" || fail "$what: no answer"
    [[ $got == 20[14] ]] || fail "$what: status $got"
    cmp "$source" "$WORK/dav/file" || fail "$what: the file is not the body"
    logged "$what" "$ids" ''
    rm "$WORK/dav/file"
}
printf 'a=attack' >"$WORK/put"
put 'PUT with dav' '1' "$WORK/put"
put 'PUT with dav, a long body' '1 8' "$WORK/long"

put 'PUT with dav and client_body_in_file_only' '1' "$WORK/put" dav-kept
request 'a PUT whose file must stay' '1' '' 200 /kept -X PUT --data a=attack
find "$WORK/kept" -type f -exec cat {} + | cmp - "$WORK/put" || fail "its file did not stay"

# A PUT that no module takes. Its temporary file is for the worker only, and does not stay.
: >"$WORK/error.log"
{
    cat "$WORK/long"
    for _ in {1..100}; do
        mode="$(find "$WORK/client_body" -type f -printf '%m')"
        [ -z "$mode" ] || break
        sleep 0.05
    done
    echo "$mode" >"$WORK/mode"
} | curl -sS --max-time 20 --unix-socket "$WORK/http.sock" -X PUT "${form_type[@]}" -T - \
    -o /dev/null -w '%{http_code}' http://localhost/page >"$WORK/status" || fail "a PUT without dav: no answer"
[ "$(cat "$WORK/status")" = 405 ] || fail "a PUT without dav: status $(cat "$WORK/status")"
[ "$(cat "$WORK/mode")" = 600 ] || fail "a PUT without dav: the mode of its file is \"$(cat "$WORK/mode")\""
[ -z "$(find "$WORK/client_body" -type f)" ] || fail "a PUT without dav: its file is still there"
logged 'a PUT without dav' '1 8' ''

# The first location passed the body to a backend. nginx still has the file open for the
# error page, so it is inspected there.
request 'a body in a file, then an error page with waf' '1' '' 404 '/then-on' --data a=attack
grep -qF "$buffered" "$WORK/error.log" || fail "this body was not in a file"

# Here nginx has only the start of the body: the first location did not wait for the rest, and
# its backend refused the connection. That start is not a JSON body with an error.
raw 'a part of a body, then an error page with waf' '1' '' 502 \
    'POST /part?q=attack HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{"a":' '1}'
grep -qF 'Connection refused' "$WORK/error.log" || fail "the backend did not refuse the connection"

now="$(settled_fds "$descriptors")"
[ "$now" -eq "$descriptors" ] || fail "$now open descriptors, $descriptors before"
echo "ok: the workers have the same $descriptors descriptors as before"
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
request 'a panic after the body was read' '2' 'not inspected: internal error, see the message on stderr' 200 \
    /body-panic -H 'X-Test: attack' --data a=attack
request 'the body after a panic' '1' '' 200 /proxy --data a=attack
stop_nginx

# The module that cannot read the temporary file of a body: its reads come from here.
sed 's/ngx_read_file\x00/ngx_read_filX\x00/g' "$SHIPPED_SO" >"$WORK/unreadable.so"
cc -shared -fPIC -x c - -o "$WORK/no_read.so" <<'C'
#include <sys/types.h>
ssize_t ngx_read_filX(void *file, void *buf, size_t size, off_t offset);
ssize_t ngx_read_filX(void *file, void *buf, size_t size, off_t offset)
{
    (void) file; (void) buf; (void) size; (void) offset;
    return -1;
}
C
use_module "$WORK/unreadable.so"
LD_PRELOAD="$WORK/no_read.so" start
# The query and the inbound error flag reach phase 2, and the backend gets the body.
request 'a temporary file that cannot be read' '1 9' \
    'the body is not inspected: cannot read its temporary file
not inspected in full [flag "waf_inbound_data_error"] [uri "/saved?q=attack"]' 200 \
    '/saved?q=attack' --data-binary "@$WORK/long"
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

echo "-- SecRuleEngine"
# Only SecRuleEngine On refuses. Without it the rules after a deny and those of phase 2 run
# and report too, also after ctl:ruleEngine=On.
cat >"$WORK/etc/mode-rules" <<'RULES'
SecRule REQUEST_HEADERS:X-Test "@contains attack" "id:1,phase:1,deny,log"
SecRule ARGS "@contains attack" "id:2,phase:1,pass,log,ctl:ruleEngine=On"
SecRule ARGS "@contains attack" "id:3,phase:1,deny,log"
SecRule ARGS "@contains attack" "id:4,phase:2,pass,log"
RULES
for mode in On DetectionOnly Off; do
    printf 'SecRuleEngine %s\nInclude mode-rules\n' "$mode" >"$WORK/etc/$mode.conf"
done
conf "server { listen unix:$WORK/http.sock; waf on; waf_rules_file DetectionOnly.conf;
location / { }
location /on { waf_rules_file On.conf; alias $WORK/html/page; }
location /detect { alias $WORK/html/page; }
location /off { waf_rules_file Off.conf; alias $WORK/html/page; }
}"
want 'the modes of the rule engine' 0 \
    "\[warn\] .*waf: $WORK/etc/DetectionOnly.conf: ctl:ruleEngine=On only detects " \
    "\[warn\] .*waf: $WORK/etc/Off.conf: SecRuleEngine Off: no rule of this file runs"
# Nothing about On.conf.
[ "$(grep -c 'waf:' <<<"$output")" -eq 2 ] || fail "not one line for each of the two: $output"
start
request 'an ordinary request with SecRuleEngine On' '' '' 200 '/on?q=hello'
fresh_log
got="$(curl -sS --max-time 10 --unix-socket "$WORK/http.sock" -o /dev/null -w '%{http_code}' \
    -H 'X-Test: attack' "http://localhost/on?q=attack")"
[ "$got" = 403 ] || fail "an attack with SecRuleEngine On: status $got"
logged 'an attack with SecRuleEngine On' 1 'refused with status 403 [rule "1"] [uri "/on?q=attack"]'
request 'the same with DetectionOnly' '1 2 3 4' '' 200 '/detect?q=attack' -H 'X-Test: attack'
request 'the same with Off' '' '' 200 '/off?q=attack' -H 'X-Test: attack'
stop_nginx

echo "-- panics with SecRuleEngine On"
cat >"$RULES" <<'RULES'
SecRuleEngine On
SecRule ARGS:q "@streq fixture-deny" "id:1,phase:1,deny,nolog"
SecRule ARGS_POST "@streq fixture-deny" "id:2,phase:2,deny,nolog"
RULES
conf "server { listen unix:$WORK/up.sock; location / { return 200 'served\\n'; } }
server { listen unix:$WORK/http.sock; waf on; waf_rules_file rules.conf;
location /body-panic { proxy_pass http://unix:$WORK/up.sock; } }"
use_module "$PANIC_SO"
start
request 'a phase 1 panic with blocking on' '' 'not inspected: internal error, see the message on stderr' \
    200 '/panic?q=fixture-deny'
request 'a phase 2 panic with blocking on' '' 'not inspected: internal error, see the message on stderr' \
    200 /body-panic --data a=fixture-deny
request 'an ordinary request after a panic' '' '' 200 '/page?q=hello'
stop_nginx
use_module "$SHIPPED_SO"

echo "-- the CRS, and reloads"
# The first rule is in the recommended configuration of libmodsecurity, not in the CRS.
cat >"$RULES" <<RULES
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
Include $CRS/crs-setup.conf.example
Include $CRS/rules/*.conf
RULES
server 'waf on; waf_rules_file rules.conf;
location /page { waf off; }
location /other { waf_rules_file rules.conf; alias '"$WORK"'/html/page; }
location /proxy { proxy_pass http://unix:'"$WORK"'/up.sock; } }
server { listen unix:'"$WORK"'/up.sock; location / { return 200 "served\n"; }'
want 'the CRS' 0 "\[warn\] .*waf: $RULES: skipped [0-9]+ of [0-9]+ SecRule "
start
request 'the CRS, an ordinary request' '' '' 200 '/other?q=hello'
request 'the CRS, an ordinary form' '' '' 200 '/proxy?q=hello' --data a=1
request 'the CRS, an ordinary JSON body' '' '' 200 /proxy "${json[@]}" --data '{"a":1}'
request 'the CRS, an ordinary multipart body' '' '' 200 /proxy -F a=1
# script <where> <path> <curl option>...: the CRS sees the attack, and it is served.
script() {
    local where="$1" path="$2"
    shift 2
    : >"$WORK/error.log"
    [ "$(curl -sS --fail --max-time 10 --unix-socket "$WORK/http.sock" "$@" "http://localhost$path")" = served ] ||
        fail "the CRS: an attack in $where is not served"
    grep -qE ' waf: rule matched \[id "9411[01]0"\]' "$WORK/error.log" ||
        fail "the CRS does not see the script in $where: $(cat "$WORK/error.log")"
    echo "ok: the CRS, a script in $where"
}
script 'the query' '/other?q=%3Cscript%3Ealert(1)%3C/script%3E'
script 'a form' /proxy --data 'a=%3Cscript%3Ealert(1)%3C/script%3E'
script 'a JSON body' /proxy "${json[@]}" --data '{"a":"<script>alert(1)</script>"}'
script 'a multipart body' /proxy --form-string 'a=<script>alert(1)</script>'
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
