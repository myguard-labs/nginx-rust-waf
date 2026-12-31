#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Leak test of the module with the probe of nginx-module-testkit. The probe is a module of its
# own, loaded beside ours, that reports the descriptors, the cycle pool and the private dirty
# memory of the worker. An ordinary request, an attack and a request with a body must leave
# them as they were, many requests must not make them grow, and reloads neither. A body that
# is aborted or too large must free its connection, and a failed allocation must let the
# request pass. Valgrind looks for leaks on the Rust heap and for memory errors, in an nginx
# whose pool allocations are each one of their own. Planted leaks and faults in a copy
# of the module show that the test can fail.
#
#   ci/module-leak-test.sh <nginx> <module.so> <directory of the CRS>
#
# <nginx> is the one that ci/run.sh builds. NGINX_BUILD_DIR is set as for the module build.
# The testkit is fetched at TESTKIT_VERSION, a full commit id, into .build/leak/; nothing of
# it is part of this repository or of the module. It needs jq, Valgrind and the headers of
# OpenSSL, zlib and nghttp2. LEAK_LIMIT_SECONDS (900) is the limit for the whole test,
# without the wait for another one with the same compiler.
set -euo pipefail

[ "$#" -eq 3 ] || { echo "usage: $0 <nginx> <module.so> <crs directory>" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/.build/leak${WAF_CC:+-$WAF_CC}"
mkdir -p "$BUILD"

# A test that hangs ends here, with its nginx. One test at a time uses BUILD; the test and
# its nginx do not get the lock.
if [ -z "${LEAK_GUARDED:-}" ]; then
    limit="${LEAK_LIMIT_SECONDS:-900}"
    status=0
    exec 9>"$BUILD.lock"
    flock 9
    LEAK_GUARDED=1 timeout -k 30 "$limit" "$BASH" "$0" "$@" 9>&- || status=$?
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        echo "error: hang guard: the leak test did not end within $limit seconds" >&2
    fi
    exit "$status"
fi

NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
CRS="$(realpath -e -- "$3")"
: "${NGINX_BUILD_DIR:?the nginx build directory, as ci/run.sh sets it}"
# shellcheck source=ci/tools/versions-env.sh
source "$ROOT/ci/tools/versions-env.sh"
load_versions_env "$ROOT/.github/versions.env"
[[ ${TESTKIT_VERSION:-} =~ ^[0-9a-f]{40}$ ]] ||
    { echo "error: TESTKIT_VERSION is not a full commit id" >&2; exit 2; }
# shellcheck source=ci/tools/nginx-instance.sh
source "$ROOT/ci/tools/nginx-instance.sh"

fail() {
    echo "error: $*" >&2
    exit 1
}

# shellcheck source=ci/tools/leak-build.sh
source "$ROOT/ci/tools/leak-build.sh"
# Sets PROBE_SO and PROBER.
build_testkit

PORT="$(python3 -I -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])')"
URL="http://127.0.0.1:$PORT"
CONF="$WORK/nginx.conf"
RULES="$WORK/rules.conf"
REFUSALS="$WORK/refusals.conf"
cat >"$REFUSALS" <<'RULES'
SecRuleEngine On
SecRule ARGS:fixture "@streq deny" "id:1,phase:1,deny,nolog"
SecRule ARGS:fixture "@streq redirect" "id:2,phase:1,redirect:'/landing',nolog"
SecRule ARGS_POST "@streq deny" "id:3,phase:2,deny,nolog"
SecRule ARGS_POST "@streq redirect" "id:4,phase:2,redirect:'/landing',nolog"
SecRule INBOUND_DATA_ERROR "@eq 1" "id:5,phase:2,deny,status:413,log"
RULES
# As root, the workers run as another user.
chmod 711 "$WORK"

# conf <module.so>: one worker, so that the probe answers from the process under test.
conf() {
    cat >"$CONF" <<CONF
load_module $PROBE_SO;
load_module $1;
worker_processes 1;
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
        listen 127.0.0.1:$PORT;
        listen unix:$WORK/http.sock;
        waf on;
        location = /__probe { waf off; test_ref_probe; }
        location = /fixture {
            waf_rules_file $REFUSALS;
            proxy_pass http://unix:$WORK/up.sock;
        }
        location / { proxy_pass http://unix:$WORK/up.sock; }
    }
}
CONF
}

start() {
    : >"$WORK/error.log"
    nginx -c "$CONF" 2>"$WORK/start.log" || fail "nginx did not start: $(tail -n5 "$WORK/start.log")"
    [ "$(get /)" = served ] || fail "no answer from nginx"
}

# The snapshot of the probe.
probe() {
    curl -sS --fail --max-time 10 "$URL/__probe" || fail "no answer from the probe"
}

# field <snapshot> <name>. Every field is a count; the probe gives -1 for one it cannot read.
field() {
    local value
    value="$(jq -er "$2" <<<"$1")" || fail "no $2 in the probe: $1"
    [[ $value =~ ^[0-9]+$ ]] || fail "$2 is not a count in the probe: $1"
    echo "$value"
}

# same <when> <snapshot> <snapshot> <name>...: these fields are there and did not change.
# The values are assigned first: a fail in a substitution inside [ ] would not end the test.
same() {
    local when="$1" first="$2" second="$3" name before after
    shift 3
    for name in "$@"; do
        before="$(field "$first" "$name")"
        after="$(field "$second" "$name")"
        [ "$before" = "$after" ] || fail "$name went from $before to $after $when"
    done
}

request_parts

# many <count> <status> <path> <curl option>...: every one gets that status.
many() {
    local count="$1" expected="$2" path="$3" got i
    shift 3
    got="$(for ((i = 0; i < count; i++)); do printf 'url = "%s"\noutput = "/dev/null"\n' "$URL$path"; done |
        curl -sS --globoff --max-time 120 -w '%{http_code}\n' "$@" -K -)" || fail "no answer for $path"
    got="$(sort <<<"$got" | uniq -c | xargs)"
    [ "$got" = "$count $expected" ] || fail "not $count answers with $expected for $path: $got"
}

# mixed <factor>: all kinds of request, factor times 100 of them.
mixed() {
    many "$((60 * $1))" 200 '/?q=hello'
    many "$((25 * $1))" 200 "$ATTACK"
    many "$((10 * $1))" 200 / --data-binary "@$WORK/small"
    many "$((5 * $1))" 200 / -H 'Expect:' --data-binary "@$WORK/large"
}

# Writes the cases of the prober. Each leaves all counts as they were; the last one also
# compares with the start of the run.
cases() {
    local x
    x="$(head -c 1024 /dev/zero | tr '\0' x)"
    case_of() { # <name> <request line> <body length or nothing> <body lines>
        printf '\nname %s\nsend %s HTTP/1.1\\r\\n\n' "$1" "$2"
        printf 'send Host: localhost\\r\\nConnection: close\\r\\n\n'
        [ -z "$3" ] || printf 'send Content-Type: application/x-www-form-urlencoded\\r\\nContent-Length: %s\\r\\n\n' "$3"
        printf 'send \\r\\n\n'
        [ -z "$4" ] || printf '%s\n' "$4"
        printf 'expect status=200\n'
        printf 'delta %s == 0\n' fds pool.cycle_used pool.cycle_blocks pool.cycle_large pool.cycle_cleanup
    }
    case_of 'an ordinary request' 'GET /?q=hello' '' ''
    case_of 'an attack' "GET $ATTACK" '' ''
    case_of 'a small body' "POST $ATTACK" 7 'send a=hello'
    case_of 'a body in a temporary file' "POST $ATTACK" 32770 "send a=
repeat 32 $x"
    case_of 'the same again, against the start' "POST $ATTACK" 32770 "send a=
repeat 32 $x"
    printf 'probe_baseline %s == 0\n' fds pool.cycle_used pool.cycle_cleanup
}
cases >"$WORK/leak.rule"

# run_cases <log>: the status of the prober.
run_cases() {
    "$PROBER" -H 127.0.0.1 -p "$PORT" -t 20000 "$WORK/leak.rule" >"$1" 2>&1
}

# seen <what> <text in the error log>: the module or nginx did this.
seen() {
    grep -qF -- "$2" "$WORK/error.log" || fail "$1: no \"$2\" in the error log"
}

# active <snapshot>: the connections of the worker that are in use, the one of the probe too.
active() {
    local total free
    total="$(field "$1" .connections.total)"
    free="$(field "$1" .connections.free)"
    echo "$((total - free))"
}

# Bodies that never get whole, and one that nginx refuses when a part of it is here.
printf 'a=%s' "$(head -c 32768 /dev/zero | tr '\0' x)" >"$WORK/part"
# One chunk of 70000 bytes, over client_max_body_size.
printf '11170\r\na=%s' "$(head -c 69998 /dev/zero | tr '\0' x)" >"$WORK/over"

# broken <name> <status or nothing> <text in the error log> <live-client argument>...: nginx
# ends the request and frees its connection, nothing stays, and the next one is served.
broken() {
    local what="$1" status="$2" text="$3" before after out tries now was
    shift 3
    before="$(probe)"
    was="$(active "$before")"
    : >"$WORK/error.log"
    out="$(timeout 30 python3 -I "$ROOT/ci/tools/live-client.py" raw "$WORK/http.sock" "$@")" ||
        fail "$what: the client failed"
    [ "${out##*$'\n'}" = "$status" ] || fail "$what: status \"${out##*$'\n'}\", not \"$status\""
    for ((tries = 0; ; tries++)); do
        after="$(probe)"
        now="$(active "$after")"
        if [ "$now" = "$was" ] && grep -qF -- "$text" "$WORK/error.log"; then
            break
        fi
        [ "$tries" -lt 100 ] || break
        sleep 0.1
    done
    seen "$what" "$text"
    [ "$now" = "$was" ] || fail "$what: active connections went from $was to $now"
    same "after $what" "$before" "$after" \
        .pid .fds .pool.cycle_used .pool.cycle_blocks .pool.cycle_large .pool.cycle_cleanup
    [ "$(get /)" = served ] || fail "$what: the next request was not served"
}

GONE='client prematurely closed connection'
BAD_CHUNK='client sent invalid chunked body'
OVER='client intended to send too large chunked body'
TO_FILE='a client request body is buffered to a temporary file'
left_early() {
    broken 'a client that leaves' '' "$GONE" --leave "${FORM}Content-Length: 100\r\n\r\n" 'a=hello'
}
broken_late() {
    broken 'a broken chunk after a good one' 400 "$BAD_CHUNK" "$CHUNKED" '6\r\na=hell\r\n' 'zz\r\n'
}
# The client does not wait for the answer, so the count alone shows whether nginx let go.
broken_and_gone() {
    broken 'a broken chunk, then the client leaves' '' "$BAD_CHUNK" \
        --leave "$CHUNKED" '6\r\na=hell\r\n' 'zz\r\n'
}
broken_bodies() {
    left_early
    broken 'a client that leaves a body in a temporary file' '' "$GONE" \
        --leave "${FORM}Content-Length: 60000\r\n\r\n" "@$WORK/part"
    seen 'the body was in a file' "$TO_FILE"
    broken 'a broken chunk' 400 "$BAD_CHUNK" "$CHUNKED" 'zz\r\nhello\r\n'
    broken_late
    broken_and_gone
    broken 'a chunked body over the limit' 413 "$OVER" "$CHUNKED" "@$WORK/over"
    broken 'a chunked body that passes the limit later' 413 "$OVER" \
        "${CHUNKED}4\r\na=hi\r\n" "@$WORK/over"
}

echo "-- requests, with the CRS"
printf 'Include %s/crs-setup.conf.example\nInclude %s/rules/*.conf\n' "$CRS" "$CRS" >"$RULES"
conf "$MODULE_SO"
start
mixed 1
seen 'the module inspects' 'waf: rule matched [id "941'
: >"$WORK/error.log"
run_cases "$WORK/prober.log" || fail "a request left something behind: $(cat "$WORK/prober.log")"
seen 'the large body' 'a client request body is buffered to a temporary file'
seen 'the attacks of the cases' 'waf: rule matched [id "941'
grep -E '^(not )?ok' "$WORK/prober.log"

echo "-- bodies that are aborted or refused"
broken_bodies
echo "ok: aborted, broken and too large bodies free their connection and leave nothing"

# An allocation failure leaves the normal response, including when a redirect was prepared.
failed() { # <name> <path> <text in the error log> <curl option>...
    local what="$1" path="$2" text="$3" before after got
    shift 3
    before="$(probe)"
    : >"$WORK/error.log"
    got="$(curl -sS --max-time 20 -D "$WORK/headers" -w ' %{http_code}' "$@" "$URL$path")" ||
        fail "$what: no answer"
    [ "$got" = $'served\n 200' ] || fail "$what: the answer was $got"
    ! grep -qi '^Location:' "$WORK/headers" || fail "$what: the answer included a Location header"
    seen "$what" "$text"
    ! grep -qF 'waf: refused with status' "$WORK/error.log" || fail "$what: the module logged a refusal"
    after="$(probe)"
    same "after $what" "$before" "$after" \
        .pid .fds .pool.cycle_used .pool.cycle_blocks .pool.cycle_large .pool.cycle_cleanup
    echo "ok: $what"
}
failures() {
    failed 'no memory for the mark' '/?x=fail-mark' 'waf: not inspected: no memory'
    failed 'no memory for the state' '/?x=fail-state' 'waf: not inspected: no memory' \
        --data-binary "@$WORK/small"
    failed 'no memory for the copy of a body' '/?x=fail-copy' \
        'waf: the body is not inspected: no memory for a copy of it' -H 'Expect:' --data-binary "@$WORK/large"
    failed 'no memory to mark a refusal' '/fixture?fixture=deny&point=fail-refuse' \
        'waf: not inspected: no memory to refuse it'
    failed 'no memory to prepare Location' '/fixture?fixture=redirect&point=fail-location' \
        'waf: not inspected: no memory to refuse it'
    failed 'no memory to mark a redirect' '/fixture?fixture=redirect&point=fail-refuse' \
        'waf: not inspected: no memory to refuse it'
    failed 'no memory to copy the body under On' '/fixture?point=fail-copy' \
        'waf: the body is not inspected: no memory for a copy of it' \
        -H 'Expect:' --data-binary "@$WORK/large"
    seen 'the body read failure reached phase 2' 'waf: rule matched [id "5"]'
    failed 'no memory to mark a phase 2 denial' '/fixture?point=fail-refuse' \
        'waf: not inspected: no memory to refuse it' --data a=deny
    failed 'no memory to prepare a phase 2 Location' '/fixture?point=fail-location' \
        'waf: not inspected: no memory to refuse it' --data a=redirect
    failed 'no memory to mark a phase 2 redirect' '/fixture?point=fail-refuse' \
        'waf: not inspected: no memory to refuse it' --data a=redirect
}

echo "-- failed allocations"
stop_nginx
FAILING="$ROOT/target/leak-failure${WAF_CC:+-$WAF_CC}"
CARGO_TARGET_DIR="$FAILING" cargo build --manifest-path "$ROOT/Cargo.toml" --locked \
    --package waf-module --features test-alloc-failure >"$BUILD/failure-build.log" 2>&1 ||
    fail "the module did not build: $(tail -n30 "$BUILD/failure-build.log")"
conf "$FAILING/debug/libngx_http_waf_module.so"
start
failures
stop_nginx
echo "ok: each failed allocation lets the request pass, with a log line, and leaves nothing"
# A module without the feature makes nothing fail, and the test must see that.
conf "$MODULE_SO"
start
status=0
(failures) >"$WORK/red.log" 2>&1 || status=$?
if [ "$status" -ne 1 ] || ! grep -qF 'no "waf: not inspected: no memory"' "$WORK/red.log"; then
    fail "the failure cases passed without forced failures: $(cat "$WORK/red.log")"
fi
echo "ok: without the feature those cases fail"
# Also with debug assertions, which a release profile can turn on.
for assertions in false true; do
    if CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=$assertions cargo check \
        --manifest-path "$ROOT/Cargo.toml" --locked --release --package waf-module \
        --features test-alloc-failure --target-dir "$FAILING" >"$BUILD/refused.log" 2>&1; then
        fail "a release build with forced failures was not refused, debug assertions $assertions"
    fi
    grep -qF 'for test builds only' "$BUILD/refused.log" ||
        fail "the release build failed for another reason: $(tail -n20 "$BUILD/refused.log")"
done
echo "ok: a release build with forced failures is refused"

echo "-- many requests"
# The allocator and the caches of the engine settle first.
mixed 5
before="$(probe)"
mixed 20
after="$(probe)"
same 'in 2000 requests' "$before" "$after" \
    .pid .fds .pool.cycle_used .pool.cycle_blocks .pool.cycle_large .pool.cycle_cleanup
# KiB. It does not see a small leak on the Rust heap: that is for LeakSanitizer.
DIRTY_LIMIT=4096
dirty_before="$(field "$before" .smaps.private_dirty)"
dirty_after="$(field "$after" .smaps.private_dirty)"
[ "$dirty_before" -gt 0 ] && [ "$dirty_after" -gt 0 ] ||
    fail "the probe cannot read the private dirty memory"
[ "$((dirty_after - dirty_before))" -lt "$DIRTY_LIMIT" ] ||
    fail "private dirty memory grew from $dirty_before to $dirty_after KiB in 2000 requests"
echo "ok: 2000 requests, pool and descriptors the same, private dirty $dirty_before to $dirty_after KiB"

echo "-- phase 2 refusal ownership"
{
    cat "$WORK/large"
    printf '&fixture=redirect'
} >"$WORK/redirect"

# A small denial stays in a buffer. The redirect reads from a temporary file.
body_refusals() { # <count> <path> [curl option]...
    local count="$1" path="$2"
    shift 2
    many "$count" 403 "$path" "$@" --data a=deny
    many "$count" 302 "$path" "$@" -H 'Expect:' --data-binary "@$WORK/redirect"
}
body_refusals 100 /fixture
grep -F 'request: "POST /fixture ' "$WORK/error.log" | grep -F "$TO_FILE" >/dev/null ||
    fail 'the phase 2 redirect did not use a temporary file'
before="$(probe)"
body_refusals 1000 /fixture
[ "$(get /)" = served ] || fail 'ordinary requests do not continue after body refusals'
after="$(probe)"
same 'after 2000 body refusals' "$before" "$after" \
    .pid .fds .pool.cycle_used .pool.cycle_blocks .pool.cycle_large .pool.cycle_cleanup
[ "$(active "$before")" = "$(active "$after")" ] || fail 'body refusals left an active connection'
refusal_dirty_before="$(field "$before" .smaps.private_dirty)"
refusal_dirty_after="$(field "$after" .smaps.private_dirty)"
[ "$refusal_dirty_before" -gt 0 ] && [ "$refusal_dirty_after" -gt 0 ] ||
    fail 'the probe cannot read private dirty memory during body refusals'
[ "$((refusal_dirty_after - refusal_dirty_before))" -lt "$DIRTY_LIMIT" ] ||
    fail "private dirty memory grew from $refusal_dirty_before to $refusal_dirty_after KiB after body refusals"
echo "ok: 2000 body refusals, connections, pool and descriptors the same, private dirty $refusal_dirty_before to $refusal_dirty_after KiB"

echo "-- reloads"
master="$(cat "$WORK/nginx.pid")"
reloads() { # <times>
    local i tries old
    for ((i = 0; i < $1; i++)); do
        old="$(field "$(probe)" .pid)"
        kill -HUP "$master"
        # Until the new worker is the only one.
        for ((tries = 0; ; tries++)); do
            [ "$tries" -lt 600 ] || fail "the old worker $old did not leave"
            [ -e "/proc/$old" ] || break
            sleep 0.1
        done
        many 1 200 "$ATTACK"
    done
}
# master_counts: descriptors and own memory in KiB.
master_counts() {
    local fds=("/proc/$master/fd/"*) memory
    memory="$(awk '$1 == "RssAnon:" { print $2 }' "/proc/$master/status")"
    [[ -L ${fds[0]} && $memory =~ ^[0-9]+$ ]] || fail "cannot read the descriptors and memory of the master"
    echo "${#fds[@]} $memory"
}
# Requests one after another until the file $WORK/stop is there, or the test has ended; each
# result on a line.
stream() {
    while [ ! -e "$WORK/stop" ] && kill -0 "$$" 2>/dev/null; do
        curl -sS --max-time 10 -o /dev/null -w '%{http_code}\n' "$URL$ATTACK" || echo failed
        curl -sS --max-time 10 -o /dev/null -w '%{http_code}\n' \
            --data-binary "@$WORK/large" -H 'Expect:' "$URL/" || echo failed
    done >>"$WORK/stream"
}
# under_load <times>: reloads while requests run, then none runs any more.
under_load() {
    local pid got
    rm -f "$WORK/stop"
    : >"$WORK/stream"
    stream &
    pid=$!
    reloads "$1"
    : >"$WORK/stop"
    wait "$pid" || fail "the stream of requests failed"
    got="$(sort "$WORK/stream" | uniq -c | xargs)"
    [[ $got =~ ^[0-9]+\ 200$ ]] || fail "not all requests during the reloads were answered: $got"
}
# The memory of the master rises over the first reloads, then levels off.
under_load 15
counts="$(master_counts)"
read -r fds_before memory_before <<<"$counts"
# One more request, so that both snapshots are of a worker that has had the same.
reloads 1
worker_before="$(probe)"
under_load 10
reloads 1
counts="$(master_counts)"
read -r fds_after memory_after <<<"$counts"
worker_after="$(probe)"
[ "$fds_before" = "$fds_after" ] || fail "the master went from $fds_before to $fds_after descriptors"
RELOAD_LIMIT=8192
[ "$((memory_after - memory_before))" -lt "$RELOAD_LIMIT" ] ||
    fail "the master grew from $memory_before to $memory_after KiB in twelve reloads"
same 'in the worker after eleven reloads' "$worker_before" "$worker_after" \
    .fds .pool.cycle_used .pool.cycle_blocks .pool.cycle_large .pool.cycle_cleanup
dirty_before="$(field "$worker_before" .smaps.private_dirty)"
dirty_after="$(field "$worker_after" .smaps.private_dirty)"
[ "$((dirty_after - dirty_before))" -lt "$DIRTY_LIMIT" ] ||
    fail "the private dirty memory of a new worker grew from $dirty_before to $dirty_after KiB"
echo "ok: ten reloads under requests, new workers $dirty_before and $dirty_after KiB, master $memory_before to $memory_after KiB and $fds_after descriptors"
stop_nginx
if grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log"; then
    fail "nginx logged the above"
fi

# Valgrind sees a leak on the Rust heap, which the counts of the probe do not show. nginx runs
# in one process, which frees the configuration when it ends. The modules for it are built to
# stay loaded then: unloaded, the static data of their libraries would be gone at the check, and
# what only they point at would count as lost.
STAY_LOADED='-C link-arg=-Wl,-z,nodelete'
SUPPRESSIONS="$(dirname "$PROBER")/valgrind.supp"
# leak_check <module.so> [nginx]: a short mix of requests under Valgrind. The status is that of
# Valgrind: 99 when it has found a leak or an error; its report is $WORK/valgrind.log. Without
# a second argument it runs $PALLOC, an nginx where each allocation from a pool is one of its
# own, so that Valgrind sees an access past its end.
leak_check() {
    rm -f "$WORK/valgrind.log"
    single_run "$1" valgrind --tool=memcheck --leak-check=full --show-leak-kinds=definite,indirect \
        --errors-for-leak-kinds=definite,indirect --error-exitcode=99 --keep-debuginfo=yes \
        --suppressions="$SUPPRESSIONS" --log-file="$WORK/valgrind.log" "${2:-$PALLOC}"
}

echo "-- Valgrind"
STAYING="$ROOT/target/leak-valgrind${WAF_CC:+-$WAF_CC}"
RUSTFLAGS="$STAY_LOADED" CARGO_TARGET_DIR="$STAYING" cargo build \
    --manifest-path "$ROOT/Cargo.toml" --locked --release --package waf-module \
    >"$BUILD/valgrind-build.log" 2>&1 ||
    fail "the module did not build: $(tail -n30 "$BUILD/valgrind-build.log")"
PALLOC_DIR="$BUILD/nginx-palloc-$NGINX_MAINLINE"
build_nginx "$PALLOC_DIR" --with-compat ${WAF_CC:+"--with-cc=$WAF_CC"} \
    --with-cc-opt=-DNGX_DEBUG_PALLOC=1
PALLOC="$PALLOC_DIR/objs/nginx"
printf 'Include %s/crs-setup.conf.example\nInclude %s/rules/*.conf\n' "$CRS" "$CRS" >"$RULES"
status=0
leak_check "$STAYING/release/libngx_http_waf_module.so" || status=$?
[ "$status" -eq 0 ] || fail "Valgrind gave status $status: $(tail -n60 "$WORK/valgrind.log")"
seen 'the module under Valgrind' 'waf: rule matched [id "941'
echo "ok: no leak and no memory error under Valgrind"

echo "-- phase 2 refusals under Valgrind"
(
    cp "$REFUSALS" "$RULES"
    request_mix() {
        (URL=http://localhost body_refusals 20 / --unix-socket "$WORK/http.sock") &&
            [ "$(get /)" = served ]
    }
    status=0
    leak_check "$STAYING/release/libngx_http_waf_module.so" || status=$?
    [ "$status" -eq 0 ] || fail "Valgrind gave status $status after body refusals: $(tail -n60 "$WORK/valgrind.log")"
    echo "ok: no leak and no memory error under Valgrind after body refusals"
)

echo "-- planted leaks, in a copy of the module"
echo 'SecRule ARGS "@contains script" "id:941000,phase:2,pass,log"' >"$RULES"
# control <what> <line planted at the start of the inspection> <text of the prober, or nothing>
control() {
    build_control "$2"
    conf "$CONTROL_SO"
    start
    many 50 200 "$ATTACK"
    local status=0
    run_cases "$WORK/control.log" || status=$?
    stop_nginx
    if [ -z "$3" ]; then
        [ "$status" -eq 0 ] || fail "$1: $(cat "$WORK/control.log")"
    else
        [ "$status" -eq 1 ] || fail "$1: the prober gave status $status: $(cat "$WORK/control.log")"
        grep -qF -- "$3" "$WORK/control.log" || fail "$1: no \"$3\": $(cat "$WORK/control.log")"
    fi
    echo "ok: $1"
}
control 'the clean copy passes' '' ''
control 'a planted descriptor leak fails' \
    'core::mem::forget(std::fs::File::open("/dev/null"));' 'delta fds'
control 'a planted cycle pool leak fails' \
    'unsafe { nginx_sys::ngx_palloc((*nginx_sys::ngx_cycle).pool.cast(), 64) };' 'delta pool.cycle_used'
echo 'SecRule ARGS "@contains script" "id:941000,phase:2,pass,log"' >"$RULES"
RUSTFLAGS="$STAY_LOADED" build_control 'core::hint::black_box(Box::leak(Box::new([7u8; 99])));'
status=0
leak_check "$CONTROL_SO" || status=$?
# One record of the report has to be both: a definite loss and with a frame of the module.
if [ "$status" -ne 99 ] || ! awk '{ sub(/^==[0-9]+== ?/, "") }
    /bytes in [0-9,]+ blocks are definitely lost/ { lost = 1 }
    NF == 0 { lost = 0 }
    lost && /waf_module/ { found = 1 }
    END { exit !found }' "$WORK/valgrind.log"; then
    fail "a planted Rust heap leak: status $status: $(tail -n40 "$WORK/valgrind.log")"
fi
echo "ok: a planted Rust heap leak fails under Valgrind"

# One byte past an allocation of 7 bytes from the pool of a request. In the pool of the normal
# nginx it is memory like any other.
RUSTFLAGS="$STAY_LOADED" build_control \
    'unsafe { nginx_sys::ngx_pnalloc((*r).pool, 7).cast::<u8>().add(7).write_volatile(1) };'
status=0
leak_check "$CONTROL_SO" "$NGINX" || status=$?
[ "$status" -eq 0 ] || fail "the pool overflow under the normal nginx: status $status: $(tail -n40 "$WORK/valgrind.log")"
status=0
leak_check "$CONTROL_SO" || status=$?
if [ "$status" -ne 99 ] || ! awk '{ sub(/^==[0-9]+== ?/, "") }
    /^Invalid write of size 1/ { bad = 1 }
    NF == 0 { bad = 0 }
    bad && /waf_module/ { found = 1 }
    END { exit !found }' "$WORK/valgrind.log"; then
    fail "a planted pool overflow: status $status: $(tail -n40 "$WORK/valgrind.log")"
fi
echo "ok: a planted pool overflow fails under Valgrind, and passes in the pools of the normal nginx"

# red <what> <text> <command>...: the check must fail, and say this.
red() {
    local what="$1" text="$2" status=0
    shift 2
    (
        "$@"
    ) >"$WORK/red.log" 2>&1 || status=$?
    if [ "$status" -ne 1 ] || ! grep -qF -- "$text" "$WORK/red.log"; then
        fail "$what: status $status, no \"$text\": $(cat "$WORK/red.log")"
    fi
    echo "ok: $what"
}
# aborted_control <what> <line> <text> <command>...: a check of the aborted bodies, on a
# module with this line.
aborted_control() {
    build_control "$2"
    conf "$CONTROL_SO"
    start
    local what="$1" text="$3"
    shift 3
    red "$what" "$text" "$@"
    stop_nginx
}
aborted_control 'a planted descriptor leak fails for a client that leaves' \
    'core::mem::forget(std::fs::File::open("/dev/null"));' 'fds went from' left_early
aborted_control 'a planted cycle pool leak fails for a client that leaves' \
    'unsafe { nginx_sys::ngx_palloc((*nginx_sys::ngx_cycle).pool.cast(), 64) };' \
    'pool.cycle_used went from' left_early
# Without the call that gives the reference back, nginx never frees such a request.
build_control '' '        ngx_http_finalize_request(r, NGX_DONE as ngx_int_t);'
conf "$CONTROL_SO"
start
red 'a request that is not given back keeps its connection' 'active connections went from' broken_and_gone
# Fast, because the connection of that request would be waited for.
stop_nginx TERM
echo "module leak test: ok"
