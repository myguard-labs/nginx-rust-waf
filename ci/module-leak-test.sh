#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Leak test of the module with the probe of nginx-module-testkit. The probe is a module of its
# own, loaded beside ours, that reports the descriptors, the cycle pool and the private dirty
# memory of the worker. An ordinary request, an attack and a request with a body must leave
# them as they were, many requests must not make them grow, and reloads neither. Planted leaks
# in a copy of the module show that the test can fail.
#
#   ci/module-leak-test.sh <nginx> <module.so> <directory of the CRS>
#
# <nginx> is the one that ci/run.sh builds. NGINX_BUILD_DIR is set as for the module build.
# The testkit is fetched at TESTKIT_VERSION, a full commit id, into .build/leak/; nothing of
# it is part of this repository or of the module. It needs jq and the headers of OpenSSL,
# zlib and nghttp2. LEAK_LIMIT_SECONDS (600) is the limit for the whole test,
# without the wait for another one with the same compiler.
set -euo pipefail

[ "$#" -eq 3 ] || { echo "usage: $0 <nginx> <module.so> <crs directory>" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/.build/leak${WAF_CC:+-$WAF_CC}"
mkdir -p "$BUILD"

# A test that hangs ends here, with its nginx. One test at a time uses BUILD; the test and
# its nginx do not get the lock.
if [ -z "${LEAK_GUARDED:-}" ]; then
    limit="${LEAK_LIMIT_SECONDS:-600}"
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
    waf_rules_file $RULES;
    server { listen unix:$WORK/up.sock; location / { return 200 'served\n'; } }
    server {
        listen 127.0.0.1:$PORT;
        listen unix:$WORK/http.sock;
        waf on;
        location = /__probe { waf off; test_ref_probe; }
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

# A body that stays in the buffer, and one that goes to a temporary file.
printf 'a=%s' "$(head -c 100 /dev/zero | tr '\0' x)" >"$WORK/small"
printf 'a=%s' "$(head -c 32768 /dev/zero | tr '\0' x)" >"$WORK/large"
ATTACK='/?q=%3Cscript%3Ealert(1)%3C/script%3E'

# many <count> <path> <curl option>...: every one must be answered with 200.
many() {
    local count="$1" path="$2" got i
    shift 2
    got="$(for ((i = 0; i < count; i++)); do printf 'url = "%s"\noutput = "/dev/null"\n' "$URL$path"; done |
        curl -sS --globoff --max-time 120 -w '%{http_code}\n' "$@" -K -)" || fail "no answer for $path"
    got="$(sort <<<"$got" | uniq -c | xargs)"
    [ "$got" = "$count 200" ] || fail "not $count answers with 200 for $path: $got"
}

# mixed <factor>: all kinds of request, factor times 100 of them.
mixed() {
    many "$((60 * $1))" '/?q=hello'
    many "$((25 * $1))" "$ATTACK"
    many "$((10 * $1))" / --data-binary "@$WORK/small"
    many "$((5 * $1))" / -H 'Expect:' --data-binary "@$WORK/large"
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
        many 1 "$ATTACK"
    done
}
# master_counts: descriptors and own memory in KiB.
master_counts() {
    local fds=("/proc/$master/fd/"*) memory
    memory="$(awk '$1 == "RssAnon:" { print $2 }' "/proc/$master/status")"
    [[ -L ${fds[0]} && $memory =~ ^[0-9]+$ ]] || fail "cannot read the descriptors and memory of the master"
    echo "${#fds[@]} $memory"
}
# The memory of the master rises over the first reloads, then levels off.
reloads 15
counts="$(master_counts)"
read -r fds_before memory_before <<<"$counts"
worker_before="$(probe)"
reloads 10
counts="$(master_counts)"
read -r fds_after memory_after <<<"$counts"
worker_after="$(probe)"
[ "$fds_before" = "$fds_after" ] || fail "the master went from $fds_before to $fds_after descriptors"
RELOAD_LIMIT=8192
[ "$((memory_after - memory_before))" -lt "$RELOAD_LIMIT" ] ||
    fail "the master grew from $memory_before to $memory_after KiB in ten reloads"
same 'in the worker after ten reloads' "$worker_before" "$worker_after" \
    .fds .pool.cycle_used .pool.cycle_blocks .pool.cycle_large .pool.cycle_cleanup
echo "ok: ten reloads, master $memory_before to $memory_after KiB and $fds_after descriptors"
stop_nginx
if grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log"; then
    fail "nginx logged the above"
fi

echo "-- planted leaks, in a copy of the module"
echo 'SecRule ARGS "@contains script" "id:941000,phase:2,pass,log"' >"$RULES"
# control <what> <line planted at the start of the inspection> <text of the prober, or nothing>
control() {
    build_control "$2"
    conf "$CONTROL_SO"
    start
    many 50 "$ATTACK"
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
echo "module leak test: ok"
