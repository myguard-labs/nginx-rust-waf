#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Clients that are slow, leave early or send less than they said, a cancelled HTTP/2 stream,
# and a short soak. The clients are the stock rules of nginx-module-testkit and its HTTP/2
# cancel scenario, with a few of our own for request bodies. After each case the worker
# serves the next request, has no connection in use and no descriptor open that it did not
# have before, and the log has no alert. The soak sends a fixed number of requests over
# HTTP/1.1 and HTTP/2, some that match a rule and some that pass, and counts them in the
# logs. During the soak, a worker that answers nothing for some seconds gets its
# backtrace printed.
#
#   ci/module-client-test.sh <nginx> <module.so>
#
# NGINX_BUILD_DIR is set as for the module build. The testkit is fetched at TESTKIT_VERSION
# into .build/client/. It needs curl with HTTP/2, jq, python3, eu-stack and the headers of
# OpenSSL, zlib and nghttp2. REFUSE=1 includes blocking in the soak.
# CLIENT_LIMIT_SECONDS (600) is the limit for the whole test, without the wait for another
# one with the same compiler.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <nginx> <module.so>" >&2; exit 2; }

# Bound and normalize decimal inputs before they reach shell arithmetic.
positive_decimal() {
    local name="$1" value="$2"
    if [[ ! $value =~ ^[0-9]{1,9}$ ]] || [ "$((10#$value))" -eq 0 ]; then
        echo "error: $name must be a positive decimal of at most 9 digits" >&2
        return 2
    fi
    echo "$((10#$value))"
}
# Each matching request logs a line, and a worker writes at most 500 a second.
PASSING="$(positive_decimal SOAK_PASSING "${SOAK_PASSING:-1000}")"
MATCHING="$(positive_decimal SOAK_MATCHING "${SOAK_MATCHING:-60}")"
STALL="$(positive_decimal SOAK_STALL_SECONDS "${SOAK_STALL_SECONDS:-10}")"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/.build/client${WAF_CC:+-$WAF_CC}"
mkdir -p "$BUILD"

# A test that hangs ends here, with its nginx. One test at a time uses BUILD.
if [ -z "${CLIENT_GUARDED:-}" ]; then
    limit="$(positive_decimal CLIENT_LIMIT_SECONDS "${CLIENT_LIMIT_SECONDS:-600}")"
    status=0
    exec 9>"$BUILD.lock"
    flock 9
    CLIENT_GUARDED=1 timeout -k 30 "$limit" "$BASH" "$0" "$@" 9>&- || status=$?
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        echo "error: hang guard: the client test did not end within $limit seconds" >&2
    fi
    exit "$status"
fi

NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
: "${NGINX_BUILD_DIR:?the nginx build directory, as ci/run.sh sets it}"
REFUSE="${REFUSE:-0}"
[[ $REFUSE == 0 || $REFUSE == 1 ]] || { echo "error: REFUSE must be 0 or 1" >&2; exit 2; }
# shellcheck source=ci/tools/versions-env.sh
source "$ROOT/ci/tools/versions-env.sh"
load_versions_env "$ROOT/.github/versions.env"
[[ ${TESTKIT_VERSION:-} =~ ^[0-9a-f]{40}$ ]] ||
    { echo "error: TESTKIT_VERSION is not a full commit id" >&2; exit 2; }
command -v eu-stack >/dev/null || { echo "error: no eu-stack (ci/install-tools.sh build)" >&2; exit 2; }
# shellcheck source=ci/tools/nginx-instance.sh
source "$ROOT/ci/tools/nginx-instance.sh"

# A test that did not pass can leave a worker that hangs or is stopped. A quit does not end
# it, and it outlives a master that is killed, so it is killed first.
PASSED=
end_test() {
    local workers=()
    if [ -z "$PASSED" ] && [ -s "$WORK/nginx.pid" ]; then
        read -ra workers <<<"$(cat "/proc/$(cat "$WORK/nginx.pid")/task/"*/children 2>/dev/null)" || true
        [ "${#workers[@]}" -eq 0 ] || kill -KILL "${workers[@]}" 2>/dev/null || true
    fi
    cleanup
}
trap end_test EXIT

fail() {
    echo "error: $*" >&2
    exit 1
}

# shellcheck source=ci/tools/leak-build.sh
source "$ROOT/ci/tools/leak-build.sh"
# Sets PROBE_SO and PROBER.
build_testkit
KIT="$(dirname "$PROBER")/../.."

PORT="$(python3 -I -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])')"
CONF="$WORK/nginx.conf"
# As root, the workers run as another user.
chmod 711 "$WORK"
mkdir -p "$WORK/logs"
# The body that the HTTP/2 scenario of the testkit asks for.
head -c 262144 /dev/zero >"$WORK/payload.bin"
chmod 644 "$WORK/payload.bin"

echo 'SecRule ARGS "@contains clientmarker" "id:101,phase:2,pass,log"' >"$WORK/client.conf"
# The soak counts one rule, which nothing but the word matches.
echo 'SecRule ARGS "@contains soakmatch" "id:100,phase:2,pass,log"' >"$WORK/soak.conf"
if [ "$REFUSE" = 1 ]; then
    sed -i '1i SecRuleEngine On' "$WORK/soak.conf"
    echo 'SecRule ARGS "@contains soakdeny" "id:102,phase:2,deny,log"' >>"$WORK/soak.conf"
fi
chmod 644 "$WORK/client.conf" "$WORK/soak.conf"

# One worker: a stopped one stops everything, and the probe answers from it.
cat >"$CONF" <<CONF
load_module $PROBE_SO;
load_module $MODULE_SO;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events { worker_connections 256; }
http {
    access_log off;
    sendfile off;
    $TEMP_PATHS
    client_body_buffer_size 4k;
    client_max_body_size 64k;
    keepalive_requests 100000;
    proxy_http_version 1.0;
    test_ref_zone client 1m;
    log_format h2_lifecycle '\$uri|\$body_bytes_sent';
    log_format soak '\$server_protocol \$status \$request_method \$uri';
    server { listen unix:$WORK/up.sock; location / { return 200 'served\n'; } }
    server {
        listen 127.0.0.1:$PORT;
        listen unix:$WORK/http.sock;
        http2 on;
        waf on;
        waf_rules_file client.conf;
        access_log $WORK/logs/h2-lifecycle.log h2_lifecycle;
        location = /__probe { test_ref_probe; }
        location = /cancel.bin { alias $WORK/payload.bin; }
        location = /survive.bin { alias $WORK/payload.bin; }
        location / { proxy_pass http://unix:$WORK/up.sock; }
    }
    server {
        listen unix:$WORK/soak.sock;
        http2 on;
        waf on;
        waf_rules_file soak.conf;
        access_log $WORK/soak.log soak;
        location / { proxy_pass http://unix:$WORK/up.sock; }
    }
}
CONF

probe() {
    curl -sS --fail --max-time 10 "http://127.0.0.1:$PORT/__probe" || fail "no answer from the probe"
}

# The connections of the worker that are in use, the one of the probe too.
active() {
    local snapshot value
    snapshot="$(probe)" || return 1
    value="$(jq -er '.connections.total - .connections.free' <<<"$snapshot")" ||
        fail "no connection counts in the probe: $snapshot"
    echo "$value"
}

# settled <command> <value>: waits for the command to print the value, prints the last one.
settled() {
    local now='' tries
    for ((tries = 0; tries < 100; tries++)); do
        now="$("$1")"
        [ "$now" != "$2" ] || break
        sleep 0.1
    done
    echo "$now"
}

no_alerts() {
    local status=0
    grep -E '\[(alert|crit|emerg)\]' "$WORK/error.log" || status=$?
    case "$status" in
        0) fail "nginx logged the above" ;;
        1) return 0 ;;
        *) fail "could not read nginx error log (grep status $status)" ;;
    esac
}

# clean <case>: the worker serves the next request, holds nothing of the case, and said
# nothing bad.
clean() {
    local now
    [ "$(get /)" = served ] || fail "$1: the next request was not served"
    now="$(settled active "$BASE_ACTIVE")"
    [ "$now" = "$BASE_ACTIVE" ] || fail "$1: active connections went from $BASE_ACTIVE to $now"
    now="$(settled fds "$BASE_FDS")"
    [ "$now" = "$BASE_FDS" ] || fail "$1: open descriptors went from $BASE_FDS to $now"
    no_alerts
}

# prober_case <file> <name>: one case of a rule file, then clean.
prober_case() {
    "$PROBER" -H 127.0.0.1 -p "$PORT" -t 20000 -e "$WORK/error.log" "$1" >"$WORK/prober.log" 2>&1 ||
        fail "$2: $(cat "$WORK/prober.log")"
    grep -q '^ok' "$WORK/prober.log" || fail "$2: the prober ran nothing: $(cat "$WORK/prober.log")"
    clean "$2"
}

# rule_file <file>: each case of it on its own.
rule_file() {
    local dir="$WORK/cases" case_file name
    rm -rf "${dir:?}"
    mkdir "$dir"
    awk -v dir="$dir" '/^name[ \t]/ { n++; file = sprintf("%s/%03d.rule", dir, n) }
        file != "" { print > file }' "$1"
    for case_file in "$dir"/*.rule; do
        [ -f "$case_file" ] || fail "no case in $1"
        name="$(basename "$1"): $(sed -n '1s/^name[ \t]*//p' "$case_file")"
        # The case before was checked for alerts. What is logged now is of this case.
        no_alerts
        : >"$WORK/error.log"
        prober_case "$case_file" "$name"
        if [[ $name == *'is inspected' ]]; then
            grep -qF 'waf: rule matched [id "101"]' "$WORK/error.log" ||
                fail "$name: no rule matched the body"
            INSPECTED=$((INSPECTED + 1))
        fi
        CASES=$((CASES + 1))
    done
}

# Bodies, which the stock rules of the testkit hardly have: the module waits for them. A
# case whose name ends in "is inspected" sends an inert marker and must log a match.
body_rules() {
    local head='send POST / HTTP/1.1\r\n
send Host: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n'
    cat <<RULES
name a body sent slowly is inspected
$head
send Content-Length: 14\r\nConnection: close\r\n\r\n
send_slow 3 40
send a=clientmarker
expect status=200
delta fds == 0

name a body with a pause in the middle is inspected
$head
send Content-Length: 14\r\nConnection: close\r\n\r\n
send a=client
pause 300
send marker
expect status=200
delta fds == 0

name a client that resets in the middle of a body
$head
send Content-Length: 100\r\n\r\n
send a=hello
pause 100
abort 0
delta fds == 0

name a body shorter than declared, then a half-close
$head
send Content-Length: 100\r\nConnection: close\r\n\r\n
send a=hello
shutdown 1
expect_close_within 5000
delta fds == 0

name a chunked body dribbled, then left
$head
send Transfer-Encoding: chunked\r\n\r\n
send_slow_chunks 40
send 3\r\na=h\r\n3\r\nell\r\n
abort 0
delta fds == 0
RULES
}

# The HTTP/2 cancel scenario of the testkit: two streams, one reset while its answer goes.
h2_cancel_answer() {
    # Bash defers these traps until the foreground driver wrapper has reaped its group.
    trap 'exit 143' TERM
    trap 'exit 130' INT
    if ! PROBER_LIB="$KIT/ci/prober/lib.sh" PROBER_RESOLVED_PORT="$PORT" PROBER_PREFIX="$WORK" \
        python3 -I - "$BASH" "$KIT/ci/prober/scenarios/h2-stream-cancel/driver.sh" >"$WORK/h2.log" 2>&1 <<'PYTHON'
import ctypes
from contextlib import suppress
import os
import signal
import subprocess
import sys
import time

# Adopt orphaned driver descendants so teardown can reap them even without an init reaper.
PR_SET_CHILD_SUBREAPER = 36
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
    raise OSError(os.strerror(ctypes.get_errno()))

interrupted = 0


def stop(signum, _frame):
    global interrupted
    interrupted = signum


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
# Only this driver uses foreground timeouts. Its nested limits still apply, but its
# Python client and probe reads stay in the same private group as the driver.
deadline = time.monotonic() + 120
timed_out = False
with subprocess.Popen([
    sys.argv[1], "-c",
    'timeout() { command timeout --foreground "$@"; }; source "$0"', sys.argv[2],
], start_new_session=True) as driver:
    while not interrupted and time.monotonic() < deadline:
        if os.waitid(os.P_PID, driver.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
            break
        time.sleep(0.05)
    else:
        timed_out = not interrupted

    # Keep the unreaped leader's PID reserved until the group signal is sent.
    with suppress(ProcessLookupError):
        os.killpg(driver.pid, signal.SIGKILL)
    status = driver.wait()
    with suppress(ChildProcessError):
        while True:
            os.wait()

if interrupted:
    sys.exit(128 + interrupted)
if timed_out:
    print("HTTP/2 cancel driver exceeded 120 seconds", file=sys.stderr)
    sys.exit(124)
sys.exit(status if status >= 0 else 128 - status)
PYTHON
    then
        fail "the HTTP/2 cancel scenario: $(cat "$WORK/h2.log")"
    fi
    trap - INT TERM
    grep -qx '1\.\.7' "$WORK/h2.log" && [ "$(grep -c '^ok ' "$WORK/h2.log")" -eq 7 ] ||
        fail "the HTTP/2 cancel scenario did not pass its seven checks: $(cat "$WORK/h2.log")"
}
h2_cancel_body() {
    local out
    # The scenario before has its own cancel in the log. It was checked for alerts.
    : >"$WORK/error.log"
    out="$(timeout --foreground 30 python3 -I "$ROOT/ci/tools/client-cancel.py" "$WORK/http.sock")" ||
        fail "a stream cancelled during its body"
    [ "$out" = ok ] || fail "a stream cancelled during its body: $out"
    grep -qF 'client canceled stream 1' "$WORK/error.log" || fail "nginx did not see the cancel"
}

# stacks: the backtrace of each worker. Where ptrace is for root only, sudo is tried.
stacks() {
    local pid pids out
    read -ra pids <<<"$(cat "/proc/$(cat "$WORK/nginx.pid")/task/"*/children)"
    for pid in "${pids[@]}"; do
        echo "-- backtrace of worker $pid"
        # eu-stack also fails when only a part of the stack has no name.
        out="$(timeout --foreground 30 eu-stack -p "$pid" 2>&1)" || true
        [[ $out == *'#0'* ]] || out="$(timeout --foreground 30 sudo -n "$(command -v eu-stack)" -p "$pid" 2>&1)" || true
        printf '%s\n' "$out"
    done
}

# urls <count> <url>: a curl config with the url this often.
urls() {
    local i
    for ((i = 0; i < $1; i++)); do
        printf 'url = "%s"\noutput = "/dev/null"\n' "$2"
    done
}

# send <count> <protocol option> <url> [curl option]...: the requests of one client. Only
# for the background: curl takes the place of the shell, so that a kill reaches it.
send() {
    local count="$1" protocol="$2" url="$3"
    shift 3
    exec curl -sS --globoff "$protocol" --parallel --parallel-max 8 --max-time 30 \
        --unix-socket "$WORK/soak.sock" "$@" -K <(urls "$count" "$url")
}

# The soak has an overall limit as well as a per-stall limit.
SOAK_LIMIT=60

# soak: all kinds at the same time, under the hang guard.
soak() {
    : >"$WORK/soak.log"
    : >"$WORK/error.log"
    local pids=() protocol url=http://localhost
    for protocol in --http1.1 --http2-prior-knowledge; do
        send "$PASSING" "$protocol" "$url/pass?q=hello" &
        pids+=($!)
        send "$PASSING" "$protocol" "$url/pass-body" --data-binary 'a=hello' &
        pids+=($!)
        send "$MATCHING" "$protocol" "$url/match?q=soakmatch" &
        pids+=($!)
        send "$MATCHING" "$protocol" "$url/match-body" --data-binary 'a=soakmatch' &
        pids+=($!)
        if [ "$REFUSE" = 1 ]; then
            send "$MATCHING" "$protocol" "$url/refuse?q=soakdeny" &
            pids+=($!)
        fi
    done
    local start="$SECONDS" last=0 now idle=0 pid running status=0
    while :; do
        running=0
        for pid in "${pids[@]}"; do
            ! kill -0 "$pid" 2>/dev/null || running=1
        done
        [ "$running" = 1 ] || break
        sleep 1
        now="$(wc -l <"$WORK/soak.log")"
        if [ "$now" = "$last" ]; then
            idle=$((idle + 1))
        else
            idle=0
            last="$now"
        fi
        if [ "$idle" -ge "$STALL" ] || [ $((SECONDS - start)) -ge "$SOAK_LIMIT" ]; then
            stacks
            kill "${pids[@]}" 2>/dev/null || true
            wait "${pids[@]}" 2>/dev/null || true
            if [ "$idle" -ge "$STALL" ]; then
                fail "hang guard: no request finished for $STALL seconds"
            fi
            fail "the soak did not end within $SOAK_LIMIT seconds"
        fi
    done
    for pid in "${pids[@]}"; do
        wait "$pid" || status=1
    done
    [ "$status" -eq 0 ] || fail "a client of the soak failed"
}

# logged <count> <line>: this many lines of the access log are exactly this one.
logged() {
    local got
    got="$(grep -cxF -- "$2" "$WORK/soak.log")" || true
    [ "$got" = "$1" ] || fail "$got requests \"$2\" in the access log, not $1"
}

# matches <matching> <error-log>: each rule-100 warning must belong to a matching route.
matches() {
    local events total protocol route target got
    events="$(grep -F 'waf: rule matched [id "100"]' "$2")" ||
        [ "$?" -eq 1 ] || fail "could not read the error log: $2"
    total="$(awk 'NF { n++ } END { print n+0 }' <<<"$events")"
    [ "$total" -eq "$((4 * $1))" ] || fail "$total matches of rule 100 in the error log, not $((4 * $1))"
    for protocol in HTTP/1.1 HTTP/2.0; do
        for route in 'GET /match?q=soakmatch' 'POST /match-body'; do
            target="${route#* }"
            got="$(awk -v uri="[uri \"$target\"]" -v request=", request: \"$route $protocol\"" '
                index($0, uri) && index($0, request) { n++ }
                END { print n+0 }
            ' <<<"$events")"
            [ "$got" -eq "$1" ] || fail "$got matches of rule 100 for $route over $protocol, not $1"
        done
    done
}

# counts <passing> <matching>: of each protocol, in the access log and the error log.
counts() {
    local protocol total=0 got
    for protocol in HTTP/1.1 HTTP/2.0; do
        logged "$1" "$protocol 200 GET /pass"
        logged "$1" "$protocol 200 POST /pass-body"
        logged "$2" "$protocol 200 GET /match"
        logged "$2" "$protocol 200 POST /match-body"
        total=$((total + 2 * $1 + 2 * $2))
        if [ "$REFUSE" = 1 ]; then
            logged "$2" "$protocol 403 GET /refuse"
            total=$((total + $2))
        fi
    done
    got="$(wc -l <"$WORK/soak.log")"
    [ "$got" = "$total" ] || fail "$got requests in the access log, not $total"
    matches "$2" "$WORK/error.log"
    if [ "$REFUSE" = 1 ]; then
        got="$(grep -cF 'waf: refused with status 403 [rule "102"]' "$WORK/error.log")" || true
        [ "$got" -eq "$((2 * $2))" ] || fail "$got refusals of rule 102, not $((2 * $2))"
    fi
}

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

: >"$WORK/error.log"
nginx -c "$CONF" 2>"$WORK/start.log" || fail "nginx did not start: $(tail -n5 "$WORK/start.log")"
[ "$(get /)" = served ] || fail "no answer from nginx"
# What a worker sets up at its first request of a kind stays.
curl -sS --fail --max-time 10 --unix-socket "$WORK/http.sock" --http2-prior-knowledge \
    --data-binary a=hello -o /dev/null http://localhost/ || fail "no answer over HTTP/2"
BASE_ACTIVE="$(active)"
sleep 0.5
BASE_ACTIVE="$(active)"
BASE_FDS="$(fds)"

echo "-- slow, aborted and short requests: the stock rules of the testkit, and bodies"
CASES=0
INSPECTED=0
# Only ordinary lifecycle cases are registered here. The stock directory also has
# unrelated protocol batteries. Take the first three reset cases; the fourth is
# a separate slow-dribble scenario, already covered by slow-headers below.
awk '/^name[ \t]/ { n++ } n > 0 && n <= 3 { print }' "$KIT/rules/stock/abort.rule" >"$WORK/abort.rule"
for file in "$WORK/abort.rule" "$KIT/rules/stock/slow-headers.rule" \
    "$KIT/rules/stock/short-body.rule" "$KIT/rules/stock/chunked-trickle.rule"; do
    rule_file "$file"
done
# The stock probe location can answer without reading a body. Also run its short-body
# rule against the proxy location, where the WAF must wait for the missing bytes.
sed 's@POST /__probe HTTP/1.1@POST / HTTP/1.1@' "$KIT/rules/stock/short-body.rule" >"$WORK/short-body-proxy.rule"
rule_file "$WORK/short-body-proxy.rule"
body_rules >"$WORK/body.rule"
rule_file "$WORK/body.rule"
[ "$INSPECTED" -eq 2 ] || fail "$INSPECTED bodies checked for a match, not 2"
echo "ok: $CASES cases, each leaves no connection and no descriptor, and the next request is served"

echo "-- HTTP/2 stream cancels"
h2_cancel_answer
clean 'a stream reset while its answer goes'
h2_cancel_body
clean 'a stream reset during its body'
echo "ok: a cancelled stream leaves the others and the worker as they were"

# A client that sends a part of a request and stays.
held() {
    python3 -I -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\na=")
print("sent", flush=True)
time.sleep(60)' "$WORK/http.sock" >"$WORK/held.log" &
    HELD=$!
    for _ in {1..100}; do
        [ ! -s "$WORK/held.log" ] || break
        sleep 0.1
    done
}
held
red 'a connection that stays open is seen' 'active connections went from' clean 'held client'
kill "$HELD"
wait "$HELD" 2>/dev/null || true
clean 'after the held client left'

echo "-- soak"
soak
# Wait for request finalization before counting access and error logs.
clean 'the soak'
counts "$PASSING" "$MATCHING"
echo "ok: $(wc -l <"$WORK/soak.log") requests over HTTP/1.1 and HTTP/2, each counted"
red 'a wrong count of matches is seen' 'matches of rule 100 in the error log' \
    matches "$((MATCHING + 1))" "$WORK/error.log"

# Keep the total and protocol counts intact, but attribute one warning to a passing GET.
awk '
    !swapped && index($0, "waf: rule matched [id \"100\"]") &&
        index($0, ", request: \"GET /match?q=soakmatch HTTP/1.1\"") {
        gsub(/\/match\?q=soakmatch/, "/pass?q=hello")
        swapped = 1
    }
    { print }
' "$WORK/error.log" >"$WORK/swapped.log"
red 'a matching rule on a passing route is seen' 'matches of rule 100 for GET /match?q=soakmatch over HTTP/1.1' \
    matches "$MATCHING" "$WORK/swapped.log"

# A stopped worker is a hang. Shorter waits: nothing can finish.
read -ra workers <<<"$(cat "/proc/$(cat "$WORK/nginx.pid")/task/"*/children)"
kill -STOP "${workers[@]}"
STALL=3
red 'a stopped worker is caught by the hang guard' 'hang guard: no request finished' soak
kill -CONT "${workers[@]}"
grep -qE '^#0 +0x' "$WORK/red.log" || fail "no backtrace in the report: $(cat "$WORK/red.log")"
grep -m1 -A4 '^TID' "$WORK/red.log"
# The worker goes on, and is done with what the dead clients had sent before it is stopped.
clean 'after the stopped worker went on'
stop_nginx
no_alerts
PASSED=1
echo "module client test: ok"
