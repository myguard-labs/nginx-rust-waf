#!/usr/bin/env bash
# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Run the body-chain and file-read controls with one stock nginx worker.
#   ci/module-body-test.sh <nginx> <module.so> [full|cap|file|eof|unreadable]
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 <nginx> <module.so> [full|cap|file|eof|unreadable]" >&2
  exit 2
fi
NGINX="$(realpath -e -- "$1")"
MODULE_SO="$(realpath -e -- "$2")"
TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")/tools" && pwd)"
# shellcheck source=ci/tools/nginx-instance.sh
source "$TOOLS/nginx-instance.sh"

fail() {
  echo "error: $*" >&2
  exit 1
}

chmod 711 "$WORK"
CONF="$WORK/nginx.conf"
LIMIT=13107200
cat >"$WORK/rules.conf" <<RULES
SecRule REQUEST_BODY_LENGTH "@eq $LIMIT" "id:1,phase:2,pass,log"
SecRule TX:waf_inbound_data_error "@eq 1" "id:2,phase:2,pass,log"
SecRule ARGS_POST:sample "@streq ordinary" "id:3,phase:2,pass,log"
SecRule ARGS_GET:sample "@streq ordinary" "id:4,phase:2,pass,log"
RULES

configure() {
  local module="${1//\\/\\\\}"
  module="${module//\"/\\\"}"
  cat >"$CONF" <<CONF
load_module "$module";
env LLVM_PROFILE_FILE;
env WAF_TEST_BODY_FAULT;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
events {}
http {
    $TEMP_PATHS
    access_log off;
    server {
        listen unix:$WORK/http.sock;
        waf on;
        waf_rules_file rules.conf;
        client_max_body_size 20m;
        location /health { return 200 healthy; }
        location /memory {
            client_body_buffer_size 16m;
            proxy_pass http://unix:$WORK/up.sock;
        }
        location /file {
            client_body_in_file_only on;
            client_body_temp_path $WORK/files;
            proxy_pass http://unix:$WORK/up.sock;
        }
    }
    server {
        listen unix:$WORK/up.sock;
        return 200 "backend \$content_length";
    }
}
CONF
}

start() { nginx -c "$CONF"; }
worker() {
  local master
  master="$(cat "$WORK/nginx.pid")"
  xargs <"/proc/$master/task/$master/children"
}

# The first two chunks fill the inspection limit. The over-cap request has a
# third chunk larger than nginx's 128-byte coalescing threshold.
memory_request() {
  local mode="$1" extra=0 expected=1 result
  if [ "$mode" = cap ]; then
    extra=256
    expected='1 2'
  fi
  python3 -I - "$WORK/chunks" "$LIMIT" "$extra" <<'PY'
import sys

path, limit, extra = sys.argv[1:]
half = int(limit) // 2
with open(path, "wb") as stream:
    for size in (half, half, int(extra)):
        if size:
            stream.write(f"{size:x}\r\n".encode() + b"x" * size + b"\r\n")
    stream.write(b"0\r\n\r\n")
PY
  result="$(python3 -I "$TOOLS/live-client.py" raw "$WORK/http.sock" \
    'POST /memory HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n' \
    "@$WORK/chunks")"
  [ "$result" = "$(printf 'backend %d\n200' "$((LIMIT + extra))")" ] || fail "$mode: $result"
  [ "$(rule_ids)" = "$expected" ] || fail "$mode: rule IDs '$(rule_ids)', expected '$expected'"
  ! grep -qE 'buffered to a temporary file|body is not inspected' "$WORK/error.log" \
    || fail "$mode: expected buffered memory and a successful read"
}

rule_ids() {
  grep -oE '\[id "[0-9]+"\]' "$WORK/error.log" | cut -d '"' -f 2 | paste -sd ' ' - || true
}

file_request() {
  local body='sample=ordinary' reply saved
  reply="$(curl -sS --max-time 10 --unix-socket "$WORK/http.sock" -w '\n%{http_code}' \
    --data "$body" 'http://localhost/file?sample=ordinary')"
  [ "$reply" = "$(printf 'backend %d\n200' "${#body}")" ] || fail "file request: $reply"
  saved="$(find "$WORK/files" -type f)"
  [ -f "$saved" ] || fail "file request: expected exactly one saved body"
  printf '%s' "$body" | cmp - "$saved" \
    || fail "file request: nginx did not preserve the body"
  rm -- "$saved"
}

expect_file_read() {
  local reason="${1:-}" ids='3 4' count=0 log
  if [ -n "$reason" ]; then
    ids=4
    count=1
    log="$(grep -F " waf: the body is not inspected: $reason, client: " "$WORK/error.log")" \
      || fail "file request: missing exact diagnostic '$reason'"
    printf '%s\n' "$log"
  fi
  [ "$(grep -cF 'waf: the body is not inspected:' "$WORK/error.log" || true)" -eq "$count" ] \
    || fail "file request: expected $count read errors"
  [ "$(rule_ids)" = "$ids" ] || fail "file request: rule IDs '$(rule_ids)', expected '$ids'"
}

run() {
  local mode="$1" reason='' before descriptors
  : >"$WORK/error.log"
  case "$mode" in
    full | cap | file)
      configure "$MODULE_SO"
      start
      ;;
    eof | unreadable)
      # Redirect only WAF's read. nginx keeps its own reads and body intact.
      sed 's/ngx_read_file\x00/ngx_read_filX\x00/g' "$MODULE_SO" >"$WORK/fault.so"
      cc -Wall -Wextra -Werror -shared -fPIC "$TOOLS/body-read-fault.c" -o "$WORK/body-read-fault.so"
      configure "$WORK/fault.so"
      WAF_TEST_BODY_FAULT="$mode" LD_PRELOAD="$WORK/body-read-fault.so" start
      if [ "$mode" = eof ]; then
        reason='its temporary file is too short'
      else
        reason='cannot read its temporary file'
      fi
      ;;
    *) fail "unknown control '$mode'" ;;
  esac
  [ "$(get /health)" = healthy ] || fail "$mode: worker did not start"
  before="$(worker)"
  [[ $before =~ ^[0-9]+$ ]] || fail "$mode: expected exactly one worker"
  descriptors="$(fds)"
  case "$mode" in
    full | cap) memory_request "$mode" ;;
    *)
      file_request
      expect_file_read "$reason"
      : >"$WORK/error.log"
      file_request
      expect_file_read
      ;;
  esac
  [ "$(get /health)" = healthy ] && [ "$(worker)" = "$before" ] \
    || fail "$mode: worker changed or failed to recover"
  [ "$(settled_fds "$descriptors")" -eq "$descriptors" ] || fail "$mode: descriptor count changed"
  stop_nginx
  echo "ok: $mode (worker $before, $descriptors descriptors)"
}

if [ "$#" -eq 3 ]; then
  run "$3"
else
  for mode in full cap file eof unreadable; do
    run "$mode"
  done
fi
