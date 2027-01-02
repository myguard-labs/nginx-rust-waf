#!/usr/bin/env bash
# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Run unmodified stock nginx-tests with the WAF enabled on every HTTP server.
set -euo pipefail
[ "$#" -eq 2 ] || { echo "usage: $0 <nginx> <module.so>" >&2; exit 2; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NGINX="$(realpath -e "$1")"
IFS= read -r -d '' MODULE < <(realpath -ez -- "$2")
nginx_quote() {
    local path="$1"
    path="${path//\\/\\\\}"
    printf '"%s"' "${path//\"/\\\"}"
}
# shellcheck source=ci/tools/versions-env.sh
source "$ROOT/ci/tools/versions-env.sh"
load_versions_env "$ROOT/.github/versions.env"
[[ $NGINX_TESTS_VERSION =~ ^[0-9a-f]{40}$ ]] || { echo 'invalid nginx-tests pin' >&2; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/waf-nginx-tests.XXXXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
# A fresh checkout avoids accepting a modified cached test or harness.
git init -q "$WORK/tests"
git -C "$WORK/tests" fetch -q --depth 1 https://github.com/nginx/nginx-tests.git "$NGINX_TESTS_VERSION"
git -C "$WORK/tests" checkout -q --detach FETCH_HEAD
[ "$(git -C "$WORK/tests" rev-parse HEAD)" = "$NGINX_TESTS_VERSION" ]
rules="$WORK/waf rules.conf"
cat > "$rules" <<'RULES'
SecRule REQUEST_METHOD "@streq POST" "id:100001,phase:1,pass,log"
SecRule REQUEST_METHOD "@streq POST" "id:100002,phase:2,pass,log"
SecRule REQUEST_METHOD "@streq GET" "id:100003,phase:1,pass,log"
RULES
export TEST_NGINX_LEAVE=1 TEST_NGINX_BINARY="$NGINX"
TEST_NGINX_GLOBALS="load_module $(nginx_quote "$MODULE"); env LLVM_PROFILE_FILE;"
TEST_NGINX_GLOBALS_HTTP="waf on; waf_rules_file $(nginx_quote "$rules");"
export TEST_NGINX_GLOBALS TEST_NGINX_GLOBALS_HTTP
# Each case must execute the WAF, not merely pass the upstream assertions.
for test in body.t body_chunked.t proxy_keepalive.t h2.t headers.t; do
    mkdir "$WORK/$test"
    export TMPDIR="$WORK/$test"
    (cd "$WORK/tests" && prove "$test")
    if ! grep -rqF 'waf: rule matched [id "10000' "$TMPDIR"; then
        echo "error: no WAF rule matched during $test" >&2
        exit 1
    fi
done
echo 'stock nginx-tests: WAF request handling observed in every case'
