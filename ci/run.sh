#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The checks that CI runs, as stages. The workflow calls this same script.
#
#   ci/run.sh              all stages
#   ci/run.sh <stage>...   only these, in this order
#
# Stages: fmt, lint, selftest, deny, engine-deps, unit, nginx, clippy, build, symbols,
# load. clippy, build and load need the nginx stage first, symbols and load the build.
# lint is lint-shellcheck, -yamllint, -actionlint, -zizmor, -workflows, -gitleaks and
# -codespell, which can be named too. clippy-engine needs no nginx.
# ci/install-tools.sh installs what a stage needs.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"
# shellcheck source=ci/tools/versions-env.sh
source ci/tools/versions-env.sh
load_versions_env .github/versions.env

ENGINE=waf-engine
MODULE=waf-module
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$HOME/.local/bin:$PATH"
export CARGO_TARGET_DIR="$ROOT/target"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"
MODULE_SO="${MODULE_SO:-$CARGO_TARGET_DIR/release/libngx_http_waf_module.so}"
NGINX_DIR="$ROOT/.build/nginx-$NGINX_MAINLINE"
export NGINX_BUILD_DIR="$NGINX_DIR/objs"

stage_fmt() {
    cargo fmt --all --check
}

stage_lint_shellcheck() {
    local tracked
    tracked="$(git ls-files '*.sh' .githooks)"
    # shellcheck disable=SC2086  # one file per word, none has a space
    shellcheck -x $tracked
}

stage_lint_yamllint() {
    local tracked
    tracked="$(git ls-files '*.yml' '*.yaml' .yamllint)"
    # shellcheck disable=SC2086
    yamllint --strict $tracked
}

stage_lint_actionlint() {
    actionlint
}

stage_lint_zizmor() {
    zizmor --offline --persona=pedantic --no-progress .github
}

stage_lint_workflows() {
    python3 -I ci/tools/check-workflows.py
}

# What is in the index, written aside: the working tree has .build/ and target/.
stage_lint_gitleaks() {
    (
        tree="$(mktemp -d)"
        trap 'rm -rf "${tree:?}"' EXIT
        git checkout-index --all --prefix="$tree/"
        gitleaks dir --no-banner --no-color --redact --verbose "$tree"
    )
}

stage_lint_codespell() {
    local tracked
    tracked="$(git ls-files)"
    # shellcheck disable=SC2086
    codespell -- $tracked
}

stage_lint() {
    stage_lint_shellcheck
    stage_lint_yamllint
    stage_lint_actionlint
    stage_lint_zizmor
    stage_lint_workflows
    stage_lint_gitleaks
    stage_lint_codespell
}

stage_selftest() {
    ./ci/selftest.sh
}

stage_deny() {
    cargo deny --workspace --locked check
}

# Fails when a package has nginx anywhere in its dependency tree.
no_nginx_dependency() {
    local tree
    tree="$(cargo tree --locked --package "$1" --edges normal,build,dev --target all \
        --prefix none)" || return 2
    if grep -E '^(nginx-sys|nginx-src|ngx) ' <<<"$tree"; then
        echo "error: $1 depends on nginx" >&2
        return 1
    fi
}

stage_engine_deps() {
    no_nginx_dependency "$ENGINE"
    # The check must be able to fail: the module does depend on nginx.
    local output status=0
    output="$(no_nginx_dependency "$MODULE" 2>&1)" || status=$?
    if [ "$status" -ne 1 ] || [[ $output != *"error: $MODULE depends on nginx"* ]]; then
        echo "error: the dependency check did not catch $MODULE (status $status): $output" >&2
        return 1
    fi
    echo "$ENGINE has no nginx dependency; the check catches $MODULE"
}

stage_unit() {
    cargo test --locked --package "$ENGINE"
}

# The unpatched, checksum-pinned nginx under .build/.
stage_nginx() {
    local tarball="$ROOT/.build/nginx-$NGINX_MAINLINE.tar.gz"
    local stamp="$NGINX_MAINLINE_SHA256 --with-compat"
    mkdir -p "$ROOT/.build"
    if [ ! -f "$tarball" ]; then
        curl -sSfL --retry 3 --max-time 300 -o "$tarball.part" \
            "https://nginx.org/download/nginx-$NGINX_MAINLINE.tar.gz"
        mv "$tarball.part" "$tarball"
    fi
    # A cached tarball is checked like a new one.
    if ! echo "$NGINX_MAINLINE_SHA256  $tarball" | sha256sum --check --status; then
        echo "error: sha256 mismatch for $tarball" >&2
        rm -f "$tarball"
        return 1
    fi
    if [ -x "$NGINX_DIR/objs/nginx" ] && [ "$(cat "$NGINX_DIR/.stamp" 2>/dev/null)" = "$stamp" ]; then
        return 0
    fi
    rm -rf "${NGINX_DIR:?}"
    mkdir -p "$NGINX_DIR"
    tar -xzf "$tarball" -C "$NGINX_DIR" --strip-components=1
    (cd "$NGINX_DIR" && ./configure --with-compat >configure.log)
    make -C "$NGINX_DIR" -j"$CARGO_BUILD_JOBS" >"$NGINX_DIR/make.log"
    echo "$stamp" >"$NGINX_DIR/.stamp"
}

clippy_deny() {
    cargo clippy --locked "$@" --all-targets -- -D warnings
}

stage_clippy() {
    clippy_deny --workspace
}

stage_clippy_engine() {
    clippy_deny --package "$ENGINE"
}

stage_build() {
    cargo build --locked --release --package "$MODULE"
}

stage_symbols() {
    ./ci/tools/check-symbols.sh "$MODULE_SO"
}

stage_load() {
    ./ci/load-test.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO"
}

if [ "$#" -eq 0 ]; then
    set -- fmt lint selftest deny engine-deps unit nginx clippy build symbols load
fi
for stage in "$@"; do
    declare -F "stage_${stage//-/_}" >/dev/null || { echo "error: no stage $stage" >&2; exit 2; }
done
for stage in "$@"; do
    echo "== stage $stage"
    "stage_${stage//-/_}"
done
