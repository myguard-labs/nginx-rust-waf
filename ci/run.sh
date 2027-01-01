#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The checks that CI runs, as stages. The workflow calls this same script.
#
#   ci/run.sh              all stages
#   ci/run.sh <stage>...   only these, in this order
#
# Stages: fmt, lint, selftest, deny, engine-deps, unit, bench-build, fuzz-replay,
# selftest-fuzz, cross-engine, nginx, nginx-werror, analyze, clippy, build, symbols, load,
# module-test, module-leak-test, module-client-test, live-test. Not run without their name: module-asan-test, fuzz, unit-i686, coverage,
# regression, nginx-pin.
# regression runs the CRS regression cases against libmodsecurity and against our engine,
# and compares what each of them refuses (ci/regression).
# unit, unit-i686, coverage, module-test, module-leak-test and live-test fetch the pinned
# CRS and set WAF_CRS_DIR to it.
# WAF_CC=clang builds nginx and the module with that compiler, in directories of their own.
# cross-engine compiles the engine for Windows and FreeBSD (install-tools.sh cross).
# module-asan-test needs the nginx stage for its source, clang and the pinned nightly
# (install-tools.sh build asan).
# The fuzz stages need the pinned nightly. fuzz runs each target for FUZZ_SECONDS (60);
# FUZZ_TIMEOUT (10) is the limit in seconds for one input. A target's output stays in
# .build/fuzz-logs/, because it has the failing input; FUZZ_SHOW_OUTPUT=1 prints it.
# analyze runs the static analyser of gcc over the C of the module and checks body states.
# nginx-werror, analyze, clippy, build, load, module-test, module-leak-test, module-client-test and
# live-test need the nginx stage first; symbols, load, module-test, module-leak-test,
# module-client-test and live-test the build.
# live-test and module-client-test need python3 and a curl with HTTP/2, module-client-test also
# eu-stack. The client test includes refusal coverage. module-leak-test and
# module-client-test fetch nginx-module-testkit.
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
# The C compiler for nginx, for C in build scripts and as the linker. Empty: the default cc.
WAF_CC="${WAF_CC:-}"
if [ -n "$WAF_CC" ]; then
    export CARGO_TARGET_DIR="$ROOT/target/$WAF_CC"
    export CC="$WAF_CC" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$WAF_CC"
fi
MODULE_SO="${MODULE_SO:-$CARGO_TARGET_DIR/release/libngx_http_waf_module.so}"
PANIC_SO="$CARGO_TARGET_DIR/debug/libngx_http_waf_module.so"
NGINX_DIR="$ROOT/.build/nginx-$NGINX_MAINLINE${WAF_CC:+-$WAF_CC}"
export NGINX_BUILD_DIR="$NGINX_DIR/objs"

stage_fmt() {
    cargo fmt --all --check
    cargo fmt --manifest-path fuzz/Cargo.toml --all --check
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

# xargs: the fuzz inputs are tracked, and there can be very many.
stage_lint_codespell() {
    git ls-files -z | xargs -0 codespell --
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

stage_selftest_fuzz() {
    ./ci/selftest.sh fuzz
}

# The parser tests read the real rule set.
use_crs() {
    ./ci/fetch-crs.sh
    export WAF_CRS_DIR="$ROOT/.build/crs"
}

stage_unit() {
    use_crs
    cargo test --locked --package "$ENGINE"
}

stage_unit_i686() {
    use_crs
    cargo test --locked --package "$ENGINE" --target i686-unknown-linux-gnu
}

# Benchmarks must compile. Their times mean nothing on a shared runner.
stage_bench_build() {
    cargo bench --locked --package "$ENGINE" --no-run
}

# The runner's own checks first, then the CRS cases: libmodsecurity, then our engine.
stage_regression() {
    cargo build --locked --release --package "$ENGINE" --example request
    local engine
    # The runner splits it with shlex, which does not know all that printf %q writes.
    engine="$(python3 -I -c 'import shlex, sys; print(shlex.quote(sys.argv[1]))' \
        "$CARGO_TARGET_DIR/release/examples/request")"
    SELFTEST_ENGINE="$engine" ./ci/regression/run.sh selftest
    ./ci/regression/run.sh
    REGRESSION_ENGINE="$engine" EXPECTED=ci/regression/expected-waf-engine.txt \
        ./ci/regression/run.sh
    REGRESSION_ENGINE="$engine" EXPECTED=ci/regression/expected-decisions.txt \
        ./ci/regression/run.sh decisions
}

# A report, never a gate on a percentage.
stage_coverage() {
    use_crs
    cargo llvm-cov --locked --package "$ENGINE" --html --output-dir "$ROOT/.build/coverage"
    cargo llvm-cov report --package "$ENGINE" | tee "$ROOT/.build/coverage/summary.txt"
}

# A fuzz target is fuzz/src/bin/<name>.rs with inputs in fuzz/corpus/<name>/ and
# fuzz/regressions/<name>/.
fuzz_targets() {
    local source name dir
    for source in fuzz/src/bin/*.rs; do
        name="$(basename "$source" .rs)"
        for dir in "fuzz/corpus/$name" "fuzz/regressions/$name"; do
            if [ -z "$(find "$dir" -type f -print -quit 2>/dev/null)" ]; then
                echo "error: fuzz target $name has no input in $dir/" >&2
                return 1
            fi
        done
        echo "$name"
    done
}

# Sets FUZZ_BIN and FUZZ_LIMITS. No --locked: a new dependency of the engine must not
# need an edit here; cargo adds it to fuzz/Cargo.lock and keeps what is there.
fuzz_build() {
    local host flags
    host="$(rustc -vV | sed -n 's/^host: //p')"
    # What cargo-fuzz passes to rustc, so that it need not be installed.
    flags=(-Zsanitizer=address --cfg fuzzing -Cdebug-assertions -Ccodegen-units=1
        -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4
        -Cllvm-args=-sanitizer-coverage-inline-8bit-counters
        -Cllvm-args=-sanitizer-coverage-pc-table
        -Cllvm-args=-sanitizer-coverage-trace-compares
        -Cllvm-args=-asan-globals=false)
    RUSTFLAGS="${flags[*]}" CARGO_TARGET_DIR="$ROOT/target/fuzz" \
        cargo "+$RUST_NIGHTLY_VERSION" build --release --manifest-path fuzz/Cargo.toml --target "$host"
    FUZZ_BIN="$ROOT/target/fuzz/$host/release"
    mkdir -p "$ROOT/.build/crashes"
    # Time and memory for one input.
    FUZZ_LIMITS=(-timeout="${FUZZ_TIMEOUT:-10}" -rss_limit_mb=2048 -malloc_limit_mb=512)
}

# fuzz_run <target> <command>... keeps a failing input out of the log, which is public in
# CI: libFuzzer and a panic message print it. After a failure, only fixed words are shown.
fuzz_run() {
    local name="$1" log status=0 kind=crash
    shift
    if [ "${FUZZ_SHOW_OUTPUT:-}" = 1 ]; then
        "$@"
        return
    fi
    log="$ROOT/.build/fuzz-logs/$name.log"
    mkdir -p "$ROOT/.build/fuzz-logs"
    "$@" >"$log" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        grep -aE '^(#[0-9]+[[:space:]]+DONE |stat::[a-z_]+: +[0-9]+$)' "$log" || true
        return 0
    fi
    if grep -aq 'ERROR: libFuzzer: timeout after' "$log"; then
        kind=timeout
    elif grep -aqE 'ERROR: libFuzzer: (out-of-memory|[a-z]*alloc)' "$log"; then
        kind="out of memory"
    fi
    echo "error: fuzz target $name failed: $kind (status $status)" >&2
    echo "The output is in .build/fuzz-logs/$name.log; it is not printed, it has the input." >&2
    return 1
}

# Every input of the corpus and of the past failures, each once.
stage_fuzz_replay() {
    local targets name inputs
    targets="$(fuzz_targets)"
    fuzz_build
    for name in $targets; do
        # Through a file, so that a find that fails stops the stage.
        inputs="$ROOT/.build/fuzz-inputs.$$"
        find "fuzz/corpus/$name" "fuzz/regressions/$name" -type f -print0 >"$inputs"
        echo "-- $name: $(tr -cd '\0' <"$inputs" | wc -c) inputs"
        # xargs: any number of files fits.
        fuzz_run "$name" xargs -0 "$FUZZ_BIN/$name" "${FUZZ_LIMITS[@]}" \
            -artifact_prefix="$ROOT/.build/crashes/$name-" <"$inputs"
        rm "$inputs"
    done
}

# New inputs, one target after another. What is found stays in .build/corpus/.
stage_fuzz() {
    local targets name
    targets="$(fuzz_targets)"
    fuzz_build
    for name in $targets; do
        mkdir -p ".build/corpus/$name"
        echo "-- $name"
        fuzz_run "$name" "$FUZZ_BIN/$name" "${FUZZ_LIMITS[@]}" -max_total_time="${FUZZ_SECONDS:-60}" \
            -print_final_stats=1 -artifact_prefix="$ROOT/.build/crashes/$name-" \
            ".build/corpus/$name" "fuzz/corpus/$name" "fuzz/regressions/$name"
    done
}

stage_nginx_pin() {
    ./ci/tools/check-nginx-pin.sh
}

# The unpatched, checksum-pinned nginx under .build/.
stage_nginx() {
    mkdir -p "$ROOT/.build"
    (
        local tarball="$ROOT/.build/nginx-$NGINX_MAINLINE.tar.gz"
        # The tests use HTTP/2, subrequests, auth_request and PUT with dav.
        local options=(--with-compat --with-http_v2_module --with-http_addition_module
            --with-http_auth_request_module --with-http_dav_module)
        local stamp="$NGINX_MAINLINE_SHA256 ${options[*]}"
        # One at a time, also with nginx-pin: they share the download.
        flock 9
        if [ ! -f "$tarball" ]; then
            curl -sSfL --retry 3 --max-time 300 -o "$tarball.part" \
                "https://nginx.org/download/nginx-$NGINX_MAINLINE.tar.gz"
            mv "$tarball.part" "$tarball"
        fi
        # A cached tarball is checked like a new one.
        if ! echo "$NGINX_MAINLINE_SHA256  $tarball" | sha256sum --check --status; then
            echo "error: sha256 mismatch for $tarball" >&2
            rm -f "$tarball"
            exit 1
        fi
        if [ -x "$NGINX_DIR/objs/nginx" ] && [ "$(cat "$NGINX_DIR/.stamp" 2>/dev/null)" = "$stamp" ]; then
            exit 0
        fi
        rm -rf "${NGINX_DIR:?}"
        mkdir -p "$NGINX_DIR"
        tar -xzf "$tarball" -C "$NGINX_DIR" --strip-components=1
        (cd "$NGINX_DIR" && ./configure "${options[@]}" ${WAF_CC:+"--with-cc=$WAF_CC"} >configure.log)
        make -C "$NGINX_DIR" -j"$CARGO_BUILD_JOBS" >"$NGINX_DIR/make.log"
        echo "$stamp" >"$NGINX_DIR/.stamp"
    ) 9>"$ROOT/.build/nginx.lock"
}

# nginx builds with -Werror. Shows that a warning stops the build with this compiler.
stage_nginx_werror() {
    (
        tree="$(mktemp -d)"
        trap 'rm -rf "${tree:?}"' EXIT
        cp -a "$NGINX_DIR/." "$tree/"
        echo 'static int planted_warning;' >>"$tree/src/core/nginx.c"
        if make -C "$tree" >"$tree/make.log" 2>&1; then
            echo "error: a planted warning did not fail the build" >&2
            exit 1
        fi
        grep -E 'planted_warning.*-Werror' "$tree/make.log" || { cat "$tree/make.log" >&2; exit 1; }
    )
}

# analyze_c <file> <includes>: gcc -fanalyzer with the include paths of our nginx.
analyze_c() {
    # The file is compiled, because -fsyntax-only does not run the analyser. The paths of
    # nginx are relative to its directory.
    # shellcheck disable=SC2086  # one word per option
    (cd "$NGINX_DIR" &&
        gcc -fanalyzer -Werror -Wall -Wextra -Wno-unused-parameter $2 -c -o /dev/null "$1")
}

# Check the body completion predicate and run the analyser over the C of the module.
stage_analyze() {
    local includes request_c="$ROOT/crates/module/src/request.c"
    # shellcheck disable=SC2016  # ALL_INCS is a variable of make
    includes="$(make -s -C "$NGINX_DIR" -f objs/Makefile --eval 'waf-includes: ; @echo $(ALL_INCS)' \
        waf-includes)" || return 2
    analyze_c "$request_c" "$includes"
    (
        tree="$(mktemp -d)"
        trap 'rm -rf "${tree:?}"' EXIT
        # Link just the tested wrapper, without the other wrappers' nginx symbols.
        # shellcheck disable=SC2086  # one word per option
        (cd "$NGINX_DIR" && gcc -Werror -Wall -Wextra -Wno-unused-parameter $includes \
            -ffunction-sections -Wl,--gc-sections "$ROOT/ci/request-body-test.c" \
            "$request_c" -o "$tree/request-body-test")
        "$tree/request-body-test"
        cp "$request_c" "$tree/request.c"
        cat >>"$tree/request.c" <<'PLANTED'
ngx_uint_t waf_planted_null(void);
void waf_planted_leak(void);
ngx_uint_t waf_planted_null(void) { const ngx_uint_t *p = NULL; return *p; }
void waf_planted_leak(void) { char *p = malloc(8); if (p != NULL) { p[0] = 1; } }
PLANTED
        if analyze_c "$tree/request.c" "$includes" >"$tree/analyze.log" 2>&1; then
            echo "error: the analyser passed planted faults" >&2
            exit 1
        fi
        for finding in analyzer-null-dereference analyzer-malloc-leak; do
            grep -m1 -F -- "-Werror=$finding" "$tree/analyze.log" || { cat "$tree/analyze.log" >&2; exit 1; }
        done
    )
}

# The engine alone, compile only, for systems where CI does not run it.
cross_check() {
    cargo check --locked --package "$ENGINE" --target "$1"
}

stage_cross_engine() {
    cross_check x86_64-pc-windows-gnu
    cross_check x86_64-unknown-freebsd
    # The check must be able to fail: a Unix-only call, planted in a copy.
    (
        tree="$(mktemp -d)"
        trap 'rm -rf "${tree:?}"' EXIT
        git checkout-index --all --prefix="$tree/"
        echo 'pub fn planted() { let _ = std::os::unix::fs::symlink("a", "b"); }' \
            >>"$tree/crates/engine/src/lib.rs"
        cd "$tree"
        export CARGO_TARGET_DIR="$ROOT/target/cross-control"
        if cross_check x86_64-pc-windows-gnu >"$tree/check.log" 2>&1; then
            echo "error: a Unix-only call passed the Windows check" >&2
            exit 1
        fi
        # shellcheck disable=SC2016  # the backticks are rustc's
        grep -F 'could not find `unix` in `os`' "$tree/check.log" || { cat "$tree/check.log" >&2; exit 1; }
    )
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

# First the parts that need no nginx, then a real one. The second module is one that can be
# made to panic; its debug build also checks the preconditions of the unsafe code.
stage_module_test() {
    use_crs
    cargo test --locked --package "$MODULE"
    cargo build --locked --package "$MODULE" --features test-panic
    ./ci/module-test.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO" "$WAF_CRS_DIR" "$PANIC_SO"
    ./ci/module-log-test.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO"
}

# Descriptors and memory of a worker, seen with the probe of nginx-module-testkit.
stage_module_leak_test() {
    use_crs
    ./ci/module-leak-test.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO" "$WAF_CRS_DIR"
}

# Client lifecycles, including body callbacks after error-page redirects.
stage_module_client_test() {
    REFUSE=1 ./ci/module-client-test.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO"
    ./ci/callback/check.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO"
}

# nginx and the module with AddressSanitizer, built by the script itself.
stage_module_asan_test() {
    use_crs
    ./ci/module-asan-test.sh "$WAF_CRS_DIR"
}

# Requests over HTTP/1.1 and HTTP/2: the answer and the rule ids in the log.
stage_live_test() {
    use_crs
    ./ci/module-live-test.sh "$NGINX_DIR/objs/nginx" "$MODULE_SO" "$WAF_CRS_DIR" detect
}

if [ "$#" -eq 0 ]; then
    set -- fmt lint selftest deny engine-deps unit bench-build fuzz-replay selftest-fuzz cross-engine nginx nginx-werror analyze clippy build symbols load module-test module-leak-test module-client-test live-test
fi
for stage in "$@"; do
    declare -F "stage_${stage//-/_}" >/dev/null || { echo "error: no stage $stage" >&2; exit 2; }
done
for stage in "$@"; do
    echo "== stage $stage"
    "stage_${stage//-/_}"
done
