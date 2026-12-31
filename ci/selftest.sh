#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Shows that the checks below can fail. Every case plants one fault in a copy of the tracked
# files and asserts the finding itself, so that a tool which is missing or broken does
# not pass for one. The faults are built here at run time: none is stored in the tree.
#
#   ci/selftest.sh         the checks that need no nightly Rust
#   ci/selftest.sh fuzz    the fuzz stages
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# A commit hook or a caller must not point git at this repository.
# shellcheck disable=SC2046  # a list of variable names
unset $(git rev-parse --local-env-vars)
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
tree="$work/tree"

fresh() {
    rm -rf "${tree:?}"
    mkdir "$tree"
    git ls-files -z | xargs -0 cp --parents --target-directory="$tree"
    git -C "$tree" init -q
    git -C "$tree" add --all --force .
}

# track: the linters look at tracked files.
track() {
    git -C "$tree" add --all --force .
}

# red <what> <extended regex of the finding> <command>...
red() {
    local what="$1" finding="$2" output status=0
    shift 2
    output="$(cd "$tree" && "$@" 2>&1)" || status=$?
    if [ "$status" -eq 0 ] || ! grep -qE -- "$finding" <<<"$output"; then
        echo "error: $what: want a failure with \"$finding\", got status $status:" >&2
        echo "$output" >&2
        return 1
    fi
    echo "red as wanted: $what: $(grep -m1 -E -- "$finding" <<<"$output")"
}

workflow() {
    cat >"$tree/.github/workflows/$1" <<YAML
name: bad
on:
  workflow_dispatch: {}
permissions: {}
jobs:
  bad:
    name: bad
    runs-on: ${2:-ubuntu-latest}
    steps:
      - ${3:-run: 'true'}
YAML
    track
}

if [ "${1:-}" = fuzz ]; then
    fresh
    (cd "$tree" && ci/run.sh fuzz-replay) >"$work/clean.log" 2>&1 || {
        cat "$work/clean.log" >&2
        echo "error: the copy without a fault does not pass" >&2
        exit 1
    }
    echo "green as wanted: the copy without a fault"
    planted="$tree/fuzz/regressions/selftest/planted"
    export WAF_FUZZ_PLANT=1
    printf 'fault:crash' >"$planted"
    # The log is public: it names the target and has nothing of the input.
    for stage in fuzz-replay fuzz; do
        status=0
        output="$(cd "$tree" && FUZZ_SECONDS=1 FUZZ_SHOW_OUTPUT=0 ci/run.sh "$stage" 2>&1)" || status=$?
        if [ "$status" -eq 0 ] || ! grep -q 'fuzz target selftest failed: crash' <<<"$output" ||
            grep -qE 'fault:crash|ZmF1bHQ6Y3Jhc2g|0x66,0x61,0x75|planted crash' <<<"$output"; then
            echo "error: $stage: want a failure without the input, got status $status:" >&2
            echo "$output" >&2
            exit 1
        fi
        echo "red as wanted: $stage names the target and keeps the input out of the log"
    done
    export FUZZ_SHOW_OUTPUT=1
    red 'a crash on replay' 'planted crash' ci/run.sh fuzz-replay
    red 'a crash while fuzzing' 'planted crash' env FUZZ_SECONDS=1 ci/run.sh fuzz
    printf 'fault:hang' >"$planted"
    red 'a hang' 'libFuzzer: timeout after' env FUZZ_TIMEOUT=2 ci/run.sh fuzz-replay
    printf 'fault:memory' >"$planted"
    red 'too much memory' 'libFuzzer: out-of-memory' ci/run.sh fuzz-replay
    rm -r "$tree/fuzz/regressions/selftest"
    red 'a target without regressions' 'has no input in fuzz/regressions/selftest/' \
        ci/run.sh fuzz-replay
    echo "selftest fuzz: ok"
    exit 0
fi

# Without a fault every check that is used below passes.
fresh
(cd "$tree" && ci/run.sh lint clippy-engine) >"$work/clean.log" 2>&1 || {
    cat "$work/clean.log" >&2
    echo "error: the copy without a fault does not pass" >&2
    exit 1
}
echo "green as wanted: the copy without a fault"

fresh
# shellcheck disable=SC2016  # the fault
printf '#!/usr/bin/env bash\necho $1\n' >"$tree/bad.sh"
track
red shellcheck 'SC2086' ci/run.sh lint-shellcheck

fresh
printf 'a: 1\na: 2\n' >"$tree/bad.yml"
track
red yamllint 'key-duplicates' ci/run.sh lint-yamllint

fresh
# shellcheck disable=SC2016  # an expression of GitHub, not of the shell
workflow bad.yml ubuntu-latest 'run: echo "${{ github.nope }}"'
red actionlint 'property "nope" is not defined' ci/run.sh lint-actionlint

fresh
workflow bad.yml ubuntu-latest 'uses: actions/checkout@v7'
red zizmor 'unpinned-uses' ci/run.sh lint-zizmor

fresh
printf '\n/// Fault.\npub fn fault(v: &[u8]) -> bool {\n    v.len() == 0\n}\n' >>"$tree/crates/engine/src/lib.rs"
red clippy 'clippy::len.zero' ci/run.sh clippy-engine

fresh
# Shaped like a GitHub token, and made of two halves so that no scanner sees it here.
printf 'token = "%s%s"\n' 'gh''p_' 'Zq7Lm2Xv9Rt4Bn8Kd3Fs6Hj1Wp5Yc0Ga7Ue2' >"$tree/bad.txt"
track
red gitleaks 'RuleID: +github-pat' ci/run.sh lint-gitleaks

fresh
printf 'We %s%s it.\n' 'reci' 'eve' >"$tree/bad.txt"
track
red codespell 'bad\.txt:1: .*==> receive' ci/run.sh lint-codespell

fresh
workflow bad.yaml '[ubuntu-latest]'
red 'runs-on as a list in a .yaml file' 'bad\.yaml: job bad: runs-on is not ubuntu-latest' \
    ci/run.sh lint-workflows

fresh
# shellcheck disable=SC2016
workflow bad.yml '${{ vars.RUNNER }}'
red 'runs-on as an expression' 'bad\.yml: job bad: runs-on is not ubuntu-latest' ci/run.sh lint-workflows

fresh
printf '\n  extra:\n    uses: octo/repo/.github/workflows/x.yml@main\n' >>"$tree/.github/workflows/ci.yml"
red 'a workflow of another repository' 'job extra: calls a workflow of another repository' \
    ci/run.sh lint-workflows

fresh
printf '\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' >>"$tree/.github/workflows/ci.yml"
red 'a job that gate does not need' 'gate does not need job extra' ci/run.sh lint-workflows

fresh
sed -i '/^    if: always()$/d' "$tree/.github/workflows/ci.yml"
red 'gate without always()' 'gate does not have if: always' ci/run.sh lint-workflows

# A line of versions.env must never run. The last one has no newline.
for line in "BAD_VERSION=1; touch $work/ran" "BAD_VERSION=\$(touch $work/ran)" 'PATH=.'; do
    fresh
    printf '%s' "$line" >>"$tree/.github/versions.env"
    red "run.sh with the line $line" 'malformed line in \.github/versions\.env' ci/run.sh fmt
    red "install-tools.sh with the line $line" 'malformed line in \.github/versions\.env' \
        ci/install-tools.sh rust
done
[ ! -e "$work/ran" ] || { echo "error: a line of versions.env ran" >&2; exit 1; }

# stub <file> <name>...: a shared object that exports these names.
stub() {
    local out="$1"
    shift
    printf 'int %s;\n' "$@" | cc -shared -fPIC -x c - -o "$out"
}
fresh
names=(ngx_http_waf_module ngx_module_names ngx_module_order ngx_modules)
stub "$work/good.so" "${names[@]}"
ci/tools/check-symbols.sh "$work/good.so"
stub "$work/extra.so" "${names[@]}" ngx_extra
red 'an extra export' 'unexpected export: ngx_extra' ci/tools/check-symbols.sh "$work/extra.so"
stub "$work/short.so" "${names[@]:0:3}"
red 'a missing export' 'missing export: ngx_modules' ci/tools/check-symbols.sh "$work/short.so"

fresh
mkdir -p "$tree/crates/engine/benches"
printf 'fn main() {\n    let _: u8 = "";\n}\n' >"$tree/crates/engine/benches/bad.rs"
red 'a benchmark that does not compile' 'E0308' ci/run.sh bench-build

fresh
mkdir -p "$tree/.build"
echo 'not the rule set' >"$tree/.build/crs-$(sed -n 's/^CRS_VERSION=//p' .github/versions.env).tar.gz"
red 'another CRS archive' 'error: sha256 mismatch for .*crs-' ci/fetch-crs.sh

# The nginx pin, offline: the list of releases and the tarball are made here.
fresh
pin="$(sed -n 's/^NGINX_MAINLINE=//p' .github/versions.env)"
mkdir -p "$tree/.build"
printf 'href="nginx-%s.tar.gz"\nhref="nginx-99.1.0.tar.gz"\n' "$pin" >"$work/newer"
printf 'href="nginx-%s.tar.gz"\nhref="nginx-99.0.0.tar.gz"\n' "$pin" >"$work/current"
red 'an old nginx pin' "nginx pin $pin is not the newest mainline 99\.1\.0" \
    env NGINX_INDEX_FILE="$work/newer" ci/run.sh nginx-pin
red 'a list without releases' 'is not the newest mainline \(none found\)' \
    env NGINX_INDEX_FILE=/dev/null ci/run.sh nginx-pin
echo 'not nginx' >"$tree/.build/nginx-$pin.tar.gz"
mkdir -m 700 "$work/gnupg"
gpg --homedir "$work/gnupg" --batch --quiet --passphrase '' --quick-gen-key other@example.org \
    ed25519 sign never
gpg --homedir "$work/gnupg" --batch --quiet --armor --detach-sign \
    --output "$tree/.build/nginx-$pin.tar.gz.asc" "$tree/.build/nginx-$pin.tar.gz"
gpgconf --homedir "$work/gnupg" --kill all
red 'another nginx tarball' 'error: sha256 mismatch for .*nginx-' \
    env NGINX_INDEX_FILE="$work/current" ci/run.sh nginx-pin
echo 'not nginx' >"$tree/.build/nginx-$pin.tar.gz"
sum="$(sha256sum "$tree/.build/nginx-$pin.tar.gz" | cut -d' ' -f1)"
sed -i "s/^NGINX_MAINLINE_SHA256=.*/NGINX_MAINLINE_SHA256=$sum/" "$tree/.github/versions.env"
red 'a signature of another key' 'is not signed by a pinned nginx key' \
    env NGINX_INDEX_FILE="$work/current" ci/run.sh nginx-pin
[ ! -e "$tree/.build/nginx-$pin.tar.gz.asc" ] ||
    { echo "error: the refused signature is still cached" >&2; exit 1; }

NEEDS='{"a":{"result":"success"},"b":{"result":"success"}}' ci/tools/gate.sh |
    grep -qx 'gate: green' || { echo "error: gate is not green for success" >&2; exit 1; }
echo "green as wanted: gate with success only"
for result in failure skipped cancelled; do
    NEEDS="{\"a\":{\"result\":\"success\"},\"b\":{\"result\":\"$result\"}}" \
        red "gate with a $result job" "^b: $result\$" ci/tools/gate.sh
done
NEEDS='{}' red 'gate with no jobs' '^gate: red$' ci/tools/gate.sh
NEEDS='' red 'gate with no input' '^gate: red$' ci/tools/gate.sh

echo "selftest: ok"
