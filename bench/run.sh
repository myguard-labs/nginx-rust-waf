#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Compares the engines on one rule set and one request set, all in a container.
#
#   bench/run.sh [driver options]     build and run; results in bench/results/
#   bench/run.sh check               format, lints and unit tests of the harness
#   bench/run.sh selftest             the harness's own negative controls
#   bench/run.sh profile ENGINE REQUEST [COUNT]
#                                     callgrind of a Rust engine or libmodsecurity
#
# Driver options: --rounds N, --measure-ms N, --limit-ms N, --engines a,b,
# --requests a,b, --expect request[@engine]=flagged|clean, --slow engine=us,
# --baseline /out/FILE (a results.json copied into the results directory).
# BENCH_OUT changes the results directory, BENCH_MEMORY the container limit.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
IMAGE="${BENCH_IMAGE:-waf-bench:local}"
OUT="${BENCH_OUT:-$PWD/results}"
RUST_VERSION="$(sed -n 's/^channel = "\(.*\)"/\1/p' ../rust-toolchain.toml)"
LABEL="myguard.run=${BENCH_LABEL:-waf-bench-$$}"

build() {
    DOCKER_BUILDKIT=1 nice docker build --label "$LABEL" \
        --build-arg "RUST_VERSION=${RUST_VERSION:?}" "$@" .
}
if [ "${1:-}" = check ]; then
    build --target check
    exit
fi
build -t "$IMAGE"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

# No network while measuring; files in the results belong to the caller.
in_container() {
    docker run --rm --network none --label "$LABEL" --user "$(id -u):$(id -g)" \
        --memory "${BENCH_MEMORY:-8g}" -v "$OUT:/out" "$@"
}

# must_fail <what> <pattern> <driver options>...
must_fail() {
    local what="$1" pattern="$2" status=0
    shift 2
    in_container "$IMAGE" "$@" >"$OUT/selftest.log" 2>&1 || status=$?
    if [ "$status" -ne 1 ] || ! grep -qE -- "$pattern" "$OUT/selftest.log"; then
        echo "error: $what: want exit 1 and \"$pattern\", got $status, see $OUT/selftest.log" >&2
        return 1
    fi
    echo "red as wanted: $what: $(grep -m1 -E -- "$pattern" "$OUT/selftest.log")"
}

case "${1:-}" in
selftest)
    short=(--rounds 3 --measure-ms 100 --engines zentinel
        --requests "1_get_small,2_get_browser")
    # A fixed 2 ms in every request keeps the noise of a busy host far below
    # the 25 percent that counts as slower.
    in_container "$IMAGE" "${short[@]}" --slow zentinel=2000 >/dev/null
    cp "$OUT/results.json" "$OUT/selftest-baseline.json"
    in_container "$IMAGE" "${short[@]}" --slow zentinel=2000 \
        --baseline /out/selftest-baseline.json >/dev/null
    echo "green: the same engine against its own baseline"
    must_fail "a wrong expectation" "FAIL: wrong verdict: 1_get_small zentinel" \
        "${short[@]}" --expect 1_get_small=flagged
    must_fail "a slowed engine" "FAIL: against the baseline: .* slower" \
        "${short[@]}" --baseline /out/selftest-baseline.json --slow zentinel=5000
    # The first request is usually over before the watchdog looks at all.
    must_fail "an execution past its limit" \
        "FAIL: against the baseline: 1_get_small zentinel: no result now" \
        "${short[@]}" --baseline /out/selftest-baseline.json --slow zentinel=3000 \
        --rounds 1 --measure-ms 0 --limit-ms 1
    ;;
profile)
    engine="${2:?engine}"
    request="${3:?request}"
    count="${4:-20}"
    case "$engine" in
    libmodsecurity) binary="engine-modsecurity" ;;
    zentinel | barbacane) binary="engine-$engine" ;;
    *) echo "error: no profile for $engine (Go does not run under callgrind)" >&2 && exit 2 ;;
    esac
    # The driver writes the request files; take one from a short run.
    # The script is expanded inside the container.
    # shellcheck disable=SC2016
    in_container --entrypoint bash "$IMAGE" -c '
        set -euo pipefail
        /opt/bench/bench-driver --out /tmp --rounds 1 --measure-ms 1 --engines waf-engine \
            --requests "$1" --dump-requests /tmp/req >/dev/null
        valgrind --tool=callgrind --collect-atstart=no --toggle-collect="*profiled_request*" \
            --callgrind-out-file=/tmp/callgrind.out \
            "/opt/bench/$2" /opt/bench/rules/main.conf "/tmp/req/$1" "$3" 2>/tmp/valgrind.log \
            || { cat /tmp/valgrind.log >&2; exit 1; }
        callgrind_annotate --threshold=99 /tmp/callgrind.out >"/out/profile-$4-$1.txt"
    ' profile "$request" "$binary" "$count" "$engine"
    sed -n '1,40p' "$OUT/profile-$engine-$request.txt"
    ;;
*)
    in_container "$IMAGE" "$@"
    ;;
esac
