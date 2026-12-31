#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds the reference tools and checks the shared vectors against libmodsecurity:
# the transformation and operator vectors (reference.cc, cases.py), the request
# body vectors in vectors/body/ (body.cc, body_cases.py) and the rule evaluation
# vectors in vectors/transaction/ (reference.cc, transaction_cases.py) and the
# ones with the pinned CRS in vectors/transaction-crs/ (transaction_crs.py) and
# vectors/body-crs/ (body_crs.py), the specification cases in
# vectors/spec-profiles/ (spec_profiles.py) and what is refused in
# vectors/decision/ (reference.cc, decision_cases.py), and the base rules in
# vectors/base/ (reference.cc, base_cases.py).
#
#   ci/reference/run.sh             regenerate, fail when the committed files differ
#   ci/reference/run.sh update      regenerate and replace the committed files
#   ci/reference/run.sh build       only build the tools, print the path of the first
#   ci/reference/run.sh seclang     compare with the seclang-spec unit cases (report only)
#   ci/reference/run.sh container [IMAGE]   the check in a clean container
#
# An installed libmodsecurity 3.0.19 is used when pkg-config finds it, else (or
# with REFERENCE_BUILD=1) it is built from the release tarball. Needs g++, make,
# pkg-config, curl, git, python3 and, to build, the PCRE2, libxml2 and YAJL headers.
# Work files go to REFERENCE_DIR (default .build/reference; a relative path is
# below the repository root). It must be a directory of its own: what is in it is
# replaced. Inside the repository only a path below .build/ is accepted.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
ROOT="$PWD"
SRC="$ROOT/ci/reference"
VECTORS="$ROOT/crates/engine/tests/vectors"
WORK="${REFERENCE_DIR:-$ROOT/.build/reference}"
[[ "$WORK" = /* ]] || WORK="$ROOT/$WORK"

# The work files must not replace files of the repository.
check_work() {
    local root work
    root="$(realpath -m -- "$ROOT")"
    work="$(realpath -m -- "$WORK")"
    case "$work/" in
        "$root"/.build/?*) return 0 ;;
        "$root"/*) ;;
        *) [[ "$root/" == "${work%/}"/* ]] || return 0 ;;
    esac
    echo "error: REFERENCE_DIR $WORK: inside the repository only a path below .build/ will do" >&2
    return 1
}

VERSION=3.0.19
SHA256=4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81
CRS_COMMIT=b8531dd5b73cff9adf30bc3f05cc393c25cbd3f2
SECLANG_COMMIT=c888ba574005724b1cec7324e21c52b4f870a646
MAX_BYTES=2097152
JOBS="${CARGO_BUILD_JOBS:-4}"

# checkout URL COMMIT DIR: exactly that commit, which names its own content. A
# cached checkout with changed or extra files is fetched again.
checkout() {
    if [ "$(git -C "$3" rev-parse HEAD 2>/dev/null || true)" != "$2" ] \
        || [ -n "$(git -C "$3" status --porcelain --untracked-files=all --ignored || echo unreadable)" ]; then
        rm -rf "${3:?}"
        git init -q "$3"
        git -C "$3" fetch -q --depth 1 "$1" "$2"
        git -C "$3" -c advice.detachedHead=false checkout -q FETCH_HEAD
    fi
}

fetch_source() {
    local tarball="$WORK/modsecurity-v$VERSION.tar.gz"
    if [ ! -f "$tarball" ]; then
        curl -sSfL --retry 3 --max-time 600 -o "$tarball.part" \
            "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v$VERSION/modsecurity-v$VERSION.tar.gz"
        mv "$tarball.part" "$tarball"
    fi
    if ! echo "$SHA256  $tarball" | sha256sum --check --status; then
        echo "error: sha256 mismatch for $tarball" >&2
        rm -f "$tarball"
        return 1
    fi
    # Headers come from the checked tarball every time.
    rm -rf "${WORK:?}/src"
    mkdir -p "$WORK/src"
    tar -xzf "$tarball" -C "$WORK/src" --strip-components=1
}

build() {
    check_work
    mkdir -p "$WORK"
    # One run at a time in one work directory; the lock is held until the script ends.
    exec 9>"$WORK/lock"
    flock 9
    fetch_source
    local -a libs
    if [ "${REFERENCE_BUILD:-0}" != 1 ] && pkg-config --exact-version="$VERSION" modsecurity; then
        read -r -a libs <<<"$(pkg-config --libs modsecurity)"
    else
        local prefix="$WORK/prefix"
        if [ ! -f "$prefix/lib/libmodsecurity.so" ]; then
            echo "building libmodsecurity $VERSION, log in $WORK/build.log" >&2
            trap 'tail -n 40 "$WORK/build.log" >&2' EXIT
            (
                cd "$WORK/src"
                ./configure --prefix="$prefix" --libdir="$prefix/lib" --disable-static \
                    --without-lmdb --without-lua --without-maxmind --without-geoip --without-curl \
                    --without-ssdeep
                make -j"$JOBS"
                make install
            ) >"$WORK/build.log" 2>&1
            trap - EXIT
        fi
        libs=("-L$prefix/lib" "-Wl,-rpath,$prefix/lib" -lmodsecurity)
    fi
    g++ -std=c++17 -O1 -Wall -Wextra -Werror -isystem "$WORK/src" -isystem "$WORK/src/headers" \
        -isystem "$WORK/src/others" "$SRC/reference.cc" -o "$WORK/reference" "${libs[@]}"
    # The body tool reads the XML collections through libmodsecurity's own header.
    local -a xml_cflags xml_libs
    read -r -a xml_cflags <<<"$(pkg-config --cflags libxml-2.0 | sed 's/-I/-isystem /g')"
    read -r -a xml_libs <<<"$(pkg-config --libs libxml-2.0)"
    g++ -std=c++17 -O1 -Wall -Wextra -Werror -isystem "$WORK/src" -isystem "$WORK/src/headers" \
        -isystem "$WORK/src/others" "${xml_cflags[@]}" "$SRC/body.cc" -o "$WORK/body" \
        "${libs[@]}" "${xml_libs[@]}"
}

# Writes the vectors of the names check_used found under $1.
generate() {
    local out="$1" input name kind
    rm -rf "${out:?}" "${WORK:?}/cases"
    mkdir -p "$out/t" "$out/op"
    python3 -I "$SRC/cases.py" "$WORK/used.txt" "$WORK/cases"
    for input in "$WORK"/cases/t/*.in "$WORK"/cases/op/*.in; do
        name="$(basename "$input" .in)"
        kind="$(basename "$(dirname "$input")")"
        {
            echo "# libmodsecurity $VERSION, $name. Format: ../FORMAT. Written by ci/reference/run.sh."
            "$WORK/reference" case <"$input"
        } >"$out/$kind/$name.tv" || {
            echo "error: $name failed:" >&2
            grep -m5 '^error ' "$out/$kind/$name.tv" >&2 || true
            return 1
        }
    done
    generate_body "$out/body"
    python3 -I "$SRC/transaction_cases.py" "$WORK/reference" "$out/transaction"
    python3 -I "$SRC/base_cases.py" "$WORK/reference" "$ROOT/conf/waf-base.conf" "$out/base"
    python3 -I "$SRC/transaction_crs.py" "$WORK/reference" "$WORK/crs" "$out/transaction-crs"
    python3 -I "$SRC/body_crs.py" "$WORK/reference" "$WORK/crs" \
        "$WORK/src/modsecurity.conf-recommended" "$out/body-crs"
    python3 -I "$SRC/spec_profiles.py" "$WORK/reference" "$out/spec-profiles"
    python3 -I "$SRC/decision_cases.py" "$WORK/reference" "$out/decision"
}

# Writes the request body vectors to $1.
generate_body() {
    local out="$1" name
    mkdir -p "$out"
    python3 -I "$SRC/body_cases.py" "$WORK/cases/body"
    for name in form json multipart xml; do
        {
            echo "# libmodsecurity $VERSION, $name. Format: FORMAT. Written by ci/reference/run.sh."
            "$WORK/body" <"$WORK/cases/body/$name.in"
        } >"$out/$name.tv" || {
            echo "error: body cases $name failed:" >&2
            grep -m5 '^error ' "$out/$name.tv" >&2 || true
            return 1
        }
    done
}

# Same files with the same content. Left out: the hand-written ones, and op-crs/ and
# tx/, which have their own generate.py.
same_vectors() {
    diff -r -q -x FORMAT -x known-differences -x op-crs -x tx "$1" "$2"
}

check_used() {
    checkout https://github.com/coreruleset/coreruleset "$CRS_COMMIT" "$WORK/crs"
    python3 -I "$SRC/list-used.py" "$WORK/crs" >"$WORK/used.txt"
}

check_request() {
    "$WORK/reference" request "$SRC/selftest/rules.conf" <"$SRC/selftest/requests.txt" >"$WORK/request.txt"
    diff -u "$SRC/selftest/expected.txt" "$WORK/request.txt"
}

check_size() {
    local bytes
    bytes="$(du -sb "$1" | cut -f1)"
    echo "vectors: $bytes bytes"
    [ "$bytes" -le "$MAX_BYTES" ] || { echo "error: more than $MAX_BYTES bytes" >&2; return 1; }
}

# The scripts around the tool, on small inputs made here.
check_scripts() {
    local dir="$WORK/self" commit
    rm -rf "${dir:?}"
    mkdir -p "$dir/crs/rules" "$dir/spec/tests/unit/transformations"

    # A cached checkout with an extra file is fetched again.
    git init -q "$dir/origin"
    commit="$(git -C "$dir/origin" mktree </dev/null)"
    commit="$(GIT_AUTHOR_NAME=self GIT_AUTHOR_EMAIL=self@invalid \
        GIT_COMMITTER_NAME=self GIT_COMMITTER_EMAIL=self@invalid \
        git -C "$dir/origin" commit-tree -m self "$commit")"
    git -C "$dir/origin" update-ref HEAD "$commit"
    checkout "$dir/origin" "$commit" "$dir/copy"
    : >"$dir/copy/extra"
    checkout "$dir/origin" "$commit" "$dir/copy"
    [ ! -e "$dir/copy/extra" ] || { echo "error: a changed checkout was kept" >&2; return 1; }

    # A repetition count is digits only.
    if printf 't none 61*2x\n' | "$WORK/reference" case >/dev/null; then
        echo "error: a malformed count was accepted" >&2
        return 1
    fi
    if printf -- '- - 61*2x\n' | "$WORK/body" >/dev/null; then
        echo "error: the body tool accepted a malformed count" >&2
        return 1
    fi

    # A rule that blocks is reported, and phase 2 does not run after it.
    printf '%s\n' 'SecRuleEngine On' \
        'SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,deny,status:403,log"' \
        'SecRule REQUEST_METHOD "@rx ." "id:2,phase:2,pass,log"' \
        'SecRule REQUEST_METHOD "@rx ." "id:3,phase:5,pass,log"' >"$dir/deny.conf"
    printf '474554 2f 312e31 -\n504f5354 2f 312e31 -\n' \
        | "$WORK/reference" request "$dir/deny.conf" >"$dir/deny.txt"
    diff -u <(printf 'ids=1,3 scores=-\nids=2,3 scores=-\n') "$dir/deny.txt"

    # A tab after SecRule; t: in the operator argument and in msg does not count.
    : >"$dir/crs/crs-setup.conf.example"
    printf '%s\t%s\n' SecRule "ARGS \"@streq t:md5\" \"id:1,t:lowercase,msg:'t:sha1'\"" \
        >"$dir/crs/rules/self.conf"
    python3 -I "$SRC/list-used.py" "$dir/crs" >"$dir/used.txt"
    diff -u <(printf 'o streq\nt lowercase\n') "$dir/used.txt"

    # An expected character above U+00FF is compared as the input is encoded.
    printf '%s\n' '[{"name": "none", "input": "\u20ac", "output": "\u20ac"}]' \
        >"$dir/spec/tests/unit/transformations/self.json"
    python3 -I "$SRC/seclang.py" "$WORK/reference" "$dir/spec" >"$dir/seclang.txt"
    grep -qx 'seclang-spec: 1 cases, 0 differ from libmodsecurity' "$dir/seclang.txt" \
        || { cat "$dir/seclang.txt" >&2; return 1; }
}

run_check() {
    build
    check_scripts
    check_used
    diff -u "$SRC/used.txt" "$WORK/used.txt"
    check_request
    generate "$WORK/vectors"
    check_size "$WORK/vectors"
    same_vectors "$VECTORS" "$WORK/vectors"
    # The comparison must be able to fail: one flipped result is noticed.
    rm -rf "${WORK:?}/changed"
    cp -a "$VECTORS" "$WORK/changed"
    sed -i '2s/$/00/' "$WORK/changed/t/lowercase.tv"
    if same_vectors "$WORK/changed" "$WORK/vectors" >/dev/null; then
        echo "error: a changed vector was not noticed" >&2
        return 1
    fi
    cp "$VECTORS/t/lowercase.tv" "$WORK/changed/t/lowercase.tv"
    sed -i '3s/$/00/' "$WORK/changed/body/form.tv"
    if same_vectors "$WORK/changed" "$WORK/vectors" >/dev/null; then
        echo "error: a changed body vector was not noticed" >&2
        return 1
    fi
    cp "$VECTORS/body/form.tv" "$WORK/changed/body/form.tv"
    sed -i '0,/^ids 1/s//ids 9/' "$WORK/changed/transaction/transaction.tv"
    if same_vectors "$WORK/changed" "$WORK/vectors" >/dev/null; then
        echo "error: a changed expected id was not noticed" >&2
        return 1
    fi
    cp "$VECTORS/transaction/transaction.tv" "$WORK/changed/transaction/transaction.tv"
    sed -i '0,/^ids [0-9]/s/^ids [0-9]*/ids 9/' "$WORK/changed/transaction-crs/crs.tv"
    if same_vectors "$WORK/changed" "$WORK/vectors" >/dev/null; then
        echo "error: a changed CRS id was not noticed" >&2
        return 1
    fi
    cp "$VECTORS/transaction-crs/crs.tv" "$WORK/changed/transaction-crs/crs.tv"
    sed -i '0,/^ids [0-9]/s/^ids [0-9]*/ids 9/' "$WORK/changed/body-crs/crs.tv"
    if same_vectors "$WORK/changed" "$WORK/vectors" >/dev/null; then
        echo "error: a changed body CRS id was not noticed" >&2
        return 1
    fi
    cp "$VECTORS/body-crs/crs.tv" "$WORK/changed/body-crs/crs.tv"
    sed -i '0,/ decision [12]:/s/ decision \([12]\):/ decision \19:/' "$WORK/changed/decision/decision.tv"
    if same_vectors "$WORK/changed" "$WORK/vectors" >/dev/null; then
        echo "error: a changed decision was not noticed" >&2
        return 1
    fi
    echo "vectors match libmodsecurity $VERSION"
}

run_update() {
    build
    check_used
    check_request
    generate "$WORK/vectors"
    check_size "$WORK/vectors"
    cp "$WORK/used.txt" "$SRC/used.txt"
    mkdir -p "$VECTORS"
    rm -rf "${VECTORS:?}/t" "${VECTORS:?}/op"
    cp -a "$WORK/vectors/t" "$WORK/vectors/op" "$VECTORS/"
    mkdir -p "$VECTORS/body"
    rm -f "$VECTORS"/body/*.tv
    cp "$WORK"/vectors/body/*.tv "$VECTORS/body/"
    mkdir -p "$VECTORS/transaction"
    cp "$WORK"/vectors/transaction/*.tv "$VECTORS/transaction/"
    mkdir -p "$VECTORS/base"
    cp "$WORK"/vectors/base/*.tv "$VECTORS/base/"
    mkdir -p "$VECTORS/transaction-crs"
    cp "$WORK"/vectors/transaction-crs/*.tv "$VECTORS/transaction-crs/"
    mkdir -p "$VECTORS/body-crs"
    cp "$WORK"/vectors/body-crs/*.tv "$VECTORS/body-crs/"
    mkdir -p "$VECTORS/spec-profiles"
    cp "$WORK"/vectors/spec-profiles/*.tv "$VECTORS/spec-profiles/"
    mkdir -p "$VECTORS/decision"
    cp "$WORK"/vectors/decision/*.tv "$VECTORS/decision/"
}

run_seclang() {
    build
    checkout https://github.com/seclang-org/seclang-spec "$SECLANG_COMMIT" "$WORK/seclang-spec"
    python3 -I "$SRC/seclang.py" "$WORK/reference" "$WORK/seclang-spec"
}

run_container() {
    local image="${1:-eilandert/goldenimage:ci}" name="waf-reference-$$"
    # The repository is mounted read-only and copied, so nothing is left behind.
    # shellcheck disable=SC2016  # expanded inside the container
    docker run --rm --name "$name" --label "myguard.run=$name" -v "$ROOT:/repo:ro" "$image" bash -ceu '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends g++ make pkg-config curl ca-certificates git \
            python3 libpcre2-dev libxml2-dev libyajl-dev >/dev/null
        mkdir -p /work/crates/engine/tests
        cp -a /repo/ci /repo/conf /work/
        cp -a /repo/crates/engine/tests/vectors /work/crates/engine/tests/
        REFERENCE_BUILD=1 REFERENCE_DIR=/tmp/reference /work/ci/reference/run.sh
    '
}

case "${1:-check}" in
    check) run_check ;;
    update) run_update ;;
    build)
        build
        echo "$WORK/reference"
        ;;
    seclang) run_seclang ;;
    container) run_container "${2:-}" ;;
    *) echo "usage: ci/reference/run.sh [update|build|seclang|container [IMAGE]]" >&2; exit 2 ;;
esac
