#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Installs what a bare runner may lack. Third-party actions are not allowed in this
# organisation, so downloads are pinned in .github/versions.env.
#
#   ci/install-tools.sh <build|rust|lint|deny|fuzz|asan|i686|cross|coverage|regression>...
#
# build: what nginx, the module and their tests need from Debian, and the pinned Rust.
# rust: the pinned Rust only. lint: the pinned Rust and the linters. deny: cargo-deny.
# fuzz: the pinned Rust and nightly. asan: those, what build installs and the sanitizer
# runtime of clang, for ci/module-asan-test.sh. i686: the 32-bit target. coverage: cargo-llvm-cov.
# regression: what ci/reference and ci/regression need from Debian.
# cross: the Rust targets of the cross-engine stage.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=ci/tools/versions-env.sh
source ci/tools/versions-env.sh
load_versions_env .github/versions.env

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
cargo_bin="${CARGO_HOME:-$HOME/.cargo}/bin"
local_bin="$HOME/.local/bin"
export PATH="$cargo_bin:$local_bin:$PATH"

apt_install() {
    local sudo=()
    [ "$(id -u)" -eq 0 ] || sudo=(sudo)
    "${sudo[@]}" apt-get -o DPkg::Lock::Timeout=120 update
    "${sudo[@]}" apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends "$@"
}

# download <url> <sha256> <file>: nothing is used before the checksum matches.
download() {
    command -v curl >/dev/null || apt_install curl ca-certificates
    curl -sSfL --retry 3 --max-time 300 -o "$3" "$1"
    echo "$2  $3" | sha256sum --check --status || { echo "error: sha256 mismatch for $1" >&2; return 1; }
}

install_rust() {
    if ! command -v rustup >/dev/null; then
        download "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init" \
            "$RUSTUP_SHA256" "$tmp/rustup-init"
        chmod +x "$tmp/rustup-init"
        "$tmp/rustup-init" -y --profile minimal --default-toolchain none --no-modify-path
    fi
    # Older ones, Debian's package among them, need a toolchain name here.
    local version
    version="$(rustup --version 2>/dev/null | awk 'NR == 1 { print $2 }')"
    if ! printf '1.28.0\n%s\n' "$version" | sort -C -V; then
        echo "error: rustup ${version:-of unknown version} is too old, 1.28.0 or newer is needed (https://rustup.rs)" >&2
        return 1
    fi
    # The toolchain of rust-toolchain.toml.
    rustup toolchain install --no-self-update
}

install_build() {
    local packages=()
    command -v cc >/dev/null || packages+=(build-essential)
    command -v make >/dev/null || packages+=(make)
    command -v curl >/dev/null || packages+=(curl ca-certificates)
    command -v git >/dev/null || packages+=(git)
    command -v python3 >/dev/null || packages+=(python3)
    command -v clang >/dev/null || packages+=(clang libclang-dev)
    [ -f /usr/include/pcre2.h ] || packages+=(libpcre2-dev)
    [ -f /usr/include/zlib.h ] || packages+=(zlib1g-dev)
    command -v valgrind >/dev/null || packages+=(valgrind)
    # The leak test: jq, Valgrind, and the headers of the prober of nginx-module-testkit.
    command -v jq >/dev/null || packages+=(jq)
    [ -f /usr/include/openssl/ssl.h ] || packages+=(libssl-dev)
    [ -f /usr/include/nghttp2/nghttp2.h ] || packages+=(libnghttp2-dev)
    # The client test: backtraces of a worker that hangs.
    command -v eu-stack >/dev/null || packages+=(elfutils)
    [ "${#packages[@]}" -eq 0 ] || apt_install "${packages[@]}"
    install_rust
}

install_lint() {
    local packages=() name
    command -v shellcheck >/dev/null || packages+=(shellcheck)
    command -v yamllint >/dev/null || packages+=(yamllint)
    command -v pipx >/dev/null || packages+=(pipx)
    python3 -I -c 'import yaml' 2>/dev/null || packages+=(python3-yaml)
    command -v jq >/dev/null || packages+=(jq)
    command -v gpg >/dev/null || packages+=(gnupg)
    command -v curl >/dev/null || packages+=(curl ca-certificates)
    command -v git >/dev/null || packages+=(git)
    # The self-test builds small shared objects and reads their symbols.
    command -v cc >/dev/null || packages+=(build-essential)
    [ "${#packages[@]}" -eq 0 ] || apt_install "${packages[@]}"
    mkdir -p "$local_bin"
    name="actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"
    download "https://github.com/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/$name" \
        "$ACTIONLINT_SHA256" "$tmp/$name"
    tar -xzf "$tmp/$name" -C "$tmp" actionlint
    install -m 0755 "$tmp/actionlint" "$local_bin/actionlint"
    name="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    download "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/$name" \
        "$GITLEAKS_SHA256" "$tmp/$name"
    tar -xzf "$tmp/$name" -C "$tmp" gitleaks
    install -m 0755 "$tmp/gitleaks" "$local_bin/gitleaks"
    # Wheels without dependencies, so the checksum covers all of each.
    name="zizmor-$ZIZMOR_VERSION-py3-none-manylinux_2_28_x86_64.whl"
    download "https://files.pythonhosted.org/packages/py3/z/zizmor/$name" \
        "$ZIZMOR_SHA256" "$tmp/$name"
    PIPX_BIN_DIR="$local_bin" pipx install --force "$tmp/$name"
    name="codespell-$CODESPELL_VERSION-py3-none-any.whl"
    download "https://files.pythonhosted.org/packages/py3/c/codespell/$name" \
        "$CODESPELL_SHA256" "$tmp/$name"
    PIPX_BIN_DIR="$local_bin" pipx install --force "$tmp/$name"
    install_rust
}

install_deny() {
    local name="cargo-deny-$CARGO_DENY_VERSION-x86_64-unknown-linux-musl"
    download "https://github.com/EmbarkStudios/cargo-deny/releases/download/$CARGO_DENY_VERSION/$name.tar.gz" \
        "$CARGO_DENY_SHA256" "$tmp/deny.tar.gz"
    tar -xzf "$tmp/deny.tar.gz" -C "$tmp"
    mkdir -p "$cargo_bin"
    install -m 0755 "$tmp/$name/cargo-deny" "$cargo_bin/cargo-deny"
    # cargo-deny runs cargo.
    install_rust
}

install_fuzz() {
    local packages=()
    # libFuzzer is C++.
    command -v c++ >/dev/null || packages+=(build-essential)
    command -v curl >/dev/null || packages+=(curl ca-certificates)
    command -v git >/dev/null || packages+=(git)
    [ "${#packages[@]}" -eq 0 ] || apt_install "${packages[@]}"
    install_rust
    rustup toolchain install --no-self-update --profile minimal "$RUST_NIGHTLY_VERSION"
}

install_asan() {
    install_build
    # Debian and Ubuntu have the sanitizer runtimes of clang in a package of their own.
    echo 'int main(void){return 0;}' | clang -fsanitize=address -x c - -o "$tmp/asan" 2>/dev/null ||
        apt_install "libclang-rt-$(clang -dumpversion | cut -d. -f1)-dev"
    rustup toolchain install --no-self-update --profile minimal "$RUST_NIGHTLY_VERSION"
}

install_i686() {
    local packages=()
    echo 'int main(void){return 0;}' | cc -m32 -x c - -o "$tmp/m32" 2>/dev/null || packages+=(gcc-multilib)
    command -v curl >/dev/null || packages+=(curl ca-certificates)
    [ "${#packages[@]}" -eq 0 ] || apt_install "${packages[@]}"
    install_rust
    rustup target add i686-unknown-linux-gnu
}

install_cross() {
    install_rust
    rustup target add x86_64-pc-windows-gnu x86_64-unknown-freebsd
}

# No Rust: the engine here is libmodsecurity, built from its release tarball when
# the installed one is another version.
install_regression() {
    local packages=()
    command -v g++ >/dev/null || packages+=(g++)
    command -v make >/dev/null || packages+=(make)
    command -v pkg-config >/dev/null || packages+=(pkg-config)
    command -v curl >/dev/null || packages+=(curl ca-certificates)
    command -v git >/dev/null || packages+=(git)
    python3 -I -c 'import yaml' 2>/dev/null || packages+=(python3-yaml)
    [ -f /usr/include/pcre2.h ] || packages+=(libpcre2-dev)
    [ -d /usr/include/libxml2 ] || packages+=(libxml2-dev)
    [ -d /usr/include/yajl ] || packages+=(libyajl-dev)
    [ "${#packages[@]}" -eq 0 ] || apt_install "${packages[@]}"
}

install_coverage() {
    install_build
    { command -v gcc >/dev/null && command -v gcov >/dev/null; } || apt_install gcc
    command -v prove >/dev/null || apt_install perl
    local name="cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"
    download "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$LLVM_COV_VERSION/$name" \
        "$LLVM_COV_SHA256" "$tmp/$name"
    tar -xzf "$tmp/$name" -C "$tmp" cargo-llvm-cov
    mkdir -p "$cargo_bin"
    install -m 0755 "$tmp/cargo-llvm-cov" "$cargo_bin/cargo-llvm-cov"
    install_rust
    rustup component add llvm-tools-preview
}

[ "$#" -gt 0 ] || { echo "usage: $0 <build|rust|lint|deny|fuzz|asan|i686|cross|coverage|regression>..." >&2; exit 2; }
for part in "$@"; do
    declare -F "install_$part" >/dev/null || { echo "error: cannot install $part" >&2; exit 2; }
    "install_$part"
done

if [ -n "${GITHUB_PATH:-}" ]; then
    printf '%s\n' "$cargo_bin" "$local_bin" >>"$GITHUB_PATH"
fi
