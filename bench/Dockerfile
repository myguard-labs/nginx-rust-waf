# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Everything third party is built and run in this image, never on the host.
# Build it with run.sh.
ARG BASE=eilandert/goldenimage:ci
FROM ${BASE} AS tools
ARG RUST_VERSION

# The reference engines come from deb.myguard.nl, already configured in the base.
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
    'libmodsecurity3=3.0.19-*' 'libmodsecurity-dev=3.0.19-*' \
    'libcoraza1=1.9.0-*' 'libcoraza-dev=1.9.0-*' \
 && rm -rf /var/lib/apt/lists/*

# zentinel-modsec wants a newer compiler than the base has.
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl -sSfL --retry 3 -o /tmp/rustup-init \
    https://static.rust-lang.org/rustup/archive/1.29.0/x86_64-unknown-linux-gnu/rustup-init \
 && echo '4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10  /tmp/rustup-init' | sha256sum -c - \
 && chmod +x /tmp/rustup-init \
 && /tmp/rustup-init -y -q --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rm /tmp/rustup-init

# The pinned CRS.
ARG CRS_COMMIT=b8531dd5b73cff9adf30bc3f05cc393c25cbd3f2
ARG CRS_SHA256=5c257b17541d4735aaa8f53efb41c5c872b7ff7857034399ba4b5f51840b8655
RUN curl -sSfL --retry 3 -o /tmp/crs.tar.gz \
    "https://github.com/coreruleset/coreruleset/archive/${CRS_COMMIT}.tar.gz" \
 && echo "${CRS_SHA256}  /tmp/crs.tar.gz" | sha256sum -c - \
 && mkdir /opt/crs \
 && tar -xzf /tmp/crs.tar.gz -C /opt/crs --strip-components=1 \
 && rm /tmp/crs.tar.gz

# Format, lints and unit tests of the harness: run.sh check.
FROM tools AS check
RUN rustup component add clippy rustfmt
COPY . /src
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/opt/cargo/git \
    --mount=type=cache,target=/opt/target \
    cd /src \
 && export CARGO_TARGET_DIR=/opt/target \
 && cargo fmt --all --check \
 && nice cargo clippy --release --locked -j 4 --workspace --all-targets -- -D warnings \
 && nice cargo test --release --locked -j 4 --no-fail-fast

FROM tools AS bench
COPY . /src
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/opt/cargo/git \
    --mount=type=cache,target=/opt/target \
    cd /src \
 && CARGO_TARGET_DIR=/opt/target nice cargo build --release --locked -j 4 \
 && install -D -t /opt/bench /opt/target/release/bench-driver /opt/target/release/engine-modsecurity \
    /opt/target/release/engine-coraza /opt/target/release/engine-zentinel \
    /opt/target/release/engine-barbacane /opt/target/release/engine-ours \
 && cp -r rules expected.txt /opt/bench/ \
 && { dpkg-query -W -f='${Package} ${Version}\n' libmodsecurity3 libcoraza1; \
      echo "zentinel-modsec f240a18a20decdf01174439dbaddce8f7a0201a7"; \
      echo "barbacane-waf 0.1.2"; \
      echo "coreruleset ${CRS_COMMIT}"; rustc -V; } > /opt/bench/versions.txt

ENTRYPOINT ["/opt/bench/bench-driver"]
