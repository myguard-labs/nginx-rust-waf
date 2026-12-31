# nginx-rust-waf

An nginx module, written in Rust, that runs the OWASP Core Rule Set without
libmodsecurity or Coraza.

**Status: the module loads into nginx and inspects nothing yet.** The name is
a working title.

## Build and test

On Debian or Ubuntu, x86_64:

```sh
ci/install-tools.sh build lint deny   # pinned Rust, linters, cargo-deny
ci/run.sh                             # all checks, or name stages
ci/run.sh nginx build load            # build nginx and the module, load it
```

The build downloads nginx (checksum verified) into `.build/`. The module is
`target/release/libngx_http_waf_module.so`, loaded with `load_module`; it must be
built for the same nginx version and compatible configure options.

## Checks

CI calls `ci/run.sh`: formatting, linters (also for secrets and spelling), a
self-test that shows each linter catching a planted fault, cargo-deny, clippy,
the build, the exported symbols and a load test. It adds CodeQL. The `gate`
check is green only when every job succeeded.

To run the linters on what is staged before each commit:

```sh
git config core.hooksPath .githooks
```

## Plan

1. Write our own SecLang engine in Rust and inspect requests with it behind a
   thin nginx module, in detection-only mode.
2. Benchmark it inside nginx and compare its verdicts with libmodsecurity.
3. Audit the engine before the module is allowed to block requests.

## License

BSD-2-Clause, see [LICENSE](LICENSE).
