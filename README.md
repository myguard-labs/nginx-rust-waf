# nginx-rust-waf

An nginx module, written in Rust, that runs the OWASP Core Rule Set without
libmodsecurity or Coraza.

**Status: planning. There is no code yet and nothing to install.** The name is
a working title.

## Plan

1. Inspect requests in detection-only mode, using an existing Rust SecLang
   engine behind a thin nginx module.
2. Benchmark it inside nginx and compare its verdicts with libmodsecurity.
3. Audit the engine before the module is allowed to block requests.

## License

BSD-2-Clause, see [LICENSE](LICENSE).
