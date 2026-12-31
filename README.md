# nginx-rust-waf

[![CI][ci-badge]][ci-workflow] [![CodeQL][codeql-badge]][codeql-workflow]

An experimental Rust web application firewall for nginx. The goal is to run the
OWASP Core Rule Set (CRS) on our own SecLang engine, without requiring
libmodsecurity or Coraza at runtime.

**nginx loads the module and serves a request, with zero WAF inspection.**
There are no WAF directives, rules, or request hooks yet.
Keep your existing protection in place. The professor awards one mark for a
shared library that loads. The other ninety-nine marks involve doing something.

## Run the lab

From the repository root on x86-64 Debian or Ubuntu, use a development machine
or a disposable container. The installer can install system packages.

```sh
ci/install-tools.sh build
ci/run.sh nginx build symbols load
```

The build checks the nginx source archive against its pinned SHA-256 checksum,
configures nginx with `--with-compat`, and writes the module to
`target/release/libngx_http_waf_module.so`. Build it against the nginx version
and compatible build configuration you intend to load it into. nginx takes this
personally enough to check.

The lab uses a temporary nginx instance, makes one request over a Unix socket,
and checks that a worker actually mapped the module. It also checks that nginx
rejects a shared object missing the module table and a copy with an incompatible
binary signature.

## Run the checks

```sh
ci/install-tools.sh lint deny fuzz cross
ci/run.sh
```

This assumes you installed the build prerequisites in the lab above. CI runs on
pull requests and can also be started by hand. Its `gate` requires the build and
test, lint, fuzz replay, CRS regression, dependency, and CodeQL jobs to
succeed. The CI badge tracks pull request runs. The CodeQL badge tracks `master`.

To enable the repository's pre-commit hook for staged changes.

```sh
git config core.hooksPath .githooks
```

## Where this is going

First comes request inspection in detection-only mode. Then come CRS regression
results and a comparison with libmodsecurity using the same rules and traffic.
An audit comes before any request blocking. Bring measurements to the viva.

The [technical guide](docs/technical.md) covers the crate boundary, nginx ABI,
CI checks, and the planned detection-only behaviour.

BSD-2-Clause. See [LICENSE](LICENSE).

[ci-badge]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/ci.yml/badge.svg?event=pull_request
[ci-workflow]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/ci.yml
[codeql-badge]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/codeql.yml/badge.svg?branch=master
[codeql-workflow]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/codeql.yml
