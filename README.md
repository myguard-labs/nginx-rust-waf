# nginx-rust-waf

[![CI][ci-badge]][ci-workflow] [![CodeQL][codeql-badge]][codeql-workflow]

An experimental Rust web application firewall for nginx. The goal is to run the
OWASP Core Rule Set (CRS) on our own SecLang engine, without requiring
libmodsecurity or Coraza at runtime.

**nginx loads the module and its rules, with zero WAF inspection.**
There is no request hook yet, so `waf on` stops and logs no attack.
Keep your existing protection in place. The professor awards one mark for a
shared library that loads and one for reading the rules. The other ninety-eight
marks involve doing something with them.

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

## Load rules

```nginx
load_module /path/to/libngx_http_waf_module.so;

http {
    waf on;
    waf_rules_file rules/main.conf;   # relative to the directory of nginx.conf
    ...
}
```

Both directives are allowed in `http`, `server` and `location`, and a level
inherits what it does not set. `nginx -t` fails when a rules file is missing or
has broken syntax, and when `waf on` has no rules. A rule that is not supported
is skipped with a warning. Set `error_log` to `warn` or lower to see those
warnings on a reload too. Details are in the
[technical guide](docs/technical.md#the-directives).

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
