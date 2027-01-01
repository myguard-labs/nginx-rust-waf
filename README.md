# nginx-rust-waf

[![CI][ci-badge]][ci-workflow] [![CodeQL][codeql-badge]][codeql-workflow]

An experimental Rust web application firewall for nginx. The goal is to run the
OWASP Core Rule Set (CRS) on our own SecLang engine, without requiring
libmodsecurity or Coraza at runtime.

**The module only detects: a match blocks nothing.** With `waf on` it runs the rules on the
line, the headers and the body of each request and logs what matches. A large body is
[not inspected in full](docs/technical.md#request-bodies), and nginx answers a chunked
one over `client_max_body_size` with status 413. Keep your existing protection in place.
The professor awards marks for a library that loads, for reading the rules and for
noticing an attack. The rest are for doing something about it.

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
is skipped with a warning. Requests are not refused yet: `SecRuleEngine On`
only detects, with a warning, and `SecRuleEngine Off` stops the inspection.

A rule that matches gives a line `waf: rule matched [id "..."] ...` in the error
log. Set `error_log` to level `warn` or lower, or nginx leaves those lines out.
Details are in the [technical guide](docs/technical.md#what-happens-to-a-request).

## Working with Cache Turbo and AutoCompress

Load the modules in this order at the top level, using compatible builds of
each module for your server.

```nginx
load_module /path/to/libngx_http_waf_module.so;
load_module /path/to/libngx_http_autocompress_filter_module.so;
load_module /path/to/ngx_http_cache_turbo_module.so;
```

Rust WAF inspects in preaccess, before Cache Turbo can serve a hit. Cache Turbo
captures the identity response before AutoCompress negotiates its encoding.
`$waf_request_alert` is `1` once a request produces a rule event eligible for
logging, including when rate limiting suppresses the log line. It is empty
otherwise. The result lives on the request and is available after internal
redirects. On a proxied route with caching and adaptive compression enabled,
add these directives to forward alerted requests to the origin and skip cache
storage and adaptive compression.

```nginx
cache_turbo_bypass $waf_request_alert;
cache_turbo_no_store $waf_request_alert;
autocompress_bypass $waf_request_alert;
```

Keep any existing predicates at that location, including ones inherited
from the server, when adding the alert condition.

## Run the checks

```sh
ci/install-tools.sh lint deny fuzz cross
ci/run.sh
```

This assumes you installed the build prerequisites in the lab above. CI runs on
pull requests and can also be started by hand. Its `gate` requires the build and
test, AddressSanitizer, lint, fuzz replay, CRS regression, dependency, and CodeQL
jobs to succeed. The CI badge tracks pull request runs. The CodeQL badge tracks `master`.

To enable the repository's pre-commit hook for staged changes.

```sh
git config core.hooksPath .githooks
```

## Where this is going

Next come CRS regression results through the module and a comparison with
libmodsecurity using the same rules and traffic. An audit
comes before any request blocking. Bring measurements to the viva.

The [technical guide](docs/technical.md) covers the crate boundary, nginx ABI,
CI checks, and the planned detection-only behaviour.

BSD-2-Clause. See [LICENSE](LICENSE).

[ci-badge]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/ci.yml/badge.svg?event=pull_request
[ci-workflow]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/ci.yml
[codeql-badge]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/codeql.yml/badge.svg?branch=master
[codeql-workflow]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/codeql.yml
