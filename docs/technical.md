# nginx-rust-waf technical guide

[![CI][ci-badge]][ci-workflow] [![CodeQL][codeql-badge]][codeql-workflow]

The module reads its directives, loads the rules they name and runs them on the
request line, headers and body. By default nginx serves the request and a rule
match goes to the error log. On this test branch, `SecRuleEngine On` lets phase 1
rules [refuse requests](#refused-requests).

## The two crates

| Crate | Present responsibility |
| --- | --- |
| [`waf-engine`](../crates/engine/src/lib.rs) | The rule engine; its parts are listed under [Parts of the engine](#parts-of-the-engine). The module loads rules and runs them with it. It forbids unsafe code and has no nginx dependency. |
| [`waf-module`](../crates/module/src/lib.rs) | nginx-facing `cdylib`. It reads [the directives](#the-directives), [runs the rules](#what-happens-to-a-request) on live requests, and has all file access and all unsafe code. Its one C file reads the bit-fields of nginx's structures. It depends on `waf-engine` and uses `ngx` and `nginx-sys` pinned to the same `ngx-rust` revision. |

`ci/run.sh engine-deps` checks the engine's normal, build, and development
dependency trees for nginx crates. It runs the same check against `waf-module`
and expects a rejection. A detector that cannot catch the specimen on the next
bench gets detention.

## Parts of the engine

- [base rules](../conf/waf-base.conf) is the file to load before the CRS: it
  picks the JSON and XML parsers by Content-Type and reports a body that could
  not be parsed, under the rule ids of libmodsecurity's recommended
  configuration. So do a raw `#` in the request target, a target that is only a
  query or a scheme (`?a=1`, `http:`), a part name that hides a `filename` and two
  file names that differ. Rules of our own (200100 to 200105) refuse a second
  `Content-Type`, too many cookies or headers, a head with its arguments over
  4 MiB and a body that was not read whole, and report a body of a type that no
  parser takes. The limits that are reached while rules run need a rule after the
  CRS; the file has an example. A compressed body is not unpacked; CRS rule
  920450 reports its `Content-Encoding` header.
- [`body`](../crates/engine/src/body/mod.rs) parses form, JSON, multipart and
  XML request bodies. The JSON parser names every string, number, `true`, `false`
  and `null` after its path (`json.a.array_0.b`). The names and values it builds
  are limited to 1 MiB and nesting to 512; duplicate keys, an escaped NUL and
  text that is not Unicode set a flag. Known gap, as in libmodsecurity 3.0.19:
  an empty object or array gives no argument, so its key is not inspected.
  XML gives no argument. Its parser reports each attribute value (`XML://@*`)
  and then the text of the document (`XML:/*`), without namespace declarations,
  comments and processing instructions; after an error they hold what was read
  before it. It refuses what is not well-formed. It also refuses, with a flag,
  an XML version other than 1.0, an encoding that is unknown, not ASCII
  compatible or without one safe reading, a DTD with an internal subset,
  elements more than 256 deep, more than 10000 attributes and more than 1 MiB
  of built text and values. An external DTD is flagged and not loaded; an entity
  it could declare is left out (an error with `standalone="yes"`). Known gaps:
  no `SecParseXmlIntoArgs`, no XPath beyond those two, no namespace checks and
  no fuzz target. Differences from 3.0.19 are in
  [`known-differences`](../crates/engine/tests/vectors/body/known-differences).
- [`operators`](../crates/engine/src/operators/mod.rs) has the operators of the
  CRS (`@rx`, `@pm` and so on).
- [`program`](../crates/engine/src/program/mod.rs) prepares a loaded rule set
  once, before the first request. Operators and key expressions are compiled
  then and never during a request, so a rule with one that is refused, `@rx`
  with a macro included, is switched off with its whole chain and reported with
  file and line.
- [`request`](../crates/engine/src/request/mod.rs) gives the values of a request
  head as rules see them: URI, headers, cookies and arguments. What is over a
  limit is left out and sets a flag. A second `Content-Type` sets a flag too.
- [`seclang`](../crates/engine/src/seclang/mod.rs) parses and loads SecLang
  rules. A rule whose macro selects by a regular expression (`%{tx./re/}`) is
  skipped and reported.
- [`transaction`](../crates/engine/src/transaction/mod.rs) runs the rules of
  phases 1 and 2 on one request, in the order of libmodsecurity 3.0.19, reports
  which ones matched and decides whether the request is refused: status,
  redirect address and drop, from `deny`, `drop`, `redirect`, `allow`, `status`,
  `block` and `SecDefaultAction`. Rules refuse only under `SecRuleEngine On`;
  `DetectionOnly`, also the default, only reports, and `Off` runs no phase.
  `ctl:ruleEngine` changes this for one request: after `On` the rules refuse
  under `DetectionOnly` too. A caller that must never refuse calls
  `RuleSet::detection_only` once after loading. The caller has to act on the
  decision. A redirect address can hold bytes of the request, CR and LF too.
  After a decision, `allow` or `allow:request` in phase 1 the body is not read.
  Work over a limit is left out and sets a flag. Rule and target exclusions,
  also those of `ctl`, hold for one request. After `ctl:ruleEngine=Off` the
  rules of the running phase go on and are reported, as in 3.0.19; phase 2 does
  not run, the body is not read and no extra check runs.
  `ctl:forceRequestBodyVariable` is accepted and changes nothing, as in 3.0.19:
  `REQUEST_BODY` holds the body for every body processor. The caller can give
  the engine extra checks for a phase: they read the values of a request after
  its rules and report findings, which are kept apart from the rule matches and
  cannot change them. What was wrong with a request is in `INBOUND_DATA_ERROR`,
  `URLENCODED_ERROR`, `REQBODY_PROCESSOR_ERROR`, its `_MSG` and the
  `MULTIPART_*` variables, and in `TX` variables that start with `waf_`.
- [`transform`](../crates/engine/src/transform/mod.rs) has the transformations
  of the CRS (`t:`). The code page that `SecUnicodeMapFile` names is read when the
  rules load, and `urlDecodeUni` uses it for `%uHHHH` in all of them.
- [`tx`](../crates/engine/src/tx/mod.rs) keeps the TX variables of a request:
  `setvar`, captures and `%{...}` macros. It follows libmodsecurity 3.0.19,
  except that a sum outside the range of a 32-bit integer stops at its end and
  that a write over the limit (1 MiB) is left out and sets a flag.

## The directives

| Directive | Meaning |
| --- | --- |
| `waf on` or `waf off` | Off by default. On needs a rules file, here or on a level above. Whether a rule can refuse a request is up to the rules file. |
| `waf_rules_file <path>` | The rules: one file, which can `Include` others. A relative path is relative to the directory of `nginx.conf`. |

Each is allowed once per `http`, `server` or `location`, and not in an `if`. A
level that does not set one inherits it from the level above.

- Relative names in a rules file, of an `Include` or a data file, are looked up
  next to the file that names them. `*` and `?` work in an `Include`, for
  directories too, and the files are read in the order of their names. A
  wildcard does not match a dot at the start of a name.
- `nginx -t` and a reload fail when a file cannot be read, has broken syntax or
  is over a limit, also under `waf off`. The message has the file and line of the
  rule and of the directive.
- A rule or directive that is not supported is skipped with its whole chain. Each
  gives a `[warn]` line with file, line and reason, and a last line has the total.
- nginx loads a rules file once per configuration, for all the places that name
  it by the same path. The rules are freed with that configuration.
- Requests are refused only by a rules file with `SecRuleEngine On`. In another
  one `ctl:ruleEngine=On` works as `DetectionOnly`, unlike in 3.0.19, so that a
  rule cannot turn blocking on by itself. `SecRuleEngine Off` stops the
  inspection, as in 3.0.19. Each of these two gives one `[warn]` line when the
  rules file is loaded.
- Text from a rules file or a path is cut at 400 bytes in the log, and its control
  characters are escaped.

## What happens to a request

The module inspects the main request in nginx's preaccess phase in locations with
`waf on`. It runs each rules file at most once per request. An internal redirect,
including one for an error page, can reach a location with a different rules
file. After a refusal the module skips further inspection of that request. It
also skips subrequests and requests that nginx answers before preaccess, for
example with `return` or a redirect from `rewrite`.

The rules of phase 1 run on the request line and the headers as the client sent
them. Then nginx reads the body and the rules of phase 2 run. Phase 2 runs for a
request without a body too, because most rules on the query are there.

`REMOTE_ADDR` is the client address that nginx has at that point. A
`set_real_ip_from` in `http` or `server` has changed it by then, one that is only in
a `location` has not.

Each match is one line at level `warn`:

```text
waf: rule matched [id "942100"] [msg "..."] [data "..."] [uri "/page?q=..."]
```

- `msg` and `data` are left out when the rule has none. A rule with `nolog` gives
  no line.
- When a limit keeps something from being inspected, the line is
  `waf: not inspected in full [flag "..."] [rule "..."] [uri "..."]`, with the TX
  variable that rules see for it.
- Quotes, backslashes and all bytes that are not printable ASCII are escaped.
  Texts are cut, with `...` after them: `msg` at 300 bytes, `data` at 700 and `uri`
  at 400.
- A worker writes at most 500 lines about requests in a second, of every level,
  and 100 more for lines about something that was not inspected, so that lines of
  matching rules cannot push those out. It counts the lines over that and logs
  their number with the first line of a
  later second or, in the main error log, when it ends. The level is `error`, or
  that of the log when it takes only more severe lines. Lines about the
  configuration have no limit.
- nginx adds the client, the server, the request and the host behind it, and does
  not escape quotes in them. Read the first field of a name, not the last.
- `UNIQUE_ID` in the rules is nginx's `$request_id`, which an access log can have
  too.

`error_log` without a level logs only errors. Set it to `warn` to see these lines.

When the module fails on a request, by a panic too, nginx serves the request and
logs `waf: not inspected: <reason>` at level `error`.

### Refused requests

With `SecRuleEngine On` a decision in either request phase ends the original
request before its content handler or upstream runs. A phase 1 decision skips
reading the body for inspection. A denial defaults to 403. The module gives nginx the
status and nginx serves its own error page or the configured `error_page`. If
the configured error page proxies the request, that upstream receives it
without another inspection. A status below 300 becomes 403, except 201 and 204.

A `redirect` sets the `Location` header. An empty address, one over 2048 bytes
or one containing an ASCII control character produces a 403 without that header.
A `drop` returns nginx's internal status 444, which closes an HTTP/1.x
connection without a response and resets the HTTP/2 stream. nginx also treats
408 and 499 as connection-ending statuses.

If the module cannot allocate the refusal marker or prepare the redirect header,
nginx serves the request. The module logs `waf: not inspected: no memory to
refuse it` and leaves any unfinished redirect header out of the response.

Each refused request has one line at level `error`, also when the rule has `nolog`:

```text
waf: refused with status 403 [rule "942100"] [uri "/page?q=..."]
```

It counts for the limit of lines in a second like the lines of matching rules, so
under a flood some are left out; an access log has the status of every request.

### Request bodies

The whole body is read before `allow`, `deny` or `auth_request` decide, up to
`client_max_body_size`, and before the backend gets it, also with
`proxy_request_buffering off`. Streaming in both directions, as gRPC does, needs
`waf off`. A chunked body over `client_max_body_size` gets status 413, also where nginx
would throw the body away.

A body that nginx has already thrown away is not inspected: nobody gets it. That can
happen when a location with `waf off` serves a file, and its error page has `waf on`. Nor
is a body inspected of which nginx has only a part, because a location with `waf off` and
`proxy_request_buffering off` failed before the rest came and its error page has
`waf on`.

For a `PUT` in a location without a handler like `proxy_pass`, nginx always puts the body
in a temporary file, because the dav module needs that. A body in a temporary file is read
from that file. When the module cannot read or copy it, the request goes on. Phase 2
rules see an empty body with `INBOUND_DATA_ERROR` set, and the log says
`waf: the body is not inspected: <reason>`. nginx handles client disconnects and errors
that prevent the body read from completing. When the module deliberately inspects only
the first 13107200 bytes, rules can refuse on `INBOUND_DATA_ERROR`, as rule 200104 does.
For a body that the rules did not get whole, rules that read nothing but the parser error
are omitted from the log.

The limits, as in libmodsecurity 3.0.19 with its recommended configuration:

- Only the first 13107200 bytes of a body are read. A multipart body over that has
  no end, and none of its parts is given to the rules.
- A form, JSON or XML body over 131072 bytes is not parsed, so its arguments are
  not given to the rules. `REQBODY_ERROR` is then 1.

In both cases the flag `waf_inbound_data_error` is set and logged, and
`INBOUND_DATA_ERROR` is 1. An attack in
such a body can go unnoticed; the flag is what tells you.

## What nginx loads

1. `ci/run.sh nginx` checks the tarball against the nginx pin in
   [`.github/versions.env`](../.github/versions.env), then builds nginx with
   `--with-compat` under `.build/`. The build stages point the Rust bindings at
   the resulting `objs/` directory through `NGINX_BUILD_DIR`.
2. `ci/run.sh build` uses the lockfile and
   [pinned Rust toolchain](../rust-toolchain.toml) to build the release shared
   library at `target/release/libngx_http_waf_module.so`.
3. nginx loads the `.so` via `load_module` in the main configuration context.
   The module exposes an HTTP module descriptor and the tables nginx looks up
   when loading it. nginx writes its assigned index into the descriptor. The
   HTTP context table has the callbacks that create and merge the configuration,
   and one that registers the request handler.

`--with-compat` is part of the test build. Use the same nginx version and
compatible build options for the module and its host. The
[module manifest](../crates/module/Cargo.toml) pins the bindings. The
[workspace manifest](../Cargo.toml) sets the release panic strategy to unwind.
Every callback catches a panic before it returns to nginx. It becomes an error in
the configuration, or a line in the log when it is about a request.

## Reproduce the loader check

After `ci/install-tools.sh build`, run this from the repository root.

```sh
ci/run.sh nginx build symbols load
```

The [symbol check](../ci/tools/check-symbols.sh) requires exactly four defined
exports in the dynamic symbol table. They are `ngx_http_waf_module`,
`ngx_module_names`, `ngx_module_order`, and `ngx_modules`.

The [load test](../ci/load-test.sh) runs `nginx -t`, starts one worker in a
throwaway prefix, and makes a request over a Unix socket. It checks for the
expected `served` response body and finds the module in the worker's memory
maps. It shuts nginx down and checks for alert, critical, and emergency log
entries. Finally it expects nginx to reject each deliberately invalid module
for the specific loader error. A passing run establishes that nginx loads the
module and can serve a request with it mapped.

The [module test](../ci/module-test.sh), `ci/run.sh module-test`, does the same
for the directives and the request handler. It checks what `nginx -t` accepts and
refuses and with which message, inheritance, and the memory of the master over ten
reloads. A copy of the module that never frees its rules must fail that last check.
For requests it compares the lines in the log and the answer, with rules of its own
and with the CRS, also with a module that panics and one that gets no memory.

The [live test](../ci/module-live-test.sh), `ci/run.sh live-test`, checks the answer
and the rule ids in the log for redirects, error pages, access rules, subrequests,
HTTP/2, keep-alive, concurrent requests, bodies and a reload.

The [leak test](../ci/module-leak-test.sh), `ci/run.sh module-leak-test`, loads the
probe of nginx-module-testkit beside the module. The testkit is fetched at the commit
in `.github/versions.env`; none of it is part of the module. The probe reports the
descriptors, the cycle pool and the private memory of the worker. An ordinary request,
an attack and requests with a body must leave descriptors and the cycle pool as they
were. A client that leaves, a broken chunk and a chunked body over the size limit must
also free the connection, and the next request must be served. After 2000 requests these
must be the same, and the private memory of the worker may grow by less than 4 MiB.
After ten reloads while requests run the descriptors of the master and the
descriptors and cycle pool of the worker must be the same, and the memory of the
master may grow by less than 8 MiB. A copy of the module with a planted descriptor
leak or cycle pool leak must fail. A module built with the Cargo feature
`test-alloc-failure` makes three allocations for a request fail: the pool cleanup mark,
the state that waits for the body and the copy of a body. The request must pass, with a
line in the log. Allocations inside the engine are not forced. A release build refuses the
feature. Valgrind runs a short mix of requests, for leaks on the Rust heap and memory
errors; a planted leak must fail it. It runs an nginx of the same version built with
`NGX_DEBUG_PALLOC`, where each pool allocation is a `malloc` of its own, so an access past
the end of one is seen. A copy of the module that writes one byte past such an allocation
must fail there, and passes with the normal nginx.

The [ASan test](../ci/module-asan-test.sh), `ci/run.sh module-asan-test`, builds nginx with
Clang and the module with the pinned nightly Rust, both with AddressSanitizer and with one
runtime, linked statically into nginx. nginx has `NGX_DEBUG_PALLOC` here too. It sends the
same mix of requests as the Valgrind run, with the CRS, and LeakSanitizer checks at the end.
A planted overflow in a copy of the module must be reported. It needs
`ci/install-tools.sh asan` and `ci/run.sh nginx` first.

The stage `ci/run.sh analyze` runs `gcc -fanalyzer` over the C of the module,
[`request.c`](../crates/module/src/request.c), with warnings as errors. A copy with a
planted null dereference and leak must fail.

## What CI checks

- **Engine** checks the engine dependency boundary and its negative control, runs
  the engine test command, compiles the benchmarks, and compiles the engine alone for
  Windows GNU and FreeBSD. That is a compile check: nothing runs on those systems.
- **Module** builds the pinned nginx and the release module, then checks the exports,
  loader behaviour, directives and leaks. It runs as two jobs side by side, one with the
  default compiler (GCC) and one with Clang (`WAF_CC=clang`). A planted warning must stop
  each nginx build. The GCC job also runs Clippy on the workspace and the static analyser
  over the C of the module.
- **AddressSanitizer** runs the ASan test described above, in a job of its own.
- **Linters** check Rust formatting, shell scripts, YAML, workflows and spelling,
  scan for secrets, and run a self-test with planted faults.
- **Fuzz replay** builds the fuzz targets with a pinned nightly Rust and runs
  every saved input under time and memory limits. A target is
  `fuzz/src/bin/<name>.rs`, with inputs in `fuzz/corpus/<name>/` and
  `fuzz/regressions/<name>/`. Each file in [`fuzz/src/bin/`](../fuzz/src/bin/)
  says at its top what it checks. A failing input is not printed unless
  `FUZZ_SHOW_OUTPUT` is 1.
- **CRS regression** runs the request-side cases of the pinned rule set against
  libmodsecurity 3.0.19 and compares each result with a committed expectation.
  It also compares what the engine and libmodsecurity refuse with blocking on
  ([`ci/regression`](../ci/regression/README.md)).
- **Dependency scanning** runs `cargo-deny` on the locked workspace against
  [`deny.toml`](../deny.toml).
- **CodeQL** analyses Rust and GitHub Actions. A push to `master` also runs
  CodeQL to establish the default-branch baseline.

The [CI workflow](../.github/workflows/ci.yml) runs on pull requests and manual
dispatch. The `gate` job requires success from all eight jobs; the module job must pass with
both compilers. Run `ci/run.sh` with no arguments for the local stages after installing
`build lint deny fuzz cross` with `ci/install-tools.sh`. GitHub runs CodeQL separately from
those local stages.
The CRS regression is not one of the default stages: install `regression` and
run `ci/run.sh regression`.

The [CI Deep workflow](../.github/workflows/ci-deep.yml) runs monthly and by
hand. It fuzzes longer, runs the engine tests on 32-bit, publishes a coverage
report, and checks that the nginx pin is the newest release with a good
signature. For a fuzz failure it reports the target and the kind of failure, and
publishes no input.

## The prototype

The engine loads SecLang configuration and evaluates it on one request at a time.
The module gives it the request line, the headers and the body. The
prototype covers request phases 1 and 2, logs what rules match, and can refuse requests
in either phase. Response inspection is later work.

The prototype will compare request-side CRS results with libmodsecurity and
account for each skipped case. It fails open: a rule chain with an unsupported item
is skipped as a whole, and after a runtime error the request continues; both are
logged. Compatibility and
performance still need regression data and matched benchmarks. Refusing requests
is for tests until it had an audit. That is how you earn the remaining marks.

[Back to the README](../README.md)

[ci-badge]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/ci.yml/badge.svg?event=pull_request
[ci-workflow]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/ci.yml
[codeql-badge]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/codeql.yml/badge.svg?branch=master
[codeql-workflow]: https://github.com/myguard-labs/nginx-rust-waf/actions/workflows/codeql.yml
