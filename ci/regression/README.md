# CRS regression run

Runs the request-side regression cases of the pinned OWASP Core Rule Set
against an engine and compares every result with a committed expectation.

    ci/regression/run.sh            # libmodsecurity 3.0.19 through ci/reference
    ci/regression/run.sh update     # rewrite the expectation
    ci/regression/run.sh selftest   # check the runner itself

`run.sh` lists the variables that select another engine, expectation or CRS tree.

`ci/run.sh regression` also runs our engine, the line program
`crates/engine/examples/request.rs`, against `expected-waf-engine.txt`. There
the text after `#` on a `fail` line says why the engine differs from libmodsecurity.

## What is refused

`ci/run.sh regression` also runs `run.sh decisions` (`decisions.py`): our engine
and libmodsecurity, each with the line command `decision`, on every request-side
case of the CRS regression tests and on the ordinary requests of the
`transaction-crs` vectors, with `SecRuleEngine On`. The settings are the profiles
in `decisions.py`: paranoia level 1 and 4, early blocking, other thresholds of
`tx.inbound_anomaly_score_threshold`, and the SQL injection rules removed.
Compared is what phase 1 or 2 refuses: phase, status, rule and redirect address.
The expected result of the case is not used.

`expected-decisions.txt` holds how often libmodsecurity gives each answer, every
case that nginx never passes to an engine (`skip`), every case where the two
engines differ (`differ`, with the reason after `#`) and the ordinary requests
that the CRS itself refuses above paranoia level 1 (`ordinary`). At level 1 a
refused ordinary request fails the run and cannot be written into the file.

    REGRESSION_ENGINE=target/release/examples/request ci/regression/run.sh decisions
    ... ci/regression/run.sh decisions update

## Engine contract

The engine is a command. The runner appends one argument, the rules file.

- The rules file is SecLang: `engine.conf`, `arguments-limit.conf`,
  `SecUnicodeMapFile`, the CRS setup example, `testing.conf` (rule 900005),
  the CRS test plugins and `Include` of the CRS rules.
- stdin: one request per line, fields separated by one space, each field hex
  encoded, `-` for an empty field: `METHOD URI VERSION BODY [NAME VALUE]...`.
  VERSION is `1.1`, without `HTTP/`. The body is complete and already dechunked.
- stdout: for each request one line, flushed: `ids=-` or `ids=920100,942100`,
  the ids of the rules that logged in phases 1 and 2 and in logging. A word
  `left_out=NAME,...` after the ids is printed with its case; the rest is ignored.
- One process serves many requests; each request is its own transaction. The
  process ends with status 0 when stdin ends.

A process that ends early or with another status, writes more than that one line,
answers anything else, stays silent or does not end makes the run fail. Such a result cannot be written into the expectation.

## What a case means

- The request is built as go-ftw builds it (headers sorted by name, standard
  headers, form encoding, `repeat` templates), then changed as nginx changes it
  before an engine sees it: invalid header names are dropped, values trimmed,
  chunked bodies decoded, an absolute-form target reduced to its path.
- `nginx-overrides.yaml` replaces the output of a case, as go-ftw does.
- A case is `skip`, with the reason in the expectation, when it is response
  side, when nginx answers before the engine, or when it asserts something that
  rule ids cannot show (log text, a status). A request that nginx refuses for
  its method, its version or a missing Host is a skip only when the case expects
  that status; otherwise the engine still gets it.
- The expectation lists the test files with their case counts, every case that
  does not pass, the exact totals and `max-skips`, which only a person raises.
