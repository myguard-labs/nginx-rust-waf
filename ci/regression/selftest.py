#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Checks the runner on a small made-up CRS tree with a made-up engine.

The fake engine "matches" the rule ids written in the X-Ids header. With SELFTEST_ENGINE
(an engine command) the same cases also run on that engine, with a rule that does the same.
"""

import contextlib
import io
import os
import select
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import decisions
import run

ENGINE = r'''
import os, sys, time
for line in sys.stdin:
    f = [b"" if x == "-" else bytes.fromhex(x) for x in line.split()]
    h = dict(zip(f[4::2], f[5::2]))
    if b"X-Crash" in h: sys.exit(3)
    if b"X-Hang" in h: time.sleep(60)
    if b"X-Twice" in h: print("ids=-")
    left = " left_out=" + h[b"X-Left"].decode() if b"X-Left" in h else ""
    print("ids=" + (h.get(b"X-Ids", b"").decode() or "-") + left, flush=True)
    if b"X-Late" in h: time.sleep(0.5); print("ids=-", flush=True)
    if b"X-Stay" in h: sys.stdin.read(); time.sleep(60)
    if b"X-Close" in h: sys.stdin.read(); os.close(1); time.sleep(60)
    if b"X-Status" in h: sys.stdin.read(); sys.exit(4)
    if b"X-Killed" in h: sys.stdin.read(); os.kill(os.getpid(), 9)
'''

CASE = """  - test_id: {n}
    stages:
      - input:
          headers: {{{headers}}}
          {extra}
        output:
          {output}
"""


def tree(root, extra_header=""):
    tests = root / "tests" / "regression" / "tests"
    (tests / "REQUEST-1-A").mkdir(parents=True)
    (tests / "RESPONSE-2-B").mkdir(parents=True)
    hit = 'log: {expect_ids: [100]}'
    cases = [('X-Ids: "100"', "", hit),
             ('X-Ids: "7"', "", "log: {no_expect_ids: [100]}"),
             ('X-Ids: "7"' + extra_header, "", hit),
             ('X-Ids: "100"', "", "status: 400"),
             ('X_Ids: "100", X-Ids: "100"', 'data: "a=b c"',
              "log: {match_regex: '\\[id \"100\"\\]'}"),
             ('X-Ids: "100"', "", "log: {match_regex: 'found within'}")]
    body = "".join(CASE.format(n=n, headers=h, extra=e, output=o)
                   for n, (h, e, o) in enumerate(cases, 1))
    (tests / "REQUEST-1-A" / "100.yaml").write_text("rule_id: 100\ntests:\n" + body)
    (tests / "RESPONSE-2-B" / "200.yaml").write_text(
        "rule_id: 200\ntests:\n" + CASE.format(n=1, headers="", extra="", output=hit))
    (root / "tests" / "regression" / "nginx-overrides.yaml").write_text(
        "test_overrides:\n  - rule_id: 100\n    test_ids: [2]\n"
        "    output: {log: {no_expect_ids: [100]}}\n")


# Refuses what has a header X-Deny, and says so differently when the rules file has the
# argument "loose" and the request X-Loose.
DECIDER = r'''
import sys
for line in sys.stdin:
    f = [b"" if x == "-" else bytes.fromhex(x) for x in line.split()]
    h = dict(zip(f[4::2], f[5::2]))
    deny = b"X-Deny" in h and not (sys.argv[1] == "loose" and b"X-Loose" in h)
    print("ids=- decision=" + ("2:403:949110:!" if deny else "-") + " scores=-", flush=True)
'''


def vectors(path, header):
    path.write_text("# c\ncase a\nkind attack\nrequest GET / 1.1\nheader X-Deny 1\n"
                    f"case b\nkind ordinary\nrequest POST /x 1.1\nheader Host a b\n{header}"
                    "body a\\r\\n\n")


def check_decisions(work, check):
    """decisions.py on its own made-up tree."""
    crs = work / "decisions"
    tree(crs, ', X-Deny: "1", X-Loose: "1"')
    script = work / "decider.py"
    script.write_text(DECIDER)
    strict, loose = (shlex.join([sys.executable, str(script), mode])
                     for mode in ("strict", "loose"))
    ordinary, expected = work / "ordinary.tv", work / "decisions.txt"
    vectors(ordinary, "")

    def decide(ours, *more):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = decisions.main(["--crs", str(crs), "--engine", ours, "--reference", strict,
                                   "--ordinary", str(ordinary), "--expected", str(expected),
                                   *more])
        return code, out.getvalue()

    packed = "import sys\nfor _ in sys.stdin: print('decision=1:302:2:6c,61*3,6d', flush=True)"
    answered = decisions.ask_all([sys.executable, "-c", packed], {"a": b"-\n"}, 30)["a"]
    check("redirect address is compared unpacked", (0, answered), 0, "1:302:2:6c6161616d")
    check("empty redirect address", (0, repr(decisions.plain("1:302:2:-"))), 0, "'1:302:2:'")
    for what, reply in (("empty decision", "decision="),
                        ("repeat count zero", "decision=1:302:2:61*0"),
                        ("address too long", "decision=1:302:2:61*9999999")):
        bad = f"import sys\nfor _ in sys.stdin: print('{reply}', flush=True)"
        try:
            decisions.ask_all([sys.executable, "-c", bad], {"a": b"-\n"}, 30)
            refusal = (0, "accepted")
        except RuntimeError as error:
            refusal = (1, str(error))
        check(what, refusal, 1, f"engine answered '{reply}'")
    check("ordinary request is read",
          (0, repr(decisions.ordinary_requests(ordinary))), 0, "ordinary-1")
    check("decisions update", decide(strict, "--update"), 0, "9 profiles")
    check("decisions equal", decide(strict), 0, "equal to the expectation")
    check("another answer of ours", decide(loose), 1, "not expected: differ pl1 100-3")
    check("another answer, updated", decide(loose, "--update"), 0, "")
    line = "differ pl1 100-3 ours=- reference=2:403:949110:!"
    expected.write_text(expected.read_text().replace(line, f"{line}  # why"))
    check("noted difference", decide(loose), 0, "equal to the expectation")
    check("note is kept", decide(loose, "--update"), 0, "")
    check("note is kept in the file", (0, expected.read_text()), 0, "reference=2:403:949110:!  # why")
    check("difference that is gone", decide(strict), 1, "expected, not seen: differ pl1 100-3")
    expected.write_text(expected.read_text().replace("counts pl4 -=", "counts pl4 -=9"))
    check("changed count", decide(loose), 1, "expected, not seen: counts pl4 ")
    vectors(ordinary, "header X-Empty\n")
    check("header without a value is a pair",
          (0, str(len(decisions.ordinary_requests(ordinary)["ordinary-1"].split()))), 0, "8")
    vectors(ordinary, "header X-Deny 1\n")
    check("ordinary request refused", decide(strict), 1, "ordinary requests refused")
    check("ordinary refusal is never written", decide(strict, "--update"), 1,
          "ordinary requests refused")
    mute = "import sys\nfor _ in sys.stdin: print('ids=-', flush=True)"
    check("answer without a decision", decide(shlex.join([sys.executable, "-c", mute])), 2,
          "engine answered 'ids=-'")


def call(crs, expected, engine, *more):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = run.main(["--crs", str(crs), "--engine", engine, "--expected", str(expected),
                         "--jobs", "2", *more])
    return code, out.getvalue()


failures: list[str] = []


def check(name, result, code, text):
    got, out = result
    if got != code or text not in out:
        failures.append(f"{name}: exit {got}, wanted {code} with {text!r}\n{out}")
    else:
        print(f"ok {name}")


def unit():
    # The request as go-ftw sends it and nginx passes it on.
    line = run.request_line({"method": "POST", "data": "a=b c&d=<",
                             "headers": {"X_y": "1", "B": "2", "A": "3"}})
    fields = [b"" if x == "-" else bytes.fromhex(x) for x in line.decode().split()]
    check("form data is encoded, invalid header dropped, headers sorted",
          (0, repr(fields)), 0, repr([
              b"POST", b"/", b"1.1", b"a=b+c&d=%3C", b"A", b"3", b"B", b"2",
              b"Content-Type", run.FORM.encode(),
              b"Connection", b"close", b"Content-Length", b"11"]))
    check("chunked body is decoded",
          (0, run.dechunk(b"3\r\nabc\r\n0\r\n\r\n").decode()), 0, "abc")
    check("repeat template",
          (0, run.expand('a={{ "%22" | repeat 3 }}{{x}}')), 0, "a=%22%22%22{{x}}")
    check("absolute-form target",
          (0, repr(run.front(b"GET", b"http://h", b"HTTP/1.1", [], b"")[1])), 0, repr(b"/"))
    for name, spec, reason in (
            ("broken chunk", {"data": "zz", "autocomplete_headers": "false",
                              "headers": {"Transfer-Encoding": "chunked"}}, "400"),
            ("version missing", {"version": ""}, "version"),
            ("long Content-Length", {"headers": {"Content-Length": "9"}}, "waits")):
        try:
            run.request_line(spec)
            check(name, (0, "accepted"), 0, reason)
        except run.Skip as skip:
            check(name, (0, str(skip)), 0, reason)


def late_line(name, between, late):
    """Output that comes after the answer is not the answer to the next request."""
    code = ("import sys, time; sys.stdin.readline(); print('ids=1', flush=True); "
            f"time.sleep({between}); sys.stdout.write({late!r}); sys.stdout.flush(); "
            "sys.stdin.readline(); print(flush=True); sys.stdin.read()")
    engine = run.Engine([sys.executable, "-I", "-c", code], 30, 30)
    try:
        # Both writes may already be there for the first request.
        engine.ask(b"-\n")
        select.select([engine.proc.stdout], [], [], 30)
        got = engine.ask(b"-\n")
    except RuntimeError as failure:
        got = str(failure)
    finally:
        engine.stop()
        engine.errors.close()
    check(name, (0, got), 0, "more than one line")


def unread_request():
    """An answer to a request the engine has not taken is not an answer."""
    code = ("import os, time; os.read(0, 1); os.close(0); time.sleep(0.5); "
            "print('ids=1', flush=True); time.sleep(60)")
    engine = run.Engine([sys.executable, "-I", "-c", code], 30, 30)
    try:
        # More than a pipe holds, so the write cannot be complete.
        got = engine.ask(b"-" * (4 << 20) + b"\n")
    except RuntimeError as failure:
        got = str(failure)
    finally:
        engine.stop()
        engine.errors.close()
    check("answer to an unread request", (0, got), 0, "without reading")


def real_engine(work, engine):
    """A wrong expectation fails with a real engine too."""
    crs, expected = work / "real", work / "real.txt"
    tree(crs)
    (crs / "rules").mkdir()
    (crs / "crs-setup.conf.example").write_text("")
    (crs / "rules" / "REQUEST-1.conf").write_text(
        'SecRule REQUEST_HEADERS:X-Ids "@streq 100" "id:100,phase:1,pass,log"\n')
    check("real engine, update", call(crs, expected, engine, "--update"), 0,
          "pass=3 fail=1 skip=3")
    good = expected.read_text()
    check("real engine, equal", call(crs, expected, engine), 0, "equal to the expectation")
    expected.write_text(good.replace("fail 100-3 missing 100\n", ""))
    check("real engine, wrong expectation", call(crs, expected, engine), 1,
          "100-3: fail missing 100")
    # A wildcard next to a rules file that is named without a folder.
    (work / "bare.conf").write_text("Include bare-*.part\n")
    (work / "bare-1.part").write_text('SecAction "id:7,phase:1,pass,log,msg:x"\n')
    done = subprocess.run([*shlex.split(engine), "bare.conf"], cwd=work, text=True,
                          input="474554 2f 312e31 -\n", capture_output=True, check=False)
    check("real engine, wildcard without a folder",
          (done.returncode, done.stdout + done.stderr), 0, "ids=7 ")


def main():
    unit()
    unread_request()
    late_line("late second line", 0, "ids=2\n")
    # The pause lets the first answer arrive alone, so only a part is left over.
    late_line("late part of a line", 0.5, "ids=2 ")
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        (work / "engine.py").write_text(ENGINE)
        engine = f"{shlex.quote(sys.executable)} -I {shlex.quote(str(work / 'engine.py'))}"
        crs, expected = work / "crs", work / "expected.txt"
        tree(crs)
        check("update", call(crs, expected, engine, "--update"), 0, "pass=3 fail=1 skip=3")
        good = expected.read_text()
        check("equal", call(crs, expected, engine), 0, "equal to the expectation")
        flagged = work / "flagged"
        tree(flagged, ', X-Left: "waf_x"')
        check("what the engine left out is printed",
              call(flagged, work / "flagged.txt", engine, "--update"), 0,
              "100-3: the engine left out: waf_x")
        if os.environ.get("SELFTEST_ENGINE"):
            real_engine(work, os.environ["SELFTEST_ENGINE"])

        expected.write_text(good.replace("fail 100-3 missing 100\n", ""))
        check("wrong expectation", call(crs, expected, engine), 1, "100-3: fail missing 100")
        expected.write_text(good + "fail 100-1 missing 100\n")
        check("expected fail that passes", call(crs, expected, engine), 1, "100-1: pass")
        expected.write_text(good.replace("max-skips 3", "max-skips 2"))
        check("skips above the cap", call(crs, expected, engine), 1, "3 skips, the cap is 2")
        check("update above the cap", call(crs, expected, engine, "--update"), 1,
              "raise max-skips")
        expected.write_text(good.replace("fail 100-3 missing 100",
                                         "fail 100-3 missing 100  # why"))
        call(crs, expected, engine, "--update")
        check("update keeps a note", (0, expected.read_text()), 0, "missing 100  # why")

        response = crs / "tests" / "regression" / "tests" / "RESPONSE-2-B" / "200.yaml"
        kept = response.read_text()
        response.unlink()
        check("missing test file", call(crs, expected, engine), 1,
              "test file is missing: RESPONSE-2-B/200.yaml")
        response.write_text(kept)

        overrides = crs / "tests" / "regression" / "nginx-overrides.yaml"
        kept = overrides.read_text()
        overrides.write_text(kept.replace("[2]", "[99]"))
        check("override for no case", call(crs, expected, engine), 2, "do not exist: 100-99")
        overrides.write_text(kept)
        cases = crs / "tests" / "regression" / "tests" / "REQUEST-1-A" / "100.yaml"
        kept = cases.read_text()
        cases.write_text(kept.replace("headers:", "cookies:", 1))
        check("unknown input key", call(crs, expected, engine), 2, "unknown keys cookies")
        cases.write_text(kept)

        spaced = work / "with space"
        tree(spaced)
        (spaced / "unicode.mapping").write_text("")
        (work / "rules").mkdir()
        rules = run.write_rules(spaced, work / "rules", spaced / "unicode.mapping").read_text()
        check("no space from a path in the rules file",
              (0, repr([line for line in rules.splitlines() if str(work) in line
                        and "with space" in line])), 0, "[]")

        for name, header, text in (("crash", "X-Crash", "engine ended with status 3"),
                                   ("hang", "X-Hang", "no answer in "),
                                   ("two answers", "X-Twice", "more than one line"),
                                   ("line after the last answer", "X-Late", "more lines than"),
                                   ("that does not end", "X-Stay", "did not end in"),
                                   ("that only closes stdout", "X-Close", "did not end in"),
                                   ("that ends badly", "X-Status", "ended with status 4"),
                                   ("killed at the end", "X-Killed", "ended with status -9")):
            bad = work / name
            tree(bad, f', {header}: "1"')
            limits = ("--timeout", "5", "--start-timeout", "30")
            check(f"engine {name}", call(bad, expected, engine, *limits), 1, text)
            check(f"engine {name} is never written as expected",
                  call(bad, work / "none.txt", engine, "--update", *limits), 1, "failed on 1")
        check_decisions(work, check)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("selftest passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
