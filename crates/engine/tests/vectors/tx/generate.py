# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes tx.tv next to this file: what TX holds in libmodsecurity 3.0.19 after a
sequence of setvar and capture rules.

    ci/reference/run.sh build
    python3 -I crates/engine/tests/vectors/tx/generate.py

A case is a header value, rules in the order in which they run, and the variables
afterwards:

    case
    head VALUE        the value of the request header x-a
    var SETVAR        a SecAction with this setvar
    rx PATTERN        a rule with "capture" on the header
    is NAME [VALUE]   the variable is set to VALUE
    no NAME           the variable is not set

The values are read in two ways that must agree: they are copied into the
variables that the reference tool prints, and compared with "@streq"."""

import pathlib
import random
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[4]
TOOL = ROOT / ".build/reference/reference"

# The first of the names that the reference tool prints.
SLOTS = ["anomaly_score", "blocking_inbound_anomaly_score",
         "detection_inbound_anomaly_score", "inbound_anomaly_score",
         "inbound_anomaly_score_pl1", "inbound_anomaly_score_pl2",
         "inbound_anomaly_score_pl3", "inbound_anomaly_score_pl4",
         "http_violation_score", "lfi_score", "php_injection_score",
         "rce_score", "rfi_score", "session_fixation_score",
         "sql_injection_score", "xss_score"]

NAMES = ["a", "b", "c", "0", "1", "2", "3", "d_", "d_1", "d_5", "d_-3"]

# Sums that do not fit in an "int" are undefined there, so none is made here.
# Numbers that do not fit are read as 0, which is defined.
FIXED = [
    ("", ["var tx.a=+5", "var TX.A=+5", "var tx.a=-3"]),
    ("", ["var tx.a", "var tx.b=+abc", "var tx.c=-abc"]),
    ("", ["var tx.a=abc", "var tx.a=+1", "var tx.b=12abc", "var tx.b=+1"]),
    ("", ["var tx.a= -7x", "var tx.a=+1", "var tx.b=+ 9", "var tx.c=+-4",
          "var tx.d_=--4"]),
    ("", ["var tx.a=99999999999", "var tx.a=+1", "var tx.b=2147483648",
          "var tx.b=-1", "var tx.c=+99999999999", "var tx.d_=-2147483648",
          "var tx.d_=+1"]),
    ("", ["var tx.a=2147483646", "var tx.a=+1", "var tx.b=0x1A",
          "var tx.b=+1"]),
    ("", ["var tx.a=%{tx.nothing}", "var tx.b=+%{tx.nothing}",
          "var tx.c=x%{REQUEST_HEADERS.none}y"]),
    ("41", ["var tx.a=%{REQUEST_HEADERS.x-a}", "var tx.a=+%{REQUEST_HEADERS.X-A}",
            "var tx.b=%{tx.A}/%{tx.a}"]),
    ("", ["var tx.a=5", "var !tx.A", "var tx.b=%{tx.a}", "var tx.a=+2",
          "var !tx.c"]),
    ("", ["var tx.a=1", "var tx.d_%{tx.a}=7", "var tx.D_%{tx.a}=+1",
          "var !tx.d_%{tx.a}", "var tx.d_%{tx.a}=+2", "var tx.d_%{tx.none}=3"]),
    ("", ["var tx.a=" + "long " * 12, "var tx.b=%{tx.a}%{tx.a}", "var tx.a=1",
          "var tx.a=" + "other " * 9]),
    ("aab", ["rx (a+)(b)?", "var tx.a=%{tx.1}"]),
    ("aac", ["var tx.1=old", "var tx.2=older", "rx (a+)(b)?(c)", "var tx.a=%{tx.2}"]),
    ("y", ["var tx.1=old", "rx (x)|(y)"]),
    ("zzz", ["var tx.0=old", "rx (a)"]),
    ("12-" + "7" * 40, [r"rx ^(\d+)-(\d+)?", "var tx.2=+1", "var tx.0=+1"]),
    ("a" * 30, ["rx (a*)(b*)", "rx (a{3})"]),
]

PATTERNS = ["(a+)(b)?(c*)", r"^(\d+)-(\d+)?", "(x)|(y)", "a(b)", r"(\d+)",
            "(b+)(a)?", ""]


def step(rand):
    name = rand.choice(["a", "b", "c", "a", "b", "0", "1", "d_%{tx.a}"])
    other = rand.choice(["a", "b", "c", "0", "1", "none"])
    kind = rand.randrange(12)
    if kind == 0:
        return f"var !tx.{name}"
    if kind == 1:
        return f"var tx.{name}"
    if kind == 2:
        word = rand.choice(["5", "1", "-3", "+7", " 12", "abc", "12abc", "x" * 30,
                            "1000000", "99999999999", "-2147483648", "0"])
        # "=+7" and "=-3" are the sum and the difference.
        return f"var tx.{name}={word}"
    if kind == 3:
        macro = f"%{{tx.{other}}}"
        word = rand.choice([macro, f"v{macro}", f"{macro}x",
                            f"{macro}-%{{REQUEST_HEADERS.x-a}}",
                            "%{REQUEST_HEADERS.x-a}"])
        return f"var tx.{name}={word}"
    if kind == 4:
        return "rx " + rand.choice(PATTERNS[:-1])
    sign = rand.choice("++-")
    amount = rand.choice(["1", "5", "-3", "1000", "abc", "99999999999",
                          f"%{{tx.{other}}}", f"%{{tx.{other}}}",
                          "%{REQUEST_HEADERS.x-a}"])
    return f"var tx.{name}={sign}{amount}"


def random_cases(count):
    rand = random.Random(20261231)
    for _ in range(count):
        head = rand.choice(["", "5", "-2", "aab", "12-34", "y", "abc123",
                            "1" + "z" * 30])
        yield head, [step(rand) for _ in range(rand.randrange(2, 11))]


def run(rules, head):
    fields = [b"GET".hex(), b"/".hex(), b"1.1".hex(), "-", b"x-a".hex(),
              head.encode().hex() or "-"]
    with tempfile.NamedTemporaryFile("w", suffix=".conf") as conf:
        conf.write("SecRuleEngine On\n" + "".join(r + "\n" for r in rules))
        conf.flush()
        out = subprocess.run([str(TOOL), "request", conf.name], text=True,
                             input=" ".join(fields) + "\n", capture_output=True,
                             check=False)
    if out.returncode:
        sys.exit(f"{out.stdout}{out.stderr}{rules}")
    return out.stdout.rstrip("\n")


def reference(head, steps):
    rules = []
    for number, text in enumerate(steps, 1):
        kind, what = text.split(" ", 1)
        if kind == "var":
            # 3.0.19 does not read "!" between quotes, nor a macro in a name
            # that has no value.
            bare = what.startswith("!") or "=" not in what
            value = what if bare else f"'{what}'"
            rules.append(f'SecAction "id:{number},phase:1,pass,nolog,setvar:{value}"')
        else:
            rules.append(f'SecRule REQUEST_HEADERS:x-a "@rx {what}" '
                         f'"id:{number},phase:1,pass,nolog,capture"')
    rules += [f'SecRule &TX:{name} "@eq 1" "id:{1000 + i},phase:2,pass,log"'
              for i, name in enumerate(NAMES)]
    copies = [f'SecAction "id:{2000 + i},phase:2,pass,nolog,'
              f"setvar:'tx.{slot}=[%{{tx.{name}}}]'\""
              for i, (slot, name) in enumerate(zip(SLOTS, NAMES))]
    out = run(rules + copies, head)
    ids, scores = out.split(" scores=", 1)
    present = [name for i, name in enumerate(NAMES)
               if str(1000 + i) in ids[4:].split(",")]
    # A name can end with another one, so each is found after its comma.
    scores = "," + scores
    values = {}
    for i, name in enumerate(NAMES):
        start = scores.index(f",{SLOTS[i]}:[") + len(SLOTS[i]) + 3
        end = scores.index(f",{SLOTS[i + 1]}:[", start) if i + 1 < len(NAMES) else len(scores)
        assert scores[end - 1] == "]", out
        if name in present:
            values[name] = scores[start:end - 1]
    # The same values, asked for with "@streq".
    asked = {n: v for n, v in values.items()
             if v and v == v.strip() and "%" not in v and '"' not in v}
    checks = [f'SecRule TX:{name} "@streq {value}" "id:{3000 + i},phase:2,pass,log"'
              for i, (name, value) in enumerate(asked.items())]
    if checks:
        matched = run(rules + checks, head).split(" scores=")[0][4:].split(",")
        missing = [i for i in range(len(checks)) if str(3000 + i) not in matched]
        assert not missing, (steps, asked, matched)
    return [f"is {n} [{values[n]}]" if n in values else f"no {n}" for n in NAMES], len(asked)


def main():
    lines = ["# libmodsecurity 3.0.19, TX after setvar and capture. Written by generate.py."]
    asked = 0
    cases = FIXED + list(random_cases(250))
    for head, steps in cases:
        probes, count = reference(head, steps)
        asked += count
        lines += ["case", f"head {head}"] + steps + probes
    (HERE / "tx.tv").write_text("\n".join(lines) + "\n")
    print(f"{len(cases)} cases, {len(cases) * len(NAMES)} variables, {asked} with @streq")


main()
