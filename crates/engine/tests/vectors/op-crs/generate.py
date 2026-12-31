# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes rx.tv and syntax.tv next to this file: the verdicts of libmodsecurity
3.0.19 for CRS patterns and for patterns of our own on which PCRE2 and the Rust
regex crate can differ.

    ci/fetch-crs.sh
    ci/reference/run.sh build
    python3 -I crates/engine/tests/vectors/op-crs/generate.py

The patterns are read from the pinned rule set; they are not copied here."""

import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[4]

# Values around "^" after a final newline, for patterns anchored with "^".
CARET = [b"", b"\n", b"\n\n", b"a", b"a\n", b"a\n\n", b"0", b"0\n", b"1\n",
         b"?0", b"?0\n", b"x\n?1", b"br\n"]


def units(count):
    """Values around the repeat count of the special-character rules."""
    acute = b"\xc2\xb4"
    return [acute * (count - 1), acute * count, b"\xc3\x82" + acute * (count - 1),
            b"\xc3\x82\xc2\xb4" * count, b"\xe2\x80\x98" * (count - 1),
            b"\xe2\x80\x99" * count, b"\xc2" * count, b"\xb4" * count]


# (rule id, place of the SecRule in its chain) and the values.
CASES = [
    ((920120, 0), CARET + [b"a;", b"a;\n", b"x&auml;", b"x&auml;\n", b"a\"b"]),
    ((920170, 1), CARET),
    ((920275, 0), CARET),
    ((920290, 0), CARET),
    ((920310, 0), CARET),
    ((920311, 0), CARET),
    ((920330, 0), CARET),
    ((920521, 0), CARET),
    ((933180, 0), [b"$\xff()", b"$-()", b"$\xc3()", b"$\x7f()", b"$a()", b"$\x80x (1)"]),
    ((934120, 0), [b"http://1\xe3\x80\x82", b"http://1\xe3\x80\x81",
                   b"http://0\xe2\x91\xa0", b"http://0\xe2\x90\xa0"]),
    ((941310, 0), [b"\xbca>", b"\xc2a>", b"<a\xbe", b"<a>", b"\xbc\xbe"]),
    ((941310, 1), [b"\xbc/a>", b"\xc2/a>", b"</a\xbe", b"</a>", b"\xbc /a\xbe"]),
    ((942420, 0), units(8)),
    ((942421, 0), units(3)),
    ((942430, 0), units(12)),
    ((942431, 0), units(6)),
    ((942432, 0), units(2)),
]

# Patterns that the regex crate refuses, or reads in another way, and the values.
# "{,n}" is a repeat count since PCRE2 10.43; these are the results of 10.49.
SYNTAX = [
    (rb"\v", [b"\x0b", b"\n", b"\x85", b"v", b"\xc2"]),
    (rb"[\h]", [b"\t", b" ", b"\xa0", b"h", b"\n"]),
    (rb"^\H\V$", [b"ab", b"\xa0b", b"a\x85", b"\x85\xa0"]),
    (rb"\<a\>", [b"<a>", b"a", b" a "]),
    (rb"\_\-\e", [b"_-\x1b", b"_-e"]),
    (rb"a{,2}b{,}{", [b"b{,}{", b"aab{,}{", b"a{,2}b{,}{", b"{"]),
    (rb"^a{,2}$", [b"", b"aa", b"aaa", b"a{,2}"]),
    (rb"x\b{x", [b"x{x", b"xx", b"x"]),
    (rb"[[a&&b]", [b"[", b"a", b"&", b"b", b"c"]),
    (rb"^[+--]$", [b"+", b",", b"-", b"."]),
    (rb"^[]-a]$", [b"]", b"_", b"a", b"-", b"b"]),
    (rb"^[a-c-e]$", [b"b", b"-", b"d", b"e"]),
    (rb"^[~~\b]$", [b"~", b"\x08", b"b"]),
    (rb"^[^\x{bc}\x{41}]$", [b"\xbc", b"A", b"a", b"\xc2", b"\n"]),
    (rb"(?i)[^\x{bc}k]", [b"K", b"k", b"\xbc", b"\xe2"]),
    (b"\xc3\xa9+$", [b"\xc3\xa9\xa9", b"\xc3\xa9\xc3\xa9", b"\xe9"]),
    (b"[\xc3\xa9]b", [b"\xa9b", b"\xc3b", b"\xe9b"]),
    (rb"[a\x{bc}][b][\x{bd}]", [b"\xbcb\xbd", b"ab\xbd", b"ab\xc2\xbd"]),
    (rb"(a(?i)b|c)(d)?", [b"aB", b"AB", b"Cd", b"c"]),
    (rb"(?P<x>a)|(?<y>b)(c)", [b"a", b"bc", b"c"]),
    (rb"(?:(a)|b)*", [b"ab", b"b", b""]),
    (rb"(?U)a+(b*?)", [b"aabb"]),
    (rb"a(?-s:.)b", [b"a\nb", b"a\rb"]),
    (rb"\d*$|^x", [b"a\n", b"\n", b"x"]),
    (rb"^x?$|^y", [b"a\n", b"a\nx", b"a\ny\n", b"\n"]),
    (rb"^\s*", [b"a\n", b"a\n\n", b"\n"]),
    (rb"^\z|x?\z", [b"a\n", b"\n", b"a"]),
    (rb"[^a]^$", [b"b\n\n"]),
    (rb"(?i)^[a~~A~]$", [b"a", b"A", b"~", b"b"]),
    (rb"(?i)^[^a~~A~]$", [b"a", b"A", b"~", b"b"]),
    (rb"(a*)+", [b"a"]),
    (rb"(?:(a?))*", [b"a"]),
]


def patterns():
    """The @rx argument of every SecRule, by rule id and place in the chain."""
    found = {}
    chain = None
    for path in sorted((ROOT / ".build/crs/rules").glob("*.conf")):
        text = re.sub(r"\\\n\s*", "", path.read_text(encoding="utf-8"))
        for line in text.splitlines():
            rule = re.match(r'\s*SecRule\s+\S+\s+"((?:\\.|[^"\\])*)"(.*)', line)
            if not rule:
                continue
            operator, actions = rule.groups()
            identifier = re.search(r"\bid:(\d+)", actions)
            key = chain or (int(identifier[1]), 0)
            operator = operator.removeprefix("!")
            if operator.startswith("@rx "):
                found[key] = operator[4:].lstrip()
            elif not operator.startswith("@"):
                found[key] = operator
            chain = (key[0], key[1] + 1) if re.search(r"[\",]\s*chain\b", actions) else None
    return found


def hexed(data):
    return data.hex() or "-"


def results_of(cases):
    """The answers of the tool, one line for each pattern and value."""
    lines = [f"o rx {hexed(pattern)} - {hexed(value)}\n" for pattern, value in cases]
    done = subprocess.run([ROOT / ".build/reference/reference", "case"], check=True,
                          input="".join(lines), capture_output=True, text=True)
    results = done.stdout.splitlines()
    if len(results) != len(lines):
        sys.exit(f"{len(results)} results for {len(lines)} cases")
    return results


def main():
    rules = patterns()
    keys = [key for key, values in CASES for _ in values]
    results = results_of((rules[key].encode(), value) for key, values in CASES for value in values)
    with open(HERE / "rx.tv", "w", encoding="ascii") as out:
        out.write("# libmodsecurity 3.0.19, rx on CRS patterns. Format: FORMAT. "
                  "Written by generate.py.\n")
        # The tool repeats the argument and the data; both are dropped here.
        out.writelines(" ".join([str(rule), str(link)] + result.split(" ")[2:]) + "\n"
                       for (rule, link), result in zip(keys, results, strict=True))
    results = results_of((pattern, value) for pattern, values in SYNTAX for value in values)
    with open(HERE / "syntax.tv", "w", encoding="ascii") as out:
        out.write("# libmodsecurity 3.0.19, rx. Format: ../FORMAT. Written by generate.py.\n")
        out.writelines(result + "\n" for result in results)


main()
