# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes base.tv: what libmodsecurity 3.0.19 does with rules of conf/waf-base.conf
and with the body error variables they can read. The format is that of
crates/engine/tests/vectors/transaction/FORMAT.

Usage: base_cases.py REFERENCE_TOOL BASE_CONF DIRECTORY
"""
import pathlib
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from transaction_cases import FORM, reference  # noqa: E402

IDS = [200005, 200009, 200016, 200017]
FLAGS = ["REQBODY_PROCESSOR_ERROR", "URLENCODED_ERROR", "INBOUND_DATA_ERROR",
         "MULTIPART_BOUNDARY_QUOTED", "MULTIPART_BOUNDARY_WHITESPACE",
         "MULTIPART_CRLF_LF_LINES", "MULTIPART_DATA_AFTER", "MULTIPART_DATA_BEFORE",
         "MULTIPART_HEADER_FOLDING", "MULTIPART_INVALID_HEADER_FOLDING",
         "MULTIPART_INVALID_PART", "MULTIPART_INVALID_QUOTING", "MULTIPART_LF_LINE",
         "MULTIPART_MISSING_SEMICOLON"]
BOUNDARY = "frontier"
MULTIPART = f"multipart/form-data; boundary={BOUNDARY}"
END = f"--{BOUNDARY}--\r\n"


def part(disposition, value="1"):
    return f"--{BOUNDARY}\r\nContent-Disposition: form-data; {disposition}\r\n\r\n{value}\r\n"


def base_rules(conf):
    """The base rules under test, as conf/waf-base.conf has them."""
    text = conf.read_text(encoding="utf-8").replace("\\\n", "")
    rules = {}
    for line in text.splitlines():
        number = re.search(r'"id:(\d+)', line)
        if line.startswith("SecRule ") and number:
            rules[int(number.group(1))] = line
    return [rules[i] for i in IDS]


def flag_rules():
    """For each variable and each phase: one id when it is "1", one when it is "0".
    @streq, since @eq takes an empty value for 0."""
    return [f'SecRule {name} "@streq {value}" "id:{phase}{number:02}{value},phase:{phase},pass,log"'
            for number, name in enumerate(FLAGS)
            for phase in (1, 2)
            for value in (0, 1)]


def cases(rules):
    out = []

    def case(name, lines, uri="/", body=None, ctype=FORM[1]):
        headers = [] if body is None else [("Content-Type", ctype)]
        method = "GET" if body is None else "POST"
        out.append((name, lines, method, uri, headers, body or "", [], []))

    clean = part("name=a") + END
    mismatch = part('name=a; filename="a.txt"; filename*=UTF-8\'\'a.php') + END
    case("base rules, clean request", rules, uri="/p?a=1", body=clean, ctype=MULTIPART)
    case("base rules, raw hash in the target", rules, uri="/a?b=1#c")
    case("base rules, encoded hash in the target", rules, uri="/a?b=1%23c")
    case("base rules, target of a query only", rules, uri="?a=1")
    case("base rules, target of a scheme only", rules, uri="http:")
    case("base rules, filename inside a quoted name", rules,
         body=part('name="a filename=x.php"') + END, ctype=MULTIPART)
    case("base rules, filename and filename* differ", rules, body=mismatch, ctype=MULTIPART)

    flags = flag_rules()
    case("flags, request without a body", flags)
    case("flags, bad escape in the query", flags, uri="/?a=%zz")
    case("flags, clean form", flags, body="a=1")
    case("flags, bad escape in a form", flags, body="a=%zz")
    case("flags, clean multipart", flags, body=clean, ctype=MULTIPART)
    case("flags, cut off multipart", flags, body=part("name=a"), ctype=MULTIPART)
    case("flags, data before and after the multipart body", flags,
         body="x\r\n" + clean + "y", ctype=MULTIPART)
    case("flags, quoted boundary", flags, body=clean,
         ctype=f'multipart/form-data; boundary="{BOUNDARY}"')
    case("flags, white space before the boundary", flags, body=clean,
         ctype=f"multipart/form-data; boundary= {BOUNDARY}")
    case("flags, no semicolon before the boundary", flags, body=clean,
         ctype=f"multipart/form-data boundary={BOUNDARY}")
    case("flags, form feed folds a part header", flags,
         body=part("name=a;\r\n\x0cfilename=b") + END, ctype=MULTIPART)
    case("flags, folded part header", flags,
         body=part("name=a;\r\n filename=b") + END, ctype=MULTIPART)
    case("flags, missing semicolon", flags,
         body=part('name="a" filename="b"') + END, ctype=MULTIPART)
    case("flags, quote inside a part name", flags,
         body=part('name=a"b') + END, ctype=MULTIPART)
    case("flags, part header without a colon", flags,
         body=part("name=a\r\nnocolon") + END, ctype=MULTIPART)
    case("flags, unknown content type", flags, body="a=1", ctype="application/octet-stream")
    return out


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: base_cases.py REFERENCE_TOOL BASE_CONF DIRECTORY")
    tool, directory = sys.argv[1], pathlib.Path(sys.argv[3])
    items = cases(base_rules(pathlib.Path(sys.argv[2])))
    lines = [("# libmodsecurity 3.0.19, base rules and body error variables. "
              "Format: ../transaction/FORMAT. Written by ci/reference/run.sh.")]
    for item in items:
        lines += reference(tool, *item)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "base.tv").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"{len(items)} base cases")


main()
