# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes body-crs/crs.tv: what libmodsecurity 3.0.19 reports for requests of
every body type with its recommended base rules and the pinned CRS. The engine
test loads conf/waf-base.conf in their place. The format is in
crates/engine/tests/vectors/body-crs/FORMAT.

Usage: body_crs.py REFERENCE_TOOL CRS_DIRECTORY RECOMMENDED_CONF DIRECTORY
"""
import pathlib
import re
import subprocess
import sys
import tempfile

LEVELS = (1, 2, 3, 4)
SCORES = ["blocking_inbound_anomaly_score", "detection_inbound_anomaly_score"]
BASE_IDS = [200000, 200001, 200007, 200002, 200003, 200004, 200016, 200005, 200009, 200017]
# The rules of phases 1 and 2 that the engine's loader does not support
# (crates/engine/tests/seclang_crs.rs). All rules of phases 3 to 5 are added.
UNSUPPORTED = {901320, 901340, 905100, 905110, 920480}
# The settings of the recommended configuration that the engine has built in.
SETTINGS = ["SecRuleEngine DetectionOnly", "SecRequestBodyAccess On",
            "SecRequestBodyNoFilesLimit 131072", "SecRequestBodyJsonDepthLimit 512",
            "SecArgumentsLimit 1000"]

HEADERS = [("Host", "example.com"),
           ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"),
           ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")]
BOUNDARY = "XyZzy7d1a"
TYPES = {"form": "application/x-www-form-urlencoded", "json": "application/json",
         "multipart": f"multipart/form-data; boundary={BOUNDARY}", "xml": "application/xml"}
END = f"--{BOUNDARY}--\r\n"
ATTACKS = {"sqli": "admin' UNION SELECT password FROM users-- ",
           "xss": "<script>alert(document.cookie)</script>",
           "lfi": "../../../../etc/passwd"}
FAMILY = {"sqli": "942", "xss": "941", "lfi": "930"}
CASES: list[tuple] = []


def part(value, name="a"):
    return f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'


def document(kind, value):
    """A body of this type with one value."""
    if kind == "form":
        quoted = "".join(c if c.isalnum() else f"%{ord(c):02X}" for c in value)
        return f"note={quoted}"
    if kind == "json":
        quoted = value.replace('"', '\\"')
        return f'{{"note":"{quoted}"}}'
    if kind == "multipart":
        return part(value, "note") + END
    text = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f"<order><note>{text}</note></order>"


def case(name, kind, content, body, expect="", uri="/api/orders", headers=()):
    """One POST. `body` is a text or a list of texts and (count, text) pairs."""
    pieces = [body] if isinstance(body, str) else body
    size = sum(len(p) if isinstance(p, str) else p[0] * len(p[1]) for p in pieces)
    all_headers = list(HEADERS) + list(headers)
    all_headers += [("Content-Type", content), ("Content-Length", str(size))]
    CASES.append((name, kind, uri, all_headers, pieces, expect))


for t, content in TYPES.items():
    case(f"ordinary {t}", "ordinary", content, document(t, "Please deliver on Tuesday."))
for attack, value in ATTACKS.items():
    for t, content in TYPES.items():
        case(f"{attack} in a {t} body", "attack", content, document(t, value), FAMILY[attack])
case("xss in an xml attribute", "attack", TYPES["xml"],
     '<a b="&lt;script&gt;alert(1)&lt;/script&gt;"/>', "941")
case("sqli in a soap body", "attack", "application/soap+xml",
     document("xml", ATTACKS["sqli"]), "942")
case("sqli in a text/xml body", "attack", "text/xml", document("xml", ATTACKS["sqli"]), "942")
case("json type with a charset and capitals", "attack", "Application/JSON; charset=utf-8",
     document("json", ATTACKS["sqli"]), "942")

case("malformed form", "error", TYPES["form"], "note=%zz&b=1", "920240")
case("cut off form", "error", TYPES["form"], "note=abc%C3%A9&b=%4", "920240")
case("malformed json", "error", TYPES["json"], '{"note":}', "200002")
case("cut off json", "error", TYPES["json"], '{"note":"deliv', "200002")
case("malformed xml", "error", TYPES["xml"], "<order><note>x</order>", "200002")
case("cut off xml", "error", TYPES["xml"], "<order><note>deliv", "200002")
case("malformed multipart", "error", TYPES["multipart"],
     f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=a\"b\r\n\r\n1\r\n" + END, "200002")
case("cut off multipart", "error", TYPES["multipart"], part("deliv")[:-2], "200002")
case("multipart with data after the end", "error", TYPES["multipart"],
     part("1") + END + "more", "200003")
case("multipart with a line like a boundary first", "error", TYPES["multipart"],
     "--other\r\n" + part("1") + END, "200004")

case("gzip body", "encoded", TYPES["form"], "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00",
     "920450", headers=[("Content-Encoding", "gzip")])

# 500 arguments in the query, the rest of the limit of 1000 in the body.
for total in (999, 1000, 1001):
    in_body = total - 500
    query = "/api/orders?" + "&".join(["q=1"] * 500)
    case(f"{total} arguments, form", "limit", TYPES["form"], ["a=1", (in_body - 1, "&a=1")],
         uri=query)
    case(f"{total} arguments, json", "limit", TYPES["json"],
         ['{"a":[1', (in_body - 1, ",1"), "]}"], uri=query)
    case(f"{total} arguments, multipart", "limit", TYPES["multipart"],
         [(in_body, part("1")), END], uri=query)
    # XML gives no argument, so the query alone is at the limit.
    case(f"{total} arguments, xml", "limit", TYPES["xml"], document("xml", "x"),
         uri="/api/orders?" + "&".join(["q=1"] * total))


def left_out(crs):
    """The ids that only 3.0.19 can report."""
    ids = set(UNSUPPORTED)
    for path in sorted((crs / "rules").glob("*.conf")):
        text = path.read_text(encoding="utf-8").replace("\\\n", " ")
        for line in text.splitlines():
            if line.lstrip().startswith(("SecRule ", "SecAction ")):
                number = re.search(r"\bid:(\d+)", line)
                if number and re.search(r"\bphase:[345]\b", line):
                    ids.add(int(number.group(1)))
    return ids


def base_rules(recommended):
    """The base rules as libmodsecurity ships them, taken from its own file."""
    text = recommended.read_text(encoding="utf-8").replace("\\\n", "")
    rules = {}
    for line in text.splitlines():
        number = re.search(r"\bid:'?(\d+)", line)
        if line.startswith("SecRule ") and number:
            rules[int(number.group(1))] = line
    return [rules[i] for i in BASE_IDS]


def request_line(item):
    _, _, uri, headers, pieces, _ = item
    body = "".join(p if isinstance(p, str) else p[1] * p[0] for p in pieces)
    fields = ["POST", uri, "1.1", body]
    for pair in headers:
        fields += pair
    return " ".join(f.encode("latin-1").hex() or "-" for f in fields)


def run(tool, crs, base, level):
    """One result per case: (ids, {variable: value}). The rules are loaded once."""
    rules = SETTINGS + base + [
        f"Include {crs}/crs-setup.conf.example",
        f'SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level={level}"',
        f"Include {crs}/rules/*.conf"]
    with tempfile.TemporaryDirectory() as directory:
        conf = pathlib.Path(directory, "rules.conf")
        conf.write_text("\n".join(rules) + "\n", encoding="utf-8")
        done = subprocess.run([tool, "request", conf], text=True, capture_output=True,
                              input="".join(request_line(c) + "\n" for c in CASES),
                              check=False)
    lines = done.stdout.splitlines()
    if done.returncode or len(lines) != len(CASES):
        sys.exit(f"level {level}: exit {done.returncode}\n{done.stdout}{done.stderr}")
    results = []
    for line in lines:
        ids, scores = line.split(" scores=", 1)
        ids = [] if ids == "ids=-" else sorted(int(i) for i in ids[4:].split(","))
        values = {} if scores == "-" else dict(p.split(":", 1) for p in scores.split(","))
        results.append((ids, values))
    return results


def escape(text):
    simple = {"\\": "\\\\", "\r": "\\r", "\n": "\\n"}
    return "".join(simple.get(c) or (c if " " <= c <= "~" else f"\\x{ord(c):02x}") for c in text)


def main():
    if len(sys.argv) != 5:
        sys.exit("usage: body_crs.py REFERENCE_TOOL CRS_DIRECTORY RECOMMENDED_CONF DIRECTORY")
    tool = sys.argv[1]
    crs = pathlib.Path(sys.argv[2]).resolve()
    base = base_rules(pathlib.Path(sys.argv[3]))
    directory = pathlib.Path(sys.argv[4])
    names = [c[0] for c in CASES]
    assert len(set(names)) == len(names), "case names"
    skipped = left_out(crs)
    results = {level: run(tool, crs, base, level) for level in LEVELS}
    lines = [("# libmodsecurity 3.0.19 with its base rules and the pinned CRS. Format: FORMAT. "
              "Written by ci/reference/run.sh.")]
    for number, (name, kind, uri, headers, pieces, expect) in enumerate(CASES):
        lines += [f"case {name}", f"kind {kind}", f"request POST {uri} 1.1"]
        lines += [f"header {n} {v}" for n, v in headers]
        for piece in pieces:
            if isinstance(piece, str):
                lines.append(f"body {escape(piece)}")
            else:
                lines.append(f"repeat {piece[0]} {escape(piece[1])}")
        if expect:
            lines.append(f"expect {expect}")
        for level in LEVELS[:1] if kind == "limit" else LEVELS:
            ids, values = results[level][number]
            # A case that does not show what it is named after is a mistake in it.
            if level == 1 and kind == "ordinary" and ids:
                sys.exit(f"{name}: ordinary, but level 1 reports {ids}")
            # CRS has its URL encoding check at paranoia level 2.
            at = 2 if expect == "920240" else 1
            if level == at and not any(str(i).startswith(expect) for i in ids) and expect:
                sys.exit(f"{name}: expected {expect}, level {at} reports {ids}")
            lines.append(f"level {level}")
            lines.append(" ".join(["ids"] + [str(i) for i in ids if i not in skipped]))
            only = [str(i) for i in ids if i in skipped]
            if only:
                lines.append(" ".join(["skipped"] + only))
            lines += [f"is {v} [{values[v]}]" if v in values else f"no {v}" for v in SCORES]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "crs.tv").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"{len(CASES)} CRS body cases")


main()
