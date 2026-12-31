# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes spec-profiles/profiles.tv: the rules that libmodsecurity 3.0.19 reports for
request-side behaviour of the SecLang specification. The rules are our own. The format
is in crates/engine/tests/vectors/spec-profiles/FORMAT.

Usage: spec_profiles.py REFERENCE_TOOL DIRECTORY
"""
import os
import pathlib
import subprocess
import sys
import tempfile

BASE = ["SecRuleEngine On", "SecRequestBodyAccess On"]
FORM = "application/x-www-form-urlencoded"
MULTIPART = "multipart/form-data; boundary=b0"
CASES: list[tuple] = []


def case(name, rules, uri="/", headers=(), body=None, ctype=FORM):
    """One case: the rules and a request. A body gets a Content-Type of ctype, none
    when that is None."""
    method = "GET" if body is None else "POST"
    if body is not None and ctype is not None:
        headers = [("Content-Type", ctype), *headers]
    CASES.append((name, rules, method, uri, list(headers), body or ""))


def rule(number, target, operator, extra="", phase=2):
    actions = f"id:{number},phase:{phase},pass,log" + (f",{extra}" if extra else "")
    return f'SecRule {target} "{operator}" "{actions}"'


def rules(first, *specs, phase=2):
    """Rules numbered from first, one for each (target, operator)."""
    return [rule(first + i, t, o, phase=phase) for i, (t, o) in enumerate(specs)]


def part(name, content, filename=None):
    head = f'Content-Disposition: form-data; name="{name}"'
    if filename:
        head += f'; filename="{filename}"\r\nContent-Type: text/plain'
    return f"--b0\r\n{head}\r\n\r\n{content}\r\n"


def arguments():
    query = rules(100, ("ARGS_GET:k", "@streq two"), ("&ARGS_GET:k", "@eq 2"),
                  ("ARGS_GET_NAMES", "@streq z"), ("&ARGS_GET_NAMES", "@eq 3"),
                  ("ARGS_POST", "@unconditionalMatch"), ("&ARGS_GET", "@eq 0"))
    case("arguments of the query", query, uri="/?k=one&k=two&z=3")
    case("arguments of an empty query", query)
    both = rules(120, ("ARGS_POST:f", "@streq 77"), ("ARGS_GET:f", "@streq 77"),
                 ("&ARGS", "@eq 2"), ("ARGS_POST_NAMES", "@streq f"),
                 ("ARGS_NAMES", "@streq q"), ("ARGS_COMBINED_SIZE", "@eq 5"),
                 ("ARGS_GET_NAMES", "@streq f"), ("ARGS_POST_NAMES", "@streq q"))
    case("arguments of query and form together", both, uri="/?q=8", body="f=77")
    decoded = rules(140, ("&ARGS_POST:e", "@eq 1"), ("ARGS_POST:e", "@rx ^$"),
                    ("ARGS_POST:s", "@streq m n o"), ("ARGS_POST:bad", "@streq %qq"),
                    ("&ARGS_POST:alone", "@eq 1"), ("&ARGS_POST", "@eq 4"),
                    ("REQUEST_BODY_LENGTH", "@eq 29"),
                    ("&ARGS_POST", "@eq 6"))
    case("form decoding", decoded, body="e=&s=m+n%20o&bad=%qq&&alone&&")


def request_line():
    case("parts of the request line", rules(
        200, ("REQUEST_URI", "@streq /a/b/c.cgi?n=4"),
        ("REQUEST_URI_RAW", "@streq /a/b/c.cgi?n=4"),
        ("REQUEST_FILENAME", "@streq /a/b/c.cgi"), ("REQUEST_BASENAME", "@streq c.cgi"),
        ("QUERY_STRING", "@streq n=4"), ("REQUEST_METHOD", "@streq GET"),
        ("REQUEST_PROTOCOL", "@streq HTTP/1.1"),
        ("REQUEST_LINE", "@streq GET /a/b/c.cgi?n=4 HTTP/1.1")),
        uri="/a/b/c.cgi?n=4")
    escaped = rules(220, ("REQUEST_URI", "@streq /m n/kZ+l.cgi?v=Z+w&u=%41&t=%g1"),
                    ("REQUEST_FILENAME", "@streq /m n/kZ+l.cgi"),
                    ("REQUEST_BASENAME", "@streq kZ+l.cgi"),
                    ("REQUEST_URI_RAW",
                     "@streq /m%20n/k%5A+l.cgi?v=%5A+w&u=%2541&t=%g1"),
                    ("QUERY_STRING", "@streq v=%5A+w&u=%2541&t=%g1"),
                    ("ARGS_GET:v", "@streq Z w"))
    case("escapes in the request target", escaped,
         uri="/m%20n/k%5A+l.cgi?v=%5A+w&u=%2541&t=%g1")


def headers_and_cookies():
    specs = rules(300, ("REQUEST_HEADERS:x-mark", "@streq Value"),
                  ("REQUEST_HEADERS_NAMES", "@rx ^X-Mark$"),
                  ("REQUEST_HEADERS_NAMES", "@rx ^x-mark$"),
                  ("REQUEST_HEADERS", "@contains Val"), ("&REQUEST_HEADERS:X-MARK", "@eq 2"),
                  ("REQUEST_HEADERS:X-Absent", "!@streq x"), phase=1)
    case("headers by name", specs, headers=[("X-Mark", "Value"), ("x-mark", "other")])
    cookies = rules(320, ("REQUEST_COOKIES:s", "@streq 9"), ("&REQUEST_COOKIES:s", "@eq 2"),
                    ("REQUEST_COOKIES_NAMES", "@streq t"), ("&REQUEST_COOKIES", "@eq 3"),
                    phase=1)
    case("repeated cookie names", cookies, headers=[("Cookie", "s=7; t=8; s=9")])
    case("no cookie header", cookies)


def scalars():
    counted = [rule(400, "&REQUEST_URI", "@eq 1", phase=1),
               rule(401, "&REQUEST_METHOD", "@eq 1", phase=1),
               rule(402, "&ARGS_GET", "@eq 0", phase=1),
               *rules(403, ("&REQBODY_PROCESSOR", "@eq 1"), ("&REQUEST_BODY", "@eq 1"),
                      ("REQBODY_PROCESSOR", "!@streq JSON"),
                      ("&REQBODY_ERROR", "@eq 1"), ("&REQUEST_BODY_LENGTH", "@eq 1"))]
    case("counts of single values without a body", counted)
    case("counts of single values with a form", counted, body="w=1")
    case("address of the client", rules(
        420, ("REMOTE_ADDR", "@ipMatch 127.0.0.0/8"),
        ("REMOTE_ADDR", "@ipMatch 198.51.100.0/24"), ("UNIQUE_ID", "!@rx ^$"), phase=1))


def bodies():
    json = ('SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" '
            '"id:500,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"')
    errors = [json, rule(501, "REQBODY_ERROR", "@eq 1", "chain")
              + '\n    SecRule REQBODY_ERROR_MSG "!@rx ^$" "t:none"',
              rule(502, "REQBODY_ERROR_MSG", "@rx ^$")]
    case("error message of a broken JSON body", errors, body='{"k":',
         ctype="application/json")
    case("no error message of a good JSON body", errors, body='{"k":1}',
         ctype="application/json")
    raw = [json, *rules(510, ("REQUEST_BODY", "@streq g=1&h=2"),
                        ("REQUEST_BODY_LENGTH", "@eq 7"),
                        ("REQBODY_PROCESSOR", "@streq URLENCODED"),
                        ("REQBODY_PROCESSOR", "@streq JSON"),
                        ("&ARGS_POST", "@eq 0"), ("REQUEST_BODY", "@contains g"))]
    case("raw body of a form", raw, body="g=1&h=2")
    case("raw body of a JSON document", raw, body='{"g":1}', ctype="application/json")
    case("raw body of an unknown type", raw, body="g=1&h=2", ctype="text/plain")
    case("no body with a JSON content type", raw,
         headers=[("Content-Type", "application/json")])
    nested = [json, *rules(520, ("&ARGS_POST", "@ge 4"), ("ARGS_POST", "@streq deep"),
                           ("ARGS_NAMES", r"@rx (?:^|\.)c$"), ("&ARGS_GET", "@eq 0"),
                           ("ARGS_POST:json.a.b", "@streq 1"),
                           ("ARGS:json.list.array_1", "@streq 6"))]
    case("names of the values of a JSON body", nested,
         body='{"a":{"b":1,"c":"deep"},"list":[5,6]}', ctype="application/json")
    files = rules(540, ("ARGS_POST:note", "@streq hi"), ("&ARGS_POST", "@eq 1"),
                  ("&FILES", "@eq 2"), ("FILES:one", "@streq p.txt"),
                  ("&FILES_NAMES", "@eq 2"), ("FILES_NAMES", "@streq two"),
                  ("FILES_COMBINED_SIZE", "@eq 9"),
                  ("MULTIPART_PART_HEADERS:one", "@contains filename"),
                  ("REQBODY_PROCESSOR", "@streq MULTIPART"),
                  ("MULTIPART_STRICT_ERROR", "@eq 0"))
    case("two files and a field", files, ctype=MULTIPART,
         body=part("note", "hi") + part("one", "1234", "p.txt")
         + part("two", "56789", "q.txt") + "--b0--\r\n")
    xml = [('SecRule REQUEST_HEADERS:Content-Type "@contains xml" '
            '"id:560,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"'),
           *rules(561, ("XML://@*", "@streq w"), ("XML:/*", "@rx root:"),
                  ("XML:/*", "@contains tail"), ("REQBODY_ERROR", "@eq 0"),
                  ("REQBODY_ERROR", "@eq 1"))]
    dtd = '<?xml version="1.0"?><!DOCTYPE d [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
    case("external entity of an XML body is not read", xml, ctype="text/xml",
         body=dtd + '<d a="w">&e;tail</d>')
    case("external entity that an XML body does not use", xml, ctype="text/xml",
         body=dtd + '<d a="w">tail</d>')


def names_and_variables():
    capture = [rule(600, "ARGS_GET:p", r"@rx ^(\d+):(\d+)$", "capture,setvar:tx.left=%{TX.1}",
                    phase=1),
               *rules(601, ("TX:left", "@streq 31"), ("TX:0", "@streq 31:41"),
                      ("TX:2", "@streq 41"), ("TX:3", "@unconditionalMatch"), phase=1)]
    case("captures read by later rules", capture, uri="/?p=31:41")
    keys = [*rules(620, ("ARGS:Name", "@streq 1"), ("REQUEST_HEADERS:X-KEY", "@streq y"),
                   ("ARGS:/^NAME$/", "@streq 1"),
                   ("ARGS_NAMES:/^name$/", "@unconditionalMatch"), phase=1),
            'SecAction "id:630,phase:1,pass,nolog,setvar:tx.Total=5"',
            rule(631, "TX:TOTAL", "@eq 5", phase=1),
            rule(632, "TX:/^TOTAL$/", "@eq 5", phase=1),
            'SecAction "id:633,phase:1,pass,nolog,setvar:tx.total=+1"',
            rule(634, "TX:tOtAl", "@eq 6", phase=1),
            rule(635, "&TX:total", "@eq 1", phase=1)]
    case("names in lower case", keys, uri="/?name=1", headers=[("x-key", "y")])
    case("names in upper case", keys, uri="/?NAME=1")
    macro = [rule(650, "ARGS_GET:a", "@streq %{ARGS_GET.b}", phase=1),
             rule(651, "ARGS_GET:a", "@streq %{tx.never}", phase=1),
             rule(652, "ARGS_GET:e", "@streq %{tx.never}", phase=1),
             rule(653, "ARGS_GET:h", "@streq %{REQUEST_HEADERS.host}", phase=1)]
    case("macros in an argument", macro, uri="/?a=j&b=j&e=&h=site",
         headers=[("Host", "site")])


def order_and_exceptions():
    label = [rule(700, "ARGS_GET:a", "@streq 1", "skipAfter:701", phase=1),
             *rules(701, ("ARGS_GET:a", "@streq 1"), ("ARGS_GET:a", "@streq 1"), phase=1),
             rule(703, "ARGS_GET:a", "@streq 1")]
    case("a rule id is not a skipAfter label", label, uri="/?a=1")
    later = [rule(710, "ARGS_GET:a", "@streq 1", "skipAfter:LATER", phase=1),
             rule(711, "ARGS_GET:a", "@streq 1", phase=1),
             rule(712, "ARGS_GET:a", "@streq 1"),
             "SecMarker LATER",
             rule(713, "ARGS_GET:a", "@streq 1")]
    case("a marker among rules of a later phase", later, uri="/?a=1")
    one = ("ARGS_GET:a", "@streq 1")
    removed = [*rules(720, one, phase=1),
               rule(721, *one, "tag:'gone.now'", phase=1),
               rule(722, *one, "tag:'gonexnow'", phase=1),
               *rules(723, one, ("ARGS_GET:a|ARGS_GET:b", "@streq 1"), one, one, phase=1),
               "SecRuleRemoveById 720 725-729",
               "SecRuleRemoveByTag gone.now",
               'SecRuleUpdateTargetById 724 "!ARGS_GET:a"']
    case("rules removed and changed after they load", removed, uri="/?a=1")
    case("a changed target keeps the other one", removed, uri="/?b=1")


def reported(tool, conf_rules, request):
    with tempfile.TemporaryDirectory() as directory:
        conf = os.path.join(directory, "rules.conf")
        with open(conf, "w", encoding="ascii") as out:
            out.write("".join(r + "\n" for r in conf_rules))
        done = subprocess.run([tool, "request", conf], text=True, input=request + "\n",
                              capture_output=True, check=False)
    lines = done.stdout.splitlines()
    if done.returncode or len(lines) != 1 or not lines[0].startswith("ids="):
        sys.exit(f"{done.stdout}{done.stderr}{conf_rules}")
    ids = lines[0].split(" scores=", 1)[0].removeprefix("ids=")
    return [] if ids == "-" else ids.split(",")


def reference(tool, name, rule_lines, method, uri, headers, body):
    fields = [method, uri, "1.1", body]
    for pair in headers:
        fields += pair
    request = " ".join(f.encode("ascii").hex() or "-" for f in fields)
    lines = [line.strip() for text in rule_lines for line in text.split("\n")]
    out = [f"case {name}"] + [f"rule {line}" for line in lines]
    out.append(f"request {method} {uri} 1.1")
    out += [f"header {n} {v}" for n, v in headers]
    if "\r" in body:
        assert "\\" not in body and body.count("\r\n") == body.count("\n"), name
        out.append("body-crlf " + body.replace("\r\n", "\\r\\n"))
    elif body:
        out.append(f"body {body}")
    out.append(" ".join(["ids", *reported(tool, BASE + lines, request)]))
    return out


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: spec_profiles.py REFERENCE_TOOL DIRECTORY")
    tool, directory = sys.argv[1], pathlib.Path(sys.argv[2])
    for group in (arguments, request_line, headers_and_cookies, scalars, bodies,
                  names_and_variables, order_and_exceptions):
        group()
    names = [c[0] for c in CASES]
    assert len(set(names)) == len(names), "case names"
    lines = [("# libmodsecurity 3.0.19, request-side cases of the SecLang specification. "
              "Format: FORMAT. Written by ci/reference/run.sh.")]
    for item in CASES:
        lines += reference(tool, *item)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "profiles.tv").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"{len(CASES)} specification cases")


if __name__ == "__main__":
    main()
