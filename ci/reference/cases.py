#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Write the tool input for every name in used.txt: cases.py used.txt OUTDIR."""

import hashlib
import pathlib
import sys


def field(data):
    """One field: "-", or HEX and HEX*COUNT chunks joined by commas."""
    if isinstance(data, tuple):  # (unit, count) pieces of a long value
        return ",".join(f"{unit.hex()}*{count}" for unit, count in data if count) or "-"
    return data.hex() or "-"


def noise(seed, alphabet, count, longest):
    """Repeatable pseudo-random values built from the given pieces."""
    out = []
    for case in range(count):
        stream = hashlib.shake_256(f"{seed}/{case}".encode()).digest(longest + 1)
        length = 1 + stream[0] % longest
        out.append(b"".join(alphabet[byte % len(alphabet)] for byte in stream[1 : 1 + length]))
    return out


LENGTHS = [1, 2, 3, 4, 5, 63, 64, 65, 255, 256, 257, 1023, 1024, 1025,
           4095, 4096, 4097, 8192, 65535, 65536, 65537]

COMMON = [
    b"", b"\0", b"\0\0", b"a\0b", b"\0abc\0", b"\xa0", b"a\xa0b", b"\xa0a\xa0",
    b"\x85", b"\xc2\xa0", b"\x80", b"\xff", b"\xff\xfe", b"\xc3", b"\xc3\x28",
    b"\xc0\xaf", b"\xe2\x82", b"\xed\xa0\x80", b"\xf0\x9f\x98\x80", b"\xf4\x90\x80\x80",
    b"%", b"%%", b"%4", b"%41", b"%4g", b"%g1", b"%00", b"%u", b"%u0", b"%u00",
    b"%u004", b"%u0041", b"%uzzzz", b"+", b"a+b",
    b"\\", b"\\\\", b"\\x", b"\\x4", b"\\x41", b"\\xZZ", b"\\u", b"\\u0", b"\\u00",
    b"\\u004", b"\\u0041", b"\\0", b"\\1", b"\\12", b"\\123", b"\\8",
    b"&", b"&#", b"&#x", b"&#;", b"&#x;", b"&amp", b"&amp;", b"&lt",
    b"=", b"==", b"A", b"AA", b"AAA", b"AAAA", b"AAAAA", b"QUJD", b"QUJD!", b"QU=JD",
    b"QUJD=", b"QUJDRA==", b" QUJD ", b"QU JD", b"Q",
    b" ", b"  a  ", b"\t\n\v\f\r ", b"a\t \r\n b", b"a\n", b"\na",
    b"ABCxyz019", b"HeLLo WoRLD", b"'\"`^,;()[]{}<>|", b"/", b"//", b".", b"..",
    bytes(range(256)), bytes(range(255, -1, -1)),
]

LONG = [b"a", b"A", b" ", b"\0", b"\xff", b"%41", b"%u0041", b"\\x41", b"&lt;", b"../", b"/*", b"QUJD"]

SPECIFIC = {
    "urlDecode": [b"%48%65", b"%2541", b"%c0%af", b"a%00b", b"%zz%41", b"%4%41"],
    "urlDecodeUni": [b"%uff41", b"%uFF00", b"%uff5e", b"%uff5f", b"%u0100", b"%u00e9",
                     b"%U0041", b"%uff21%u0062+%2f", b"%u004g", b"%2541"],
    "htmlEntityDecode": [b"&lt;&gt;&quot;&amp;&nbsp;", b"&LT;&Gt", b"&#60;&#62", b"&#x3c;&#X3E",
                         b"&#0000060;", b"&#256;", b"&#4294967297;", b"&#xffffffffff;",
                         b"&apos;", b"&unknown;", b"&#x41g", b"&&lt;;"],
    "jsDecode": [b"\\uff41", b"\\uFF00", b"\\u0100", b"\\101\\x41\\u0041", b"\\n\\t\\r\\b\\f\\v",
                 b"\\'\\\"\\?\\a\\z", b"\\377\\400\\777", b"\\x4g", b"a\\\nb",
                 b"\\uff01\\uff5e\\uff5f"],
    "cssDecode": [b"\\41 b", b"\\000041b", b"\\0000041", b"\\ff41", b"\\41\r\n", b"a\\\nb",
                  b"\\g\\ ", b"\\100 ", b"\\00ff01", b"\\ff00 \\ff01 \\ff5e \\ff5f ",
                  b"\\0ff41 \\1ff41 ", b"\\00ff41 \\01ff41 "],
    "escapeSeqDecode": [b"\\a\\b\\f\\n\\r\\t\\v\\?\\'\\\"", b"\\101\\x41", b"\\777", b"\\400",
                        b"\\x4g", b"\\z"],
    "cmdLine": [b'c^md /c "dir"', b"ls ,;  /etc", b"ca\\t (x)", b"a /b (c", b"'w'h'o'", b"X\t\r\nY",
                b"  /  (  "],
    "compressWhitespace": [b"a \xa0 b", b"\t\t\t", b"a\x0b\x0c\x0db"],
    "removeWhitespace": [b"a \xa0 b", b"a\xc2\xa0b", b" \0 "],
    "removeCommentsChar": [b"a/*b*/c", b"a<!--b-->c", b"a--b#c", b"/**/", b"*/", b"<!-", b"-->"],
    "replaceComments": [b"a/*b*/c", b"a/*b", b"/**/", b"*/x", b"/*/", b"a/*x*//*y*/", b"/*\0*/"],
    "normalizePath": [b"/a/./b/../c", b"../../etc/passwd", b"a/..", b"a/../..", b"/..", b"./", b"a//b///",
                      b"a/.", b"/./", b".../", b"a\0/../b", b"a\\..\\b"],
    "normalizePathWin": [b"\\a\\.\\b\\..\\c", b"..\\..\\windows", b"a\\/b", b"C:\\x\\..\\..\\y", b"/a/./b"],
    "utf8toUnicode": [b"\xc3\xa9", b"\xc4\x80", b"\xe2\x82\xac", b"\xef\xbc\xa1", b"a\xc3\xa9b",
                      b"\xf0\x90\x80\x80", b"\xc1\x81", b"\xe0\x80\xaf", b"\xc3\xa9\0\xc3\xa9"],
    "base64Decode": [b"SGVsbG8=", b"SGVsbG8", b"SGV!sbG8=", b"====", b"A=A=", b"Zm9v\nYmFy",
                     b"-_8=", b"+/8=", b"AAAA\0AAAA"],
    "length": [b"abc", b"\0\0\0"],
    "lowercase": [b"ABC\xc0\xde@[`{"],
}

ATTACKS = [
    b"1' OR '1'='1", b"1 UNION SELECT user, password FROM users--", b"'; DROP TABLE x;--",
    b"1 AND SLEEP(5)", b"admin'#", b"1/**/or/**/1=1", b"\" or \"\"=\"", b"0x31 or 1", b"-1' and 1=1 /*",
    b"<script>alert(1)</script>", b"<img src=x onerror=alert(1)>", b"javascript:alert(1)",
    b"\"><svg/onload=1>", b"<a href=\"data:text/html,x\">", b"<iframe src=//x>", b"<style>@import",
    b"<!--<script>-->", b"' onmouseover='x",
]
CLEAN = [b"", b"hello world", b"O'Brien", b"2 > 1 and 1 < 2", b"select a chair", b"<b>bold</b>",
         b"a@example.org", b"\0", b"\xff\xfe", b"1' OR 1=1\0--", b"x\0<script>"]


def libinjection_inputs(name):
    pieces = [b"'", b'"', b" ", b"or", b"union", b"select", b"1", b"=", b"--", b"#", b"/*", b"*/", b"(",
              b")", b";", b"<", b">", b"/", b"script", b"onerror", b"a", b"`", b"\0", b"\xa0", b"\\"]
    values = ATTACKS + CLEAN + noise(name, pieces, 300, 12)
    values += [((b"a", n), (b"' or 1=1--", 1)) for n in (255, 4096, 65536)]
    values += [((b"a", n), (b"<script>", 1)) for n in (255, 4096, 65536)]
    values += [((b"<", n),) for n in (256, 4097)]
    return [(b"", b"", value) for value in values]


def against(arguments, inputs, data=b""):
    return [(arg, data, value) for arg in arguments for value in inputs]


def numbers(name):
    values = [b"", b"0", b"1", b"2", b"-1", b"+1", b"10", b"007", b" 5", b"5 ", b"5a", b"a5", b"1.9",
              b"0x10", b"2147483647", b"2147483648", b"-2147483648", b"-2147483649",
              b"99999999999999999999", b"\0", b"5\x006", b"\xa05"]
    arguments = [b"0", b"1", b"5", b"-1", b"100", b"", b"abc", b"2147483647"]
    return against(arguments, values)


def strings(name):
    arguments = [b"a", b"abc", b"ABC", b"GET HEAD POST OPTIONS", b" ", b"", b"\xc3\xa9", b"a b", b".*"]
    values = [b"", b"a", b"A", b"abc", b"xabc", b"abcx", b"xabcx", b"ab", b"GET", b"GE", b"HEAD POST",
              b"get", b" ", b"a\0b", b"abc\0", b"\0abc", b"abc\n", b"\xc3\xa9", b"\xa0", b"a b",
              b".*", ((b"a", 4096), (b"abc", 1)), ((b"abc", 1), (b"a", 4097))]
    return against(arguments, values)


def phrases(name):
    arguments = [b"abc", b"abc def GHI", b"a", b"  spaced   out  ", b"|41 42|", b"a|00|b", b"he she hers",
                 b"\xc3\xa9t\xc3\xa9"]
    values = [b"", b"abc", b"ABC", b"xxAbCxx", b"ab", b"def", b"ghi", b"AB", b"a\0b", b"ushers",
              b"spaced", b"|41", b"\xc3\xa9t\xc3\xa9", b"\xc3\x89T\xc3\x89", b"\0abc", b"abc\0",
              ((b"x", 65536), (b"abc", 1)), ((b"ab", 4097),)]
    return against(arguments, values)


def phrase_files(name):
    files = [b"abc\nDEF\n", b"# comment\n  # indented\n\nabc def\n", b"abc\r\nxyz", b"/etc/passwd\n.htaccess\n",
             b"a\n", b"he\nshe\nhis\nhers\n", b"na\xc3\xafve\n\xff\xfe\n", b"a#b\n#x\n spaced \n"]
    values = [b"", b"abc", b"xDeFx", b"abc def", b"# comment", b"xyz", b"abc\r", b"/ETC/PASSWD",
              b"cat /etc/passwd", b".htaccess", b"a", b"a#b", b" spaced ", b"spaced", b"ushers",
              b"na\xc3\xafve", b"x\xff\xfey", b"\0abc", ((b"q", 65536), (b"xyz", 1))]
    return [(b"words.data", data, value) for data in files for value in values]


def byte_ranges(name):
    arguments = [b"1-255", b"32-126", b"9,10,13,32-126,128-255", b"38,44-46,48-58,61,65-90,95,97-122",
                 b"0", b"0-255", b"65"]
    values = [b"", b"\0", b"a\0", b"A", b"AAAA", b"abc XYZ_09=&,-.:", b"\t\r\n", b"\x1f", b" ~", b"\x7f",
              b"\x80", b"\xa0", b"\xff", bytes(range(256)), ((b"A", 4096), (b"\0", 1))]
    return against(arguments, values)


def utf8(name):
    values = COMMON + [b"\xc2\x80", b"\xdf\xbf", b"\xe0\xa0\x80", b"\xef\xbf\xbf", b"\xc0\x80",
                       b"\xc1\xbf", b"\xe0\x9f\xbf", b"\xf0\x8f\xbf\xbf", b"\xed\xbf\xbf", b"\xee\x80\x80",
                       b"\xf8\x88\x80\x80\x80", b"ab\xe2", b"\xe2\x82\x28", b"a\xbfb"]
    values += [((b"a", n), (b"\xc3", 1)) for n in LENGTHS]
    values += [((b"\xc3\xa9", n),) for n in LENGTHS]
    return against([b""], values)


def url_encoding(name):
    values = COMMON + [b"a%20b%2", b"%2%20", b"%%41", b"%41%", b"ok=1&x=%ff", b"%uZZ"]
    values += [((b"a", n), (b"%4", 1)) for n in LENGTHS]
    return against([b""], values)


def addresses(name):
    arguments = [b"127.0.0.1", b"10.0.0.0/8,192.168.1.0/24", b"::1", b"2001:db8::/32", b"127.0.0.1,::1"]
    values = [b"", b"127.0.0.1", b"127.0.0.2", b"10.1.2.3", b"11.0.0.1", b"192.168.1.255", b"192.168.2.1",
              b"::1", b"0:0:0:0:0:0:0:1", b"2001:db8::1", b"2001:db9::1", b"::ffff:127.0.0.1", b"127.1",
              b"127.0.0.1 ", b"localhost", b"127.0.0.1\0x", b"999.1.1.1"]
    return against(arguments, values)


def regexes(name):
    everything = [b"", b"abc", b"abc\n", b"abc\n\n", b"\nabc", b"xabcx", b"ABC", b"a\nb", b"a\r\nb", b"a.b",
                  b"ab", b"a\0b", b"b", b"x\nb\ny", b"\xc3\xa9", b"\xe9", b"\xff\x80", b"A0", b"foo123bar",
                  b"key=value; k2=v2", b"aaaaab", b"select 1 from t", ((b"a", 4096), (b"b", 1)),
                  ((b"x", 65536), (b"abc", 1))]
    patterns = [rb"abc", rb"^abc$", rb"abc$", rb"\Aabc\z", rb"^b$", rb"a.b", rb"(?i)abc", rb"a\s+b",
                rb"\x41\x{30}", rb"\x{e9}", rb"\xe9$", rb"[\x80-\xff]+", rb"^\x{c3}\x{a9}$", rb"a\x00b",
                rb"\bfoo(\d+)(bar)?\b", rb"(a)|(b)", rb"(x)?(abc)", rb"(\w+)=(\w+)", rb"(a+)(b)",
                rb"((((((((((a))))))))))(a)", rb"^.*$", rb".", rb"\w", rb"\d", rb"[[:space:]]", rb"$",
                rb"(?:^|;)\s*k2=([^;]*)", rb"(?i)select.+from", rb"a*?b", rb"()", rb"z"]
    return against(patterns, everything) + against([b""], [b"", b"a"])


def everything_matches(name):
    return against([b""], [b"", b"a", b"\0", b"\xff", ((b"a", 4096),)])


OPERATORS = {
    "beginsWith": strings, "contains": strings, "endsWith": strings, "streq": strings,
    "within": strings, "eq": numbers, "ge": numbers, "gt": numbers, "lt": numbers,
    "pm": phrases, "pmFromFile": phrase_files, "rx": regexes, "ipMatch": addresses,
    "validateByteRange": byte_ranges, "validateUtf8Encoding": utf8,
    "validateUrlEncoding": url_encoding, "unconditionalMatch": everything_matches,
    "detectSQLi": libinjection_inputs, "detectXSS": libinjection_inputs,
}


def transformation_inputs(name):
    specific = SPECIFIC.get(name, [])
    pieces = [bytes([b]) for b in b" \t\n\0%+\\&#;xuU0145789aAfFgz/.*-<!>='\"^,(\x80\xa0\xc3\xa9\xe2\xff"]
    pieces += [b"%u", b"\\x", b"\\u", b"&#x", b"/*", b"*/", b"../", b"ff", b"lt", b"<!--", b"-->"]
    values = COMMON + specific + noise(name, pieces, 250, 24)
    for unit in LONG:
        values += [((unit, n // len(unit)), (unit[: n % len(unit)], 1 if n % len(unit) else 0))
                   for n in LENGTHS]
    return values


def main(used, out):
    for line in pathlib.Path(used).read_text(encoding="ascii").splitlines():
        kind, name = line.split()
        if kind == "t":
            lines = [f"t {name} {field(value)}" for value in transformation_inputs(name)]
        else:
            if name not in OPERATORS:
                sys.exit(f"no cases for operator {name}")
            lines = [f"o {name} {field(a)} {field(d)} {field(v)}" for a, d, v in OPERATORS[name](name)]
        path = pathlib.Path(out, "t" if kind == "t" else "op", f"{name}.in")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{case}\n" for case in dict.fromkeys(lines)), encoding="ascii")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
