#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Print the transformations and operators a CRS checkout uses."""

import pathlib
import re
import sys

RULE = re.compile(r'\s*SecRule\s+(?:"[^"]*"|\S+)\s+"((?:[^"\\]|\\.)*)"')


def used(crs):
    files = sorted((crs / "rules").glob("*.conf")) + [crs / "crs-setup.conf.example"]
    found = set()
    for path in files:
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"(?m)^\s*#.*$", "", text).replace("\\\n", "")
        for line in text.splitlines():
            if not re.match(r"\s*Sec(Rule|Action|DefaultAction)\s", line):
                continue
            # Only actions count: not the operator, not quoted text such as msg.
            actions = re.sub(r"'(?:[^'\\]|\\.)*'", "", RULE.sub("", line, count=1))
            found.update(("t", name) for name in re.findall(r"\bt:(\w+)", actions))
            if re.match(r"\s*SecRule\s", line):
                rule = RULE.match(line)
                if not rule:
                    sys.exit(f"{path.name}: cannot read {line[:80]}")
                operator = re.match(r"\s*!?(?:@(\w+))?", rule.group(1)).group(1)
                found.add(("o", operator or "rx"))
    return found


if __name__ == "__main__":
    for kind, name in sorted(used(pathlib.Path(sys.argv[1]))):
        print(kind, name)
