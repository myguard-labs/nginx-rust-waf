#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Run the unit cases of a seclang-spec checkout through the tool: seclang.py TOOL CHECKOUT.

The cases are read at run time and never copied: their origin is not clear.
"""

import json
import pathlib
import subprocess
import sys


def field(text):
    # The cases hold bytes as code points below 256.
    try:
        data = text.encode("latin-1")
    except UnicodeEncodeError:
        data = text.encode("utf-8")
    return data.hex() or "-"


def decode(value):
    out = b""
    for chunk in value.split(",") if value != "-" else []:
        unit, _, count = chunk.partition("*")
        out += bytes.fromhex(unit) * int(count or 1)
    return out


def main(tool, checkout):
    used = {tuple(line.split()) for line in
            pathlib.Path(__file__).with_name("used.txt").read_text(encoding="ascii").splitlines()}
    cases = []
    for folder, kind in (("transformations", "t"), ("operators", "o")):
        for path in sorted(pathlib.Path(checkout, "tests/unit", folder).glob("*.json")):
            for case in json.loads(path.read_text(encoding="utf-8")):
                name = case["name"]
                if (kind, name) not in used or name == "pmFromFile":
                    continue
                if kind == "t":
                    line = f"t {name} {field(case['input'])}"
                    want = decode(field(case["output"]))
                else:
                    line = f"o {name} {field(case.get('param', ''))} - {field(case['input'])}"
                    want = case["ret"]
                cases.append((path.name, line, want))
    if not cases:
        sys.exit("no seclang-spec cases found")
    result = subprocess.run([tool, "case"], input="".join(f"{c[1]}\n" for c in cases),
                            capture_output=True, text=True, check=False)
    lines = result.stdout.splitlines()
    # Status 1 means that a case gave an error, which is counted below; anything else is a crash.
    if result.returncode not in (0, 1) or len(lines) != len(cases):
        sys.exit(f"tool stopped with status {result.returncode} after {len(lines)} of {len(cases)} cases: {result.stderr}")
    differences = []
    for (name, line, want), got in zip(cases, lines):
        words = got.split()
        if words[0] == "error":
            differences.append(f"{name}: {line}: {got}")
        elif line.startswith("t "):
            if decode(words[1]) != want:
                differences.append(f"{name}: {line}: got {words[1]}, spec {want.hex()}")
        elif int(words[3]) != want:
            differences.append(f"{name}: {line}: got {words[3]}, spec {want}")
    print("\n".join(differences))
    print(f"seclang-spec: {len(cases)} cases, {len(differences)} differ from libmodsecurity")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
