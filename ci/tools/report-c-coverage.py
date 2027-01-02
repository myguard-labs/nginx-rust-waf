# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Merge gcov's JSON for the same shim built in two test configurations."""

import json
import sys

lines: dict[int, int] = {}
branches: dict[tuple[int, int], int] = {}
functions: dict[str, int] = {}
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as source:
        report = json.load(source)
    files = [item for item in report["files"] if item["file"] == "src/request.c"]
    if len(files) != 1:
        sys.exit(f"error: {path} does not contain exactly one C shim")
    if not any(line["count"] > 0 for line in files[0]["lines"]):
        sys.exit(f"error: {path} has no executed C shim lines")
    for line in files[0]["lines"]:
        number = line["line_number"]
        lines[number] = lines.get(number, 0) + line["count"]
        for index, branch in enumerate(line.get("branches", [])):
            key = (number, index)
            branches[key] = branches.get(key, 0) + branch["count"]
    for function in files[0]["functions"]:
        name = function["name"]
        functions[name] = functions.get(name, 0) + function["execution_count"]
if len(sys.argv) != 3 or not lines or not any(lines.values()):
    sys.exit("error: missing executed C shim profiles")
for label, counts in (
    ("Lines", lines),
    ("Functions", functions),
    ("Branches", branches),
):
    covered = sum(count > 0 for count in counts.values())
    print(f"{label}: {covered}/{len(counts)}")
print(
    "Uncovered lines: "
    + ", ".join(str(line) for line, count in sorted(lines.items()) if not count)
)
