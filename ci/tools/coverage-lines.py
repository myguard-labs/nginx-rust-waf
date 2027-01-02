# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Summarize repository-owned Rust lines, merging duplicate LCOV records."""

import collections
import pathlib
import posixpath
import sys

files: dict[str, dict[int, int]] = collections.defaultdict(dict)
current = None
for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    if line.startswith("SF:"):
        name = posixpath.normpath("/" + line[3:].lstrip("/"))
        current = next(
            (
                name[name.index(marker) + 1 :]
                for marker in ("/crates/engine/", "/crates/module/")
                if marker in name
            ),
            None,
        )
    elif current and line.startswith("DA:"):
        number_text, count_text, *_ = line[3:].split(",")
        number, count = int(number_text), int(count_text)
        files[current][number] = files[current].get(number, 0) + count
    elif line == "end_of_record":
        current = None
for crate in ("engine", "module"):
    selected = {
        name: counts
        for name, counts in files.items()
        if name.startswith(f"crates/{crate}/src/") and name.endswith(".rs")
    }
    if not selected:
        sys.exit(f"error: no {crate} production lines in coverage report")
    covered = sum(
        count > 0 for counts in selected.values() for count in counts.values()
    )
    total = sum(len(counts) for counts in selected.values())
    result = [f"{crate}: {covered}/{total} lines covered", "Uncovered lines:"]
    result += [
        f"{name}: {', '.join(str(n) for n, c in sorted(counts.items()) if not c)}"
        for name, counts in sorted(selected.items())
        if any(not c for c in counts.values())
    ]
    pathlib.Path(sys.argv[2], f"{crate}-missing-lines.txt").write_text(
        "\n".join(result) + "\n", encoding="utf-8"
    )
