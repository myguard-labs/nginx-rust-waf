# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Check that LCOV paths through tests/.. count as the same source file."""

import pathlib
import subprocess
import sys
import tempfile

helper = (
    pathlib.Path(sys.argv[1])
    if len(sys.argv) > 1
    else pathlib.Path(__file__).with_name("coverage-lines.py")
)
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    fixture = root / "coverage.lcov"
    fixture.write_text(
        "SF:crates/engine/src/lib.rs\nDA:1,1\nend_of_record\n"
        "SF:crates/module/src/disk.rs\nDA:10,1\nDA:11,0\nend_of_record\n"
        "SF:crates/module/tests/../src/disk.rs\nDA:10,0\nDA:11,1\nend_of_record\n",
        encoding="utf-8",
    )
    subprocess.run(
        [sys.executable, "-I", str(helper), str(fixture), str(root)], check=True
    )
    actual = (root / "module-missing-lines.txt").read_text(encoding="utf-8")
    if actual != "module: 2/2 lines covered\nUncovered lines:\n":
        sys.exit(f"error: source path records were not merged: {actual}")
print("LCOV source path merging: ok")
