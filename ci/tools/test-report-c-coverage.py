# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise the two independently generated gcov inputs."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPORT = Path(__file__).with_name("report-c-coverage.py")


class ReportTest(unittest.TestCase):
    def run_report(self, counts):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, count in enumerate(counts):
                path = Path(directory) / f"shim-{index}.json"
                path.write_text(json.dumps({"files": [{
                    "file": "src/request.c",
                    "lines": [{"line_number": n + 1, "count": count if n == index else 0,
                               "branches": [{"count": count if n == index else 0}]}
                              for n in range(2)],
                    "functions": [{"name": f"f{index}", "execution_count": count}],
                }]}), encoding="utf-8")
                paths.append(str(path))
            return subprocess.run([sys.executable, "-I", str(REPORT), *paths],
                                  capture_output=True, text=True, check=False)

    def test_complementary_profiles(self):
        result = self.run_report([1, 2])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Lines: 2/2\nFunctions: 2/2\nBranches: 2/2", result.stdout)

    def test_each_zero_profile_is_rejected(self):
        for counts, index in (([0, 1], 0), ([1, 0], 1)):
            with self.subTest(counts=counts):
                result = self.run_report(counts)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"shim-{index}.json has no executed C shim lines", result.stderr)

    def test_missing_profile_is_rejected(self):
        self.assertNotEqual(self.run_report([1]).returncode, 0)
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.json"
            valid = Path(directory) / "valid.json"
            valid.write_text(json.dumps({"files": [{"file": "src/request.c",
                "lines": [{"line_number": 1, "count": 1}], "functions": []}]}),
                encoding="utf-8")
            for paths in ((missing, valid), (valid, missing)):
                result = subprocess.run([sys.executable, "-I", str(REPORT),
                                         *(str(path) for path in paths)],
                                        capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
