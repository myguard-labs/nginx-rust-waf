# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Reject live profiles that did not execute the engine and handler."""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    report = json.load(source)
files = {item["filename"]: item for data in report["data"] for item in data["files"]}
for suffix in ("/crates/engine/src/transaction/eval.rs", "/crates/module/src/handler.rs"):
    matched = [item for name, item in files.items() if name.endswith(suffix)]
    if len(matched) != 1 or matched[0]["summary"]["lines"]["covered"] == 0:
        sys.exit(f"error: no executed live coverage for {suffix}")
