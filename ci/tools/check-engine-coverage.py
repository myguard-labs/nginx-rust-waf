# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Require an engine unit-test report before adding live module profiles."""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    report = json.load(source)
files = [item for data in report["data"] for item in data["files"]
         if "/crates/engine/src/" in item["filename"]]
if not any(item["summary"]["lines"]["covered"] for item in files):
    sys.exit("error: engine unit tests produced no executed coverage")
