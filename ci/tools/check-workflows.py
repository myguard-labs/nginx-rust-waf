#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Two rules that the workflow linters do not have.

Every job runs on a GitHub runner: runs-on is literally ubuntu-latest, and a called
workflow is one of this repository, which is checked here too. The gate job of ci.yml
needs every other job and always runs.
"""

import pathlib
import sys

import yaml

RUNNER = "ubuntu-latest"
LOCAL = "./.github/workflows/"


def jobs_of(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    jobs = document.get("jobs") if isinstance(document, dict) else None
    if not isinstance(jobs, dict):
        return {}
    return {name: job if isinstance(job, dict) else {} for name, job in jobs.items()}


def runner_problems(path, jobs):
    if not jobs:
        yield f"{path}: no jobs"
    for name, job in jobs.items():
        if "uses" in job and not str(job["uses"]).startswith(LOCAL):
            yield f"{path}: job {name}: calls a workflow of another repository"
        if ("uses" not in job or "runs-on" in job) and job.get("runs-on") != RUNNER:
            yield f"{path}: job {name}: runs-on is not {RUNNER}"


def gate_problems(path, jobs):
    gate = jobs.get("gate")
    if gate is None:
        yield f"{path}: there is no gate job"
        return
    needs = gate.get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    others = [name for name in jobs if name != "gate"]
    if not others:
        yield f"{path}: gate has no job to need"
    for name in others:
        if name not in needs:
            yield f"{path}: gate does not need job {name}"
    if gate.get("if") not in ("always()", "${{ always() }}"):
        yield f"{path}: gate does not have if: always()"


def main():
    directory = pathlib.Path(".github/workflows")
    problems = []
    for path in sorted(directory.iterdir()):
        if path.suffix in (".yml", ".yaml"):
            problems += runner_problems(path, jobs_of(path))
    ci = directory / "ci.yml"
    problems += gate_problems(ci, jobs_of(ci))
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
