# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Summarize repository-owned Rust lines, merging duplicate LCOV records."""

import argparse
import collections
import hashlib
import json
import pathlib
import posixpath
import subprocess
import sys


def owned_source(original, reported_root):
    normalized = posixpath.normpath(original)
    if normalized.startswith("/") and reported_root:
        root = posixpath.normpath(str(reported_root))
        if not normalized.startswith(root + "/"):
            return None
        normalized = normalized[len(root) + 1:]
    if reported_root and not normalized.startswith(("crates/engine/", "crates/module/")):
        return None
    normalized = posixpath.normpath("/" + normalized.lstrip("/"))
    return next((normalized[normalized.index(marker) + 1:] for marker in
                 ("/crates/engine/", "/crates/module/") if marker in normalized), None)


def parse_lcov(data, reported_root=None):
    files = collections.defaultdict(dict)
    current = None
    for line in data.decode("utf-8").splitlines():
        if line.startswith("SF:"):
            current = owned_source(line[3:], reported_root)
        elif current and line.startswith("DA:"):
            number_text, count_text, *_ = line[3:].split(",")
            number, count = int(number_text), int(count_text)
            if number <= 0 or count < 0:
                raise ValueError(f"invalid LCOV counter: {line}")
            files[current][number] = files[current].get(number, 0) + count
        elif line == "end_of_record":
            current = None
    return {name: counts for name, counts in sorted(files.items())
            if any(name.startswith(f"crates/{crate}/src/")
                   for crate in ("engine", "module")) and name.endswith(".rs")}


def source_inventory(data, reported_root):
    inventory = []
    for line in data.decode("utf-8").splitlines():
        if not line.startswith("SF:"):
            continue
        original = line[3:]
        selected = owned_source(original, reported_root)
        if not selected or not selected.endswith(".rs") or not any(
            selected.startswith(f"crates/{crate}/src/") for crate in ("engine", "module")
        ):
            selected = None
        inventory.append({"source": original, "selected": selected,
                          "reason": None if selected else "outside engine/module Rust src"})
    return inventory


def excluded_lines(source, helper):
    lines = source.read_bytes().decode("utf-8").replace("\r\n", "\n").split("\n")
    result = subprocess.run([helper, str(source)], check=True, text=True,
                            stdout=subprocess.PIPE)
    excluded = {}
    mixed = set()
    for row in result.stdout.splitlines():
        start_line, start_col, end_line, end_col, reason = row.split("\t")
        start_line, start_col, end_line, end_col = map(
            int, (start_line, start_col, end_line, end_col))
        if not 1 <= start_line <= end_line <= len(lines):
            raise ValueError(f"invalid syntax range in {source}: {row}")
        # This one anonymous assertion has been inspected: its local const fn
        # is invoked only while evaluating the anonymous constant. Other const
        # items can expose runtime functions or implementations and stay in scope.
        if reason == "const-item" and not (
            source.as_posix().endswith("/crates/engine/src/program/mod.rs")
            and "\n".join(lines[start_line - 1:end_line]) ==
            "const _: () = {\n    const fn shared<T: Send + Sync>() {}\n"
            "    shared::<Program>();\n};"
        ):
            continue
        for number in range(start_line, end_line + 1):
            # proc-macro2 span columns count characters. Drop a boundary line when
            # its outside portion contains whitespace, so adjacent code stays.
            before = lines[number - 1][:start_col] if number == start_line else ""
            after = lines[number - 1][end_col:] if number == end_line else ""
            if not before.strip() and not after.strip():
                excluded[number] = reason
            elif reason in ("cfg(test)", "test"):
                mixed.add(number)
    return excluded, mixed


def read_profiles(parser, specs, reported_root):
    profiles = {}
    inputs = {}
    for profile in specs:
        name, sep, path = profile.partition("=")
        if not sep or not name or not path or name in profiles:
            parser.error("profiles must have unique NAME=LCOV values")
        inputs[name] = pathlib.Path(path).read_bytes()
        profiles[name] = parse_lcov(inputs[name], reported_root)
    return profiles, inputs


def classify(files, source_root, helper, profiles):
    exclusions = {}
    mixed = {}
    unresolved_profile = {}
    if helper:
        # A detached test module's declaration can have no LLVM counters.
        # Inspect all owned source declarations before attributing any hits.
        scopes = {}
        for crate in ("engine", "module"):
            for source in sorted((source_root / "crates" / crate / "src").rglob("*.rs")):
                scopes[source.relative_to(source_root).as_posix()] = excluded_lines(source, helper)
        for name, counts in files.items():
            scope, ambiguous = scopes[name]
            exclusions[name] = {n: scope[n] for n in counts if n in scope}
            mixed[name] = sorted(n for n in counts if n in ambiguous and n not in scope)
            # Fault-feature builds can execute code that is absent from the
            # production configuration. A merged hit alone cannot qualify it.
            unresolved_profile[name] = sorted(
                n for n, count in counts.items()
                if count > 0 and n not in exclusions[name] and n not in mixed[name]
                and not any(profiles.get(profile, {}).get(name, {}).get(n, 0) > 0
                            for profile in ("unit", "normal")))
    return exclusions, mixed, unresolved_profile


def summary_lines(eligible, scopes, scoped):
    _, mixed, unresolved_profile = scopes
    result = ["Uncovered lines:"]
    for name, counts in sorted(eligible.items()):
        missing = [str(n) for n, c in sorted(counts.items())
                   if not c and n not in mixed.get(name, ())]
        if missing:
            result.append(f"{name}: {', '.join(missing)}")
    if scoped:
        result.append("Unresolved mixed-source lines (not credited):")
        result += [f"{name}: {', '.join(map(str, mixed[name]))}"
                   for name in sorted(eligible) if mixed.get(name)]
        result.append("Unresolved profile attribution (not credited):")
        result += [f"{name}: {', '.join(map(str, unresolved_profile[name]))}"
                   for name in sorted(eligible) if unresolved_profile.get(name)]
    return result


def write_summary(crate, files, scopes, output, scoped):
    exclusions, mixed, unresolved_profile = scopes
    selected = {name: counts for name, counts in files.items()
                if name.startswith(f"crates/{crate}/src/")}
    if not selected:
        sys.exit(f"error: no {crate} production lines in coverage report")
    eligible = {name: {n: c for n, c in counts.items()
                       if n not in exclusions.get(name, {})}
                for name, counts in selected.items()}
    covered = sum(c > 0 and n not in mixed.get(name, ())
                  and n not in unresolved_profile.get(name, ())
                  for name, counts in eligible.items() for n, c in counts.items())
    total = sum(len(counts) for counts in eligible.values())
    if not total:
        sys.exit(f"error: no eligible {crate} production lines")
    result = [f"{crate}: {covered}/{total} lines covered"]
    result += summary_lines(eligible, scopes, scoped)
    pathlib.Path(output, f"{crate}-missing-lines.txt").write_text(
        "\n".join(result) + "\n", encoding="utf-8")


def write_attribution(args, files, profiles, scopes, inputs):
    reported_root, combined_input, profile_inputs = inputs
    exclusions, mixed, unresolved_profile = scopes
    report = {"schema": 1, "raw_combined": files, "raw_profiles": profiles,
              "input_sha256": {
                  "combined": hashlib.sha256(combined_input).hexdigest(),
                  "profiles": {name: hashlib.sha256(data).hexdigest()
                               for name, data in profile_inputs.items()}},
              "profile_source_inventory": {
                  name: source_inventory(data, reported_root)
                  for name, data in profile_inputs.items()},
              "counter_sources": {
                  name: {n: sorted(profile for profile, counters in profiles.items()
                                   if counters.get(name, {}).get(n, 0) > 0)
                         for n in counts}
                  for name, counts in files.items()},
              "counter_sources_note": ("Named profiles with positive physical-line counters; "
                                       "not evidence of a particular expression or producer."),
              "excluded": exclusions, "unresolved_mixed": mixed,
              "unresolved_profile": unresolved_profile,
              "combined_source_inventory": source_inventory(combined_input, reported_root),
              "source_sha256": {
                  name: hashlib.sha256((args.source_root / name).read_bytes()).hexdigest()
                  for name in files},
              "scope": ("Whole lines in recognized cfg(test) and test syntax and the exact "
                        "anonymous Program assertion are excluded; ambiguous and "
                        "feature-only lines remain.")}
    pathlib.Path(args.output, "rust-line-attribution.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lcov")
    parser.add_argument("output")
    parser.add_argument("--source-root", type=pathlib.Path)
    parser.add_argument("--scope-helper")
    parser.add_argument("--reported-root", type=pathlib.Path,
                        help="source root recorded in LCOV (defaults to --source-root)")
    parser.add_argument("--profile", action="append", default=[], metavar="NAME=LCOV")
    args = parser.parse_args()
    if bool(args.source_root) != bool(args.scope_helper):
        parser.error("--source-root and --scope-helper must be supplied together")
    if args.source_root:
        args.source_root = args.source_root.resolve()
    reported_root = args.reported_root or args.source_root
    combined_input = pathlib.Path(args.lcov).read_bytes()
    files = parse_lcov(combined_input, reported_root)
    profiles, profile_inputs = read_profiles(parser, args.profile, reported_root)
    scopes = classify(files, args.source_root, args.scope_helper, profiles)
    for crate in ("engine", "module"):
        write_summary(crate, files, scopes, args.output, args.scope_helper)
    if args.scope_helper:
        write_attribution(args, files, profiles, scopes,
                          (reported_root, combined_input, profile_inputs))


if __name__ == "__main__":
    main()
