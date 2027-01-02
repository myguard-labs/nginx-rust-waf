# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Summarize repository-owned Rust lines, merging duplicate LCOV records."""

import argparse
import collections
import ctypes
import errno
import hashlib
import json
import os
import pathlib
import posixpath
import subprocess
import sys
import tempfile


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


def excluded_lines(source, lines, helper, data):
    # The helper accepts a path. Give it the same captured bytes used for the
    # source lines and digest, even if the original path is replaced meanwhile.
    with tempfile.NamedTemporaryFile(suffix=".rs") as snapshot:
        snapshot.write(data)
        snapshot.flush()
        result = subprocess.run([helper, snapshot.name], capture_output=True, check=False)
    if result.returncode:
        raise ValueError(f"{source}: {result.stderr.decode('utf-8', errors='replace').strip()}")
    excluded = {}
    mixed = set()
    for row in result.stdout.decode("utf-8").splitlines():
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
            if not (number == start_line and lines[number - 1][:start_col].strip()
                    or number == end_line and lines[number - 1][end_col:].strip()):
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


def read_source_scopes(root, helper, files):
    # A detached test module's declaration can have no LLVM counters.
    # Inspect all owned source declarations before attributing any hits.
    scopes = {}
    line_counts = {}
    source_digests = {}
    for crate in ("engine", "module"):
        for source in sorted((root / "crates" / crate / "src").rglob("*.rs")):
            name = source.relative_to(root).as_posix()
            data = source.read_bytes()
            lines = data.decode("utf-8").replace("\r\n", "\n").split("\n")
            line_counts[name] = len(lines) - (not data or data.endswith(b"\n"))
            scopes[name] = excluded_lines(source, lines, helper, data)
            if name in files:
                source_digests[name] = hashlib.sha256(data).hexdigest()
    return scopes, source_digests, line_counts


def validate_counter_lines(inputs, line_counts):
    for label, sources in inputs:
        for name, counts in sources.items():
            if name not in line_counts:
                raise ValueError(f"{label}: no owned source for {name}")
            if (last := max(counts)) > line_counts[name]:
                raise ValueError(f"{label}: LCOV line {last} exceeds {line_counts[name]} "
                                 f"physical lines in {name}")


def classify(files, scopes, profiles):
    exclusions = {}
    mixed = {}
    unresolved_profile = {}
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
    reported_root, combined_input, profile_inputs, source_digests = inputs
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
              "source_sha256": source_digests,
              "scope": ("Whole lines in recognized cfg(test) and test syntax and the exact "
                        "anonymous Program assertion are excluded; ambiguous and "
                        "feature-only lines remain.")}
    pathlib.Path(args.output, "rust-line-attribution.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def publish_report(staging, destination):
    # A first run can rename directly. On Linux an exchange replaces a
    # nonempty report atomically, leaving the old bundle in staging for cleanup.
    try:
        os.replace(staging, destination)
        return
    except OSError as error:
        if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
            raise

    at_fdcwd, rename_exchange = -100, 2
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(at_fdcwd, os.fsencode(staging), at_fdcwd, os.fsencode(destination),
                      rename_exchange) != 0:
        raise OSError(ctypes.get_errno(), "could not exchange coverage reports", destination)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lcov")
    parser.add_argument("output")
    parser.add_argument("--source-root", type=pathlib.Path)
    parser.add_argument("--scope-helper")
    parser.add_argument("--publish-to", type=pathlib.Path,
                        help="publish the completed output bundle on the same filesystem")
    parser.add_argument("--reported-root", type=pathlib.Path,
                        help="source root recorded in LCOV (defaults to --source-root)")
    parser.add_argument("--profile", action="append", default=[], metavar="NAME=LCOV")
    args = parser.parse_args()
    if bool(args.source_root) != bool(args.scope_helper):
        parser.error("--source-root and --scope-helper must be supplied together")
    if args.publish_to and not args.scope_helper:
        parser.error("--publish-to requires scoped attribution")
    if args.source_root:
        args.source_root = args.source_root.resolve()
    reported_root = args.reported_root or args.source_root
    combined_input = pathlib.Path(args.lcov).read_bytes()
    files = parse_lcov(combined_input, reported_root)
    profiles, profile_inputs = read_profiles(parser, args.profile, reported_root)
    scopes = ({}, {}, {})
    if args.scope_helper:
        source_scopes, source_digests, line_counts = read_source_scopes(
            args.source_root, args.scope_helper, files)
        validate_counter_lines([("combined", files), *profiles.items()], line_counts)
        scopes = classify(files, source_scopes, profiles)
    for crate in ("engine", "module"):
        write_summary(crate, files, scopes, args.output, args.scope_helper)
    if args.scope_helper:
        write_attribution(args, files, profiles, scopes,
                          (reported_root, combined_input, profile_inputs, source_digests))
    if args.publish_to:
        publish_report(args.output, args.publish_to)


if __name__ == "__main__":
    main()
