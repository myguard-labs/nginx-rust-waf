#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compares what an engine and libmodsecurity refuse with the CRS in blocking mode.

Every request-side regression case, and the ordinary requests of the transaction-crs
vectors, run under each of PROFILES with "SecRuleEngine On". The answers of the two engines
must be equal, except for the "differ" lines of the expectation, and how often the
reference gives each answer must equal its "counts" lines. See README.md.
"""

import argparse
import concurrent.futures
import re
import shlex
import sys
import tempfile
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run

THRESHOLD = "tx.inbound_anomaly_score_threshold"
EXCLUSION = 'SecRuleRemoveByTag "attack-sqli"'
# PHASE:STATUS:RULE:URL of the rule that refuses, "-" for none. URL is "!", "-" or empty,
# or hex pieces between commas, each with an optional *COUNT.
PIECE = r"(?:[0-9a-f]{2})+(?:\*[1-9][0-9]*)?"
DECISION = re.compile(rf"-|[12]:[0-9]+:[0-9]+:(?:!|-|(?:{PIECE}(?:,{PIECE})*)?)")

# name: (paranoia level, other TX variables, lines after the CRS rules)
PROFILES = {
    "pl1": (1, {}, []),
    "pl1-early": (1, {"tx.early_blocking": 1}, []),
    "pl1-threshold10": (1, {THRESHOLD: 10}, []),
    "pl1-early-threshold10": (1, {"tx.early_blocking": 1, THRESHOLD: 10}, []),
    "pl1-exclusion": (1, {}, [EXCLUSION]),
    "pl4": (4, {}, []),
    "pl4-early": (4, {"tx.early_blocking": 1}, []),
    "pl4-threshold20": (4, {THRESHOLD: 20}, []),
    "pl4-exclusion": (4, {}, [EXCLUSION]),
}


# Hex characters of one unpacked redirect address, far above what a request can put in one.
REDIRECT_MAX = 1 << 21


def once(text, old, new):
    if text.count(old) != 1:
        raise run.Broken(f"rules file: {old!r} is there {text.count(old)} times, not once")
    return text.replace(old, new)


def blocking_rules(crs, directory, unicode_map, profile):
    """The rules file of the regression run, with blocking on and the profile set."""
    level, variables, after = PROFILES[profile]
    path = run.write_rules(crs, directory, unicode_map)
    text = path.read_text()
    text = once(text, "SecRuleEngine DetectionOnly\n", "SecRuleEngine On\n")
    text = once(text, "    ctl:ruleEngine=DetectionOnly,\\\n", "")
    setvar = ",".join(f"setvar:{name}={value}" for name, value in
                      {"tx.blocking_paranoia_level": level, **variables}.items())
    rules = f"Include {Path(directory) / 'crs'}/rules/*.conf\n"
    action = f'SecAction "id:900999,phase:1,nolog,pass,{setvar}"\n'
    text = once(text, rules, action + rules + "".join(line + "\n" for line in after))
    path.write_text(text)
    return path


def regression_requests(cases):
    """{id: line} of every request-side stage, {id: reason} of those nginx never passes on."""
    lines, skipped = {}, {}
    for case, side, stages in cases:
        if side != "REQUEST":
            continue
        for number, (spec, _) in enumerate(stages, 1):
            name = case if len(stages) == 1 else f"{case}.{number}"
            try:
                lines[name] = run.request_line(spec)
            except run.Skip as skip:
                skipped[name] = str(skip)
    return lines, skipped


def ordinary_requests(path):
    """{id: line} of the "kind ordinary" cases of a transaction-crs vector file."""
    lines, fields, headers, body, number = {}, None, [], "", 0
    for line in [*path.read_text(encoding="ascii").splitlines(), "case end"]:
        kind, _, rest = line.partition(" ")
        if kind == "case":
            if fields:
                number += 1
                parts = [fields[0], fields[1], fields[2], body, *headers]
                lines[f"ordinary-{number}"] = (" ".join(
                    p.encode("ascii").hex() or "-" for p in parts) + "\n").encode()
            fields, headers, body = None, [], ""
        elif kind == "kind":
            ordinary = rest == "ordinary"
        elif kind == "request" and ordinary:
            method, uri, version = rest.split(" ")
            fields = (method, uri, version)
        elif kind == "header":
            name, _, value = rest.partition(" ")
            headers += [name, value]
        elif kind == "body":
            body = rest.encode("ascii").decode("unicode_escape")
    if not lines:
        raise run.Broken(f"{path}: no ordinary request")
    return lines


def plain(decision):
    """The decision with its redirect address as plain hex: the reference writes a
    repetition once, as HEX*COUNT between commas, and an empty address as "-". None when
    the address is longer than REDIRECT_MAX."""
    fields = decision.split(":", 3)
    if len(fields) == 4 and fields[3] != "!":
        parts = (part.partition("*") for part in fields[3].split(",") if part != "-")
        pieces = [(text, int(count or 1)) for text, _, count in parts]
        if sum(len(text) * count for text, count in pieces) > REDIRECT_MAX:
            return None
        fields[3] = "".join(text * count for text, count in pieces)
    return ":".join(fields)


def ask_all(command, lines, timeout):
    """{id: decision} of one engine process."""
    engine = run.Engine(command, timeout, timeout)
    decisions = {}
    try:
        for name, line in lines.items():
            answer = engine.ask(line)
            words = dict(w.split("=", 1) for w in answer.split() if "=" in w)
            decision = words.get("decision", "")
            unpacked = plain(decision) if DECISION.fullmatch(decision) else None
            if unpacked is None:
                raise RuntimeError(f"{name}: engine answered {answer[:200]!r}")
            decisions[name] = unpacked
        engine.finish()
    finally:
        engine.stop()
        engine.errors.close()
    return decisions


def count_line(profile, decisions):
    # A case's answer without the redirect address, which may hold request bytes.
    counts = Counter(":".join(d.split(":")[:3]) for d in decisions.values())
    return f"counts {profile} " + " ".join(f"{k}={counts[k]}" for k in sorted(counts))


def results_of(skipped, ours, reference):
    """The lines that a run gives: skips, counts of the reference, differences."""
    lines = [f"skip {name} {skipped[name]}" for name in sorted(skipped)]
    for profile, theirs in reference.items():
        lines.append(count_line(profile, theirs))
        lines += [f"ordinary {profile} {name} {theirs[name]}" for name in sorted(theirs)
                  if name.startswith("ordinary-") and theirs[name] != "-"]
        lines += [f"differ {profile} {name} ours={ours[profile][name]} reference={theirs[name]}"
                  for name in sorted(theirs) if ours[profile][name] != theirs[name]]
    return lines


def refused_ordinary(ours, reference):
    """Ordinary requests refused at paranoia level 1. Above it the CRS itself refuses some,
    which the "ordinary" lines of the expectation name."""
    return [f"{profile}: {name} is refused: ours={ours[profile][name]} "
            f"reference={theirs[name]}"
            for profile, theirs in reference.items() for name in sorted(theirs)
            if PROFILES[profile][0] == 1 and name.startswith("ordinary-")
            and (ours[profile][name], theirs[name]) != ("-", "-")]


def read_expected(path):
    """{line without its note: note}"""
    expected = {}
    for line in path.read_text().splitlines():
        if line and not line.startswith("#"):
            line, _, note = line.partition("  # ")
            expected[line] = note
    return expected


def compare(expected, lines):
    return ([f"not expected: {line}" for line in lines if line not in expected]
            + [f"expected, not seen: {line}" for line in expected if line not in set(lines)])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crs", required=True, type=Path)
    parser.add_argument("--engine", required=True, help="command; RULES is appended")
    parser.add_argument("--reference", required=True, help="command; RULES is appended")
    parser.add_argument("--ordinary", required=True, type=Path, help="crs.tv of transaction-crs")
    parser.add_argument("--expected", required=True, type=Path)
    parser.add_argument("--unicode-map", type=Path)
    parser.add_argument("--update", action="store_true", help="write the expectation")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=120, help="seconds per request")
    args = parser.parse_args(argv)
    try:
        _, cases = run.load_cases(args.crs.resolve())
        requests, skipped = regression_requests(cases)
        requests.update(ordinary_requests(args.ordinary))
        engines = {"ours": args.engine, "reference": args.reference}
        with tempfile.TemporaryDirectory() as work, \
                concurrent.futures.ThreadPoolExecutor(max(1, args.jobs)) as pool:
            pending = {}
            for profile in PROFILES:
                directory = Path(work) / profile
                directory.mkdir()
                rules = str(blocking_rules(args.crs.resolve(), directory, args.unicode_map,
                                           profile))
                for who, command in engines.items():
                    pending[who, profile] = pool.submit(
                        ask_all, [*shlex.split(command), rules], requests, args.timeout)
            done = {key: future.result() for key, future in pending.items()}
        ours = {profile: done["ours", profile] for profile in PROFILES}
        reference = {profile: done["reference", profile] for profile in PROFILES}
        lines = results_of(skipped, ours, reference)
        print(f"decisions: {len(requests)} requests, {len(skipped)} skipped, "
              f"{len(PROFILES)} profiles")
        for line in lines:
            if line.startswith("counts "):
                print(f"decisions: {line}")
        # Never a result to expect.
        refused = refused_ordinary(ours, reference)
        if refused:
            print("\n".join(refused[:20]), file=sys.stderr)
            print(f"error: {len(refused)} ordinary requests refused", file=sys.stderr)
            return 1
        if args.update:
            notes = read_expected(args.expected) if args.expected.exists() else {}
            head = ["# Written by ci/regression/run.sh decisions update; the text after two spaces",
                    "# and # explains a line and is kept. counts: how often libmodsecurity 3.0.19",
                    "# gives each PHASE:STATUS:RULE, \"-\" for none. ordinary: an ordinary request",
                    "# that it refuses (only above paranoia level 1). differ: our other answer."]
            args.expected.write_text("\n".join(
                head + [f"{line}  # {notes[line]}" if notes.get(line) else line
                        for line in lines]) + "\n")
            return 0
        differences = compare(read_expected(args.expected), lines)
    except (run.Broken, OSError, RuntimeError, yaml.YAMLError, KeyError, TypeError,
            ValueError) as failure:
        print(f"error: {type(failure).__name__}: {failure}", file=sys.stderr)
        return 2
    if differences:
        print("\n".join(differences[:50]), file=sys.stderr)
        print(f"error: {len(differences)} differences from {args.expected}", file=sys.stderr)
        return 1
    print("decisions: equal to the expectation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
