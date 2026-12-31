#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Runs the request-side CRS regression cases against an engine command.

Every test case ends as pass, fail or skip (with a reason), and the result must
equal the committed expectation. The engine contract is in README.md.
"""

import argparse
import base64
import concurrent.futures
import contextlib
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from urllib.parse import quote_plus

import yaml

# Every scalar stays a string: "010" and "no" must reach the request unchanged.
LOADER = getattr(yaml, "CBaseLoader", yaml.BaseLoader)

FORM = "application/x-www-form-urlencoded"
INPUT_KEYS = {"autocomplete_headers", "data", "dest_addr", "encoded_request",
              "headers", "method", "port", "protocol", "uri", "version"}
OUTPUT_KEYS = {"expect_error", "log", "retry_once", "status"}
LOG_KEYS = {"expect_ids", "no_expect_ids", "match_regex", "no_match_regex"}
# A match_regex of this shape says no more than "rule N logged".
ID_REGEX = re.compile(r'(?:Warning\\\. \.\*)?\\\[id "(\d+)"\\\](?:\[\^\\n\]\*\\\[msg ")?')
# The one Go template the CRS data uses: {{ "text" | repeat 300 }}
REPEAT = re.compile(r'\{\{\s*"([^"\\]*)"\s*\|\s*repeat\s+(\d{1,6})\s*\}\}')
HEADER_NAME = re.compile(rb"[A-Za-z0-9-]+")
MAX_RESTARTS = 3


class Skip(Exception):
    """A case that cannot be judged; the text is the reason."""


class Broken(Exception):
    """The test data or the expectation cannot be used."""


# --- the request: what go-ftw sends, then what nginx hands to an engine -------

def only(mapping, keys, where):
    unknown = sorted(set(mapping) - keys)
    if unknown:
        raise Broken(f"{where}: unknown keys {', '.join(unknown)}")


def expand(data):
    """go-ftw runs request data through Go templates."""
    data = REPEAT.sub(lambda m: m[1] * int(m[2]), data)
    if re.search(r'\{\{\s*"', data):
        raise Broken(f"a data template the runner does not know: {data[:80]!r}")
    return data


def form_encode(data):
    """go-ftw encodes form data that does not look encoded already."""
    if b"+" in data or b"%" in data:
        return data
    tokens = data.split(b"&")
    if len(tokens) > 1 and not tokens[-1]:
        tokens.pop()
    return b"&".join(
        b"=".join(quote_plus(part, safe="").encode() for part in token.split(b"=", 1))
        for token in tokens)


def built_request(spec):
    """method, uri, version, headers, body as go-ftw would send them."""
    method = spec.get("method", "GET").encode()
    uri = spec.get("uri", "/").encode()
    version = spec.get("version", "HTTP/1.1").encode()
    # go-ftw sends the headers sorted by name.
    headers = sorted((n.encode(), v.encode()) for n, v in (spec.get("headers") or {}).items())
    if any(b"\r" in n + v or b"\n" in n + v for n, v in headers):
        raise Skip("CR or LF in a header: go-ftw does not send it")
    body = expand(spec.get("data", "")).encode()
    auto = spec.get("autocomplete_headers", "true") != "false"

    def values(name):
        return [v for n, v in headers if n.lower() == name]

    if body and auto:
        if not values(b"content-type"):
            headers.append((b"Content-Type", FORM.encode()))
        if any(v.lower() == FORM.encode() for v in values(b"content-type")):
            body = form_encode(body)
    if any(b"multipart/form-data;" in v.lower() for v in values(b"content-type")):
        body = body.replace(b"\n", b"\r\n")
    if auto:
        if not values(b"connection"):
            headers.append((b"Connection", b"close"))
        # go-ftw's own expression: ^POST|PUT|PATCH|DELETE$
        with_body = re.search(rb"^POST|PUT|PATCH|DELETE$", method)
        if not values(b"content-length") and (body or with_body):
            headers.append((b"Content-Length", str(len(body)).encode()))
    return method, uri, version, headers, body


def raw_request(encoded):
    raw = base64.b64decode(encoded)
    head, sep, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    first = lines[0].split(b" ")
    if not sep or len(first) != 3 or any(b"\r" in x or b"\n" in x for x in lines):
        raise Skip("raw request that is not a plain HTTP/1 request")
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if not colon:
            raise Skip("raw request with a header line without a colon")
        headers.append((name, value))
    return first[0], first[1], first[2], headers, body


def dechunk(body):
    out = bytearray()
    pos = 0
    while True:
        end = body.find(b"\r\n", pos)
        size = body[pos:end].split(b";")[0] if end >= 0 else b""
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size):
            raise Skip("broken chunked body: nginx answers 400")
        size = int(size, 16)
        pos = end + 2
        if size == 0:
            return bytes(out)
        if body[pos + size:pos + size + 2] != b"\r\n":
            raise Skip("broken chunked body: nginx answers 400")
        out += body[pos:pos + size]
        pos += size + 2


def front(method, uri, version, headers, body):
    """The part of nginx that changes what an engine sees."""
    if not version.startswith(b"HTTP/"):
        raise Skip("request line without an HTTP/ version: not expressible")
    if b"\0" in method + uri + version:
        raise Skip("NUL in the request line: nginx answers 400")
    # an absolute-form target reaches the engine as its path
    absolute = re.match(rb"(?i)https?://[^/?#]*", uri)
    if absolute:
        uri = uri[absolute.end():]
        uri = uri if uri.startswith(b"/") else b"/" + uri
    # ignore_invalid_headers on, underscores_in_headers off
    headers = [(n, v.strip(b" \t")) for n, v in headers if HEADER_NAME.fullmatch(n)]
    lengths = [v for n, v in headers if n.lower() == b"content-length"]
    chunked = any(n.lower() == b"transfer-encoding" and v.lower() == b"chunked"
                  for n, v in headers)
    if len(lengths) > 1 or (lengths and chunked) or not all(v.isdigit() for v in lengths):
        raise Skip("Content-Length that nginx refuses with 400")
    if chunked:
        body = dechunk(body)
    elif not lengths:
        body = b""
    elif int(lengths[0]) > len(body):
        raise Skip("Content-Length larger than the body: nginx waits for the rest")
    else:
        body = body[:int(lengths[0])]
    return method, uri, version[5:], headers, body


def request_line(spec):
    only(spec, INPUT_KEYS, "input")
    if "encoded_request" in spec:
        parts = raw_request(spec["encoded_request"])
    else:
        parts = built_request(spec)
    method, uri, version, headers, body = front(*parts)
    fields = [method, uri, version, body]
    for header in headers:
        fields.extend(header)
    return (" ".join(f.hex() or "-" for f in fields) + "\n").encode()


# --- the expectation of one stage ----------------------------------------------

def expected_ids(output):
    """(ids that must log, ids that must not), or Skip."""
    only(output, OUTPUT_KEYS, "output")
    status = output.get("status")
    if status not in (None, "200"):
        raise Skip(f"status {status}: the web server answers, not the engine")
    log = output.get("log") or {}
    only(log, LOG_KEYS, "output.log")
    want = [int(i) for i in log.get("expect_ids") or []]
    deny = [int(i) for i in log.get("no_expect_ids") or []]
    for key, ids in (("match_regex", want), ("no_match_regex", deny)):
        if key in log:
            found = ID_REGEX.fullmatch(log[key])
            if not found:
                raise Skip(f"{key} on log text: the engine contract returns rule ids only")
            ids.append(int(found.group(1)))
    if not want and not deny:
        raise Skip("no expectation on rule ids")
    return want, deny


# --- reading the test files ------------------------------------------------------

def load_yaml(path):
    with open(path, "rb") as handle:
        return yaml.load(handle, Loader=LOADER)  # nosec B506: BaseLoader builds strings only


def load_cases(crs):
    """files {name: case count}, cases [(id, side, [stage, ...])]."""
    root = crs / "tests" / "regression"
    overrides = {}
    for entry in load_yaml(root / "nginx-overrides.yaml")["test_overrides"]:
        only(entry, {"rule_id", "test_ids", "reason", "output"}, "override")
        for test in entry["test_ids"]:
            overrides[(int(entry["rule_id"]), int(test))] = entry.get("output") or {}
    files, cases, seen = {}, [], set()
    for path in sorted((root / "tests").glob("*/*.yaml")):
        name = path.relative_to(root / "tests").as_posix()
        data = load_yaml(path) or {}
        tests = data.get("tests") or []
        files[name] = len(tests)
        side = name.split("-")[0]
        if side not in ("REQUEST", "RESPONSE"):
            raise Broken(f"{name}: neither a REQUEST nor a RESPONSE directory")
        for test in tests:
            key = (int(data["rule_id"]), int(test["test_id"]))
            case = f"{key[0]}-{key[1]}"
            if key in seen:
                raise Broken(f"{name}: case {case} appears twice")
            seen.add(key)
            stages = []
            for stage in test["stages"]:
                only(stage, {"input", "output"}, case)
                output = overrides[key] if key in overrides else stage["output"]
                stages.append((stage["input"], output))
            cases.append((case, side, stages))
    stale = sorted(set(overrides) - seen)
    if stale:
        raise Broken("overrides for cases that do not exist: "
                     + " ".join(f"{r}-{t}" for r, t in stale))
    if not cases:
        raise Broken(f"no test cases below {root}")
    return files, cases


def prepare(cases):
    """results for skipped cases, jobs [(id, [(line, want, deny)])] for the rest."""
    results, jobs = {}, []
    for case, side, stages in cases:
        try:
            if side == "RESPONSE":
                raise Skip("response side")
            jobs.append((case, [(request_line(spec), *expected_ids(output))
                                for spec, output in stages]))
        except Skip as skip:
            results[case] = ("skip", str(skip))
    return results, jobs


# --- the engine -----------------------------------------------------------------

class Engine:
    """One engine process, one request and one answer at a time."""

    def __init__(self, command, start_timeout, timeout):
        self.command = command
        self.start_timeout = start_timeout
        self.timeout = timeout
        self.proc = None
        self.pending = b""
        self.left_out = set()  # what the answers of one case name as left out
        self.errors = tempfile.TemporaryFile()  # noqa: SIM115, run_part closes it

    def start(self):
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self.errors,
                                     start_new_session=True)
        os.set_blocking(self.proc.stdin.fileno(), False)
        self.pending = b""

    def ask(self, line):
        """The answer line, or raises RuntimeError when the engine dies or hangs."""
        wait = self.timeout
        if self.proc is None:
            self.start()
            wait = self.start_timeout
        deadline = time.monotonic() + wait
        out, into = self.proc.stdout.fileno(), self.proc.stdin.fileno()
        todo = memoryview(line)
        surplus = "engine wrote more than one line for a request"
        deaf = False  # the engine closed stdin before it had the whole request
        while b"\n" not in self.pending:
            left = deadline - time.monotonic()
            if left <= 0:
                self.stop()
                raise RuntimeError(f"engine gave no answer in {wait:g} seconds")
            readable, writable, _ = select.select([out], [into] if todo and not deaf else [],
                                                  [], left)
            # Reading goes first: output before the request is written answers nothing.
            if readable:
                chunk = os.read(out, 65536)
                if not chunk:
                    code = self.stop()
                    raise RuntimeError(f"engine ended with status {code}: {self.error_tail()}")
                if todo:  # a part of a line counts too
                    self.stop()
                    raise RuntimeError("engine answered without reading the request"
                                       if deaf else surplus)
                self.pending += chunk
            elif writable:
                try:
                    todo = todo[os.write(into, todo):]
                except BrokenPipeError:
                    deaf = True
        answer, self.pending = self.pending.split(b"\n", 1)
        if self.pending:
            self.stop()
            raise RuntimeError(surplus)
        return answer.decode("ascii", "replace")

    def finish(self):
        """Ends the engine after its last answer; raises unless it ends cleanly and silently."""
        if self.proc is None:
            return
        self.proc.stdin.close()
        readable, _, _ = select.select([self.proc.stdout], [], [], self.timeout)
        if readable and os.read(self.proc.stdout.fileno(), 1):
            raise RuntimeError("engine wrote more lines than requests")
        try:
            # A closed stdout is not the end yet.
            code = self.proc.wait(self.timeout) if readable else None
        except subprocess.TimeoutExpired:
            code = None
        if code is None:
            raise RuntimeError(f"engine did not end in {self.timeout:g} seconds")
        if code:
            raise RuntimeError(f"engine ended with status {code}: {self.error_tail()}")
        self.stop()

    def error_tail(self):
        self.errors.seek(0)
        return self.errors.read()[-300:].decode("utf-8", "replace").strip()

    def stop(self):
        if self.proc is None:
            return None
        # The whole group: an engine command may be a script around the engine.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, signal.SIGKILL)
        code = self.proc.wait()
        self.proc.stdin.close()
        self.proc.stdout.close()
        self.proc = None
        return code


def judge(stages, engine):
    for line, want, deny in stages:
        answer = engine.ask(line)
        found = re.match(r"ids=(-|\d+(?:,\d+)*)(?: |$)", answer)
        if not found:
            engine.stop()
            raise RuntimeError(f"engine answered {answer[:200]!r}")
        for word in answer.split()[1:]:
            if word.startswith("left_out="):
                engine.left_out.update(word[9:].split(","))
        ids = set() if found[1] == "-" else {int(i) for i in found[1].split(",")}
        missing = [i for i in want if i not in ids]
        extra = [i for i in deny if i in ids]
        if missing or extra:
            what = [f"missing {','.join(map(str, missing))}"] if missing else []
            what += [f"unexpected {','.join(map(str, extra))}"] if extra else []
            return "fail", " ".join(what)
    return "pass", ""


def run_part(jobs, command, start_timeout, timeout, left_out):
    engine = Engine(command, start_timeout, timeout)
    results, errors = {}, 0
    try:
        for case, stages in jobs:
            # After too many crashes the rest is not worth the wait.
            if errors >= MAX_RESTARTS:
                results[case] = ("error", "not run: the engine failed too often")
                continue
            engine.left_out = set()
            try:
                results[case] = judge(stages, engine)
            except (OSError, RuntimeError) as failure:
                errors += 1
                engine.stop()
                results[case] = ("error", str(failure))
            if engine.left_out:
                left_out[case] = ",".join(sorted(engine.left_out))
        try:
            engine.finish()
        except (OSError, RuntimeError) as failure:
            results[case] = ("error", str(failure))
    finally:
        engine.stop()
        engine.errors.close()
    return results


def write_rules(crs, directory, unicode_map):
    """The configuration every engine loads: settings, CRS setup, rule 900005, CRS."""
    here = Path(__file__).resolve().parent
    path = Path(directory) / "rules.conf"
    # Links without a space in their name: libmodsecurity cannot read an Include pattern with one.
    link = Path(directory) / "crs"
    link.symlink_to(crs)
    crs = link
    plugins = crs / "tests" / "regression" / "plugins"

    def include(folder, pattern):
        return f"Include {folder}/{pattern}\n" if any(folder.glob(pattern)) else ""

    text = (here / "engine.conf").read_text()
    text += (here / "arguments-limit.conf").read_text()
    if unicode_map:
        link = Path(directory) / "unicode.mapping"
        link.symlink_to(unicode_map.resolve(strict=True))
        text += f"SecUnicodeMapFile {link} 20127\n"
    text += f"Include {crs}/crs-setup.conf.example\n"
    text += (here / "testing.conf").read_text()
    # The plugins the 901 tests need; CRS loads them only for its tests.
    text += include(plugins, "*-config.conf") + include(plugins, "*-before.conf")
    text += f"Include {crs}/rules/*.conf\n"
    text += include(plugins, "*-after.conf")
    path.write_text(text)
    return path


# --- the expectation file --------------------------------------------------------

def read_expected(path):
    """max skips, files {name: count}, listed {id: (verdict, reason, note)}, counts."""
    cap, files, listed, counts = None, {}, {}, None
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        line, _, note = line.partition("  # ")
        kind, _, rest = line.partition(" ")
        if kind == "max-skips":
            cap = int(rest)
        elif kind == "counts":
            counts = {k: int(v) for k, v in (f.split("=") for f in rest.split())}
        elif kind == "file":
            name, count = rest.split()
            files[name] = int(count)
        elif kind in ("fail", "skip"):
            case, _, reason = rest.partition(" ")
            listed[case] = (kind, reason, note)
        else:
            raise Broken(f"{path}:{number}: unknown line {kind!r}")
    if cap is None or counts is None:
        raise Broken(f"{path}: max-skips or counts is missing")
    return cap, files, listed, counts


def order(case):
    return tuple(int(part) for part in case.split("-"))


def write_expected(path, cap, files, results, notes):
    counts = Counter(verdict for verdict, _ in results.values())
    lines = ["# Expected results. Written by ci/regression/run.sh update; the text after",
             "# two spaces and # explains a line and is kept. max-skips is set by hand.",
             f"max-skips {cap}",
             f"counts pass={counts['pass']} fail={counts['fail']} skip={counts['skip']}"]
    lines += [f"file {name} {files[name]}" for name in sorted(files)]
    for case in sorted(results, key=order):
        verdict, reason = results[case]
        if verdict != "pass":
            note = notes.get(case)
            lines.append(f"{verdict} {case} {reason}" + (f"  # {note}" if note else ""))
    path.write_text("\n".join(lines) + "\n")


def compare(expected, files, results):
    """The differences between this run and the expectation, as text lines."""
    cap, want_files, listed, want_counts = expected
    out = []
    for name in sorted(set(files) | set(want_files)):
        if name not in files:
            out.append(f"test file is missing: {name}")
        elif name not in want_files:
            out.append(f"test file is not expected: {name}")
        elif files[name] != want_files[name]:
            out.append(f"{name}: {files[name]} cases, expected {want_files[name]}")
    for case in sorted(set(listed) - set(results), key=order):
        out.append(f"{case}: expected {listed[case][0]}, not run")
    for case in sorted(results, key=order):
        got = results[case]
        want = listed[case][:2] if case in listed else ("pass", "")
        if got != want and got[0] != "error":
            out.append(f"{case}: {' '.join(got).strip()}; expected {' '.join(want).strip()}")
    counts = Counter(verdict for verdict, _ in results.values())
    got_counts = {k: counts[k] for k in ("pass", "fail", "skip")}
    if got_counts != want_counts:
        out.append(f"counts {got_counts}, expected {want_counts}")
    if counts["skip"] > cap:
        out.append(f"{counts['skip']} skips, the cap is {cap}")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crs", required=True, type=Path, help="CRS source tree")
    parser.add_argument("--engine", required=True, help="engine command; RULES is appended")
    parser.add_argument("--expected", required=True, type=Path)
    parser.add_argument("--unicode-map", type=Path,
                        help="unicode.mapping of ModSecurity, for urlDecodeUni")
    parser.add_argument("--update", action="store_true", help="write the expectation")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--timeout", type=float, default=120, help="seconds per request")
    parser.add_argument("--start-timeout", type=float, default=120,
                        help="seconds for the first request, which loads the rules")
    args = parser.parse_args(argv)
    started = time.monotonic()
    load = os.getloadavg()[0]
    try:
        files, cases = load_cases(args.crs.resolve())
        results, jobs = prepare(cases)
        parts = max(1, args.jobs)
        left_out = {}
        with tempfile.TemporaryDirectory() as work:
            command = shlex.split(args.engine) + [str(write_rules(args.crs.resolve(), work,
                                                             args.unicode_map))]
            with concurrent.futures.ThreadPoolExecutor(parts) as pool:
                for done in pool.map(
                        lambda part: run_part(part, command, args.start_timeout, args.timeout,
                                          left_out),
                        [jobs[i::parts] for i in range(parts)]):
                    results.update(done)
        counts = Counter(verdict for verdict, _ in results.values())
        print(f"regression: {len(results)} cases in {len(files)} files: "
              f"pass={counts['pass']} fail={counts['fail']} skip={counts['skip']} "
              f"error={counts['error']}; {time.monotonic() - started:.1f} s, "
              f"{parts} engines, load {load:.1f}")
        # Not part of the expectation, but never hidden.
        for case in sorted(left_out, key=order):
            print(f"regression: {case}: the engine left out: {left_out[case]}")
        broken = [f"{case}: {results[case][1]}" for case in sorted(results, key=order)
                  if results[case][0] == "error"]
        # An engine that died or hung is never a result to expect.
        if broken:
            print("\n".join(broken[:20]), file=sys.stderr)
            print(f"error: the engine failed on {len(broken)} cases", file=sys.stderr)
            return 1
        if args.update:
            old = read_expected(args.expected) if args.expected.exists() else None
            cap = old[0] if old else counts["skip"]
            if counts["skip"] > cap:
                print(f"error: {counts['skip']} skips, the cap is {cap}; "
                      "raise max-skips by hand", file=sys.stderr)
                return 1
            notes = {c: v[2] for c, v in old[2].items() if v[2]} if old else {}
            write_expected(args.expected, cap, files, results, notes)
            return 0
        differences = compare(read_expected(args.expected), files, results)
    except (Broken, OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as failure:
        print(f"error: {type(failure).__name__}: {failure}", file=sys.stderr)
        return 2
    if differences:
        print("\n".join(differences[:50]), file=sys.stderr)
        print(f"error: {len(differences)} differences from {args.expected}", file=sys.stderr)
        return 1
    print("regression: equal to the expectation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
