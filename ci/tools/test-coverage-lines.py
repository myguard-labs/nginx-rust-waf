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

# The normal coverage entry point supplies the syntax helper. Keep the original
# two-argument invocation useful to callers that only test LCOV normalization.
if len(sys.argv) > 2:
    import hashlib
    import json

    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        engine = root / "crates/engine/src/lib.rs"
        assertion = root / "crates/engine/src/program/mod.rs"
        module = root / "crates/module/src/lib.rs"
        engine.parent.mkdir(parents=True)
        assertion.parent.mkdir(parents=True)
        module.parent.mkdir(parents=True)
        engine.write_text(
            "fn hit() {}\n"  # 1: adjacent production
            "#[cfg(test)]\nmod tests {\n    fn omitted() {}\n}\n"  # 2-5
            "const _: () = {\n    assert!(true);\n};\n"  # 6-8
            "const fn runtime() -> i32 { 1 }\n"  # 9
            "fn uncovered() {}\n"  # 10
            "/* é */ #[cfg(test)] fn test() {} fn production() {}\n"  # 11 mixed
            "const F: fn() = { fn nested() {} nested };\n"  # 12 runtime
            "#[cfg(feature = \"test-panic\")] fn feature() {}\n"  # 13 retained
            "/* é */ #[cfg(test)] fn test2() {} fn production2() {}\n",  # 14 mixed hit
            encoding="utf-8",
        )
        assertion.write_text(
            "const _: () = {\n    const fn shared<T: Send + Sync>() {}\n"
            "    shared::<Program>();\n};\n", encoding="utf-8",
        )
        module.write_text("fn module() {}\n", encoding="utf-8")
        lcov = root / "combined.lcov"
        lcov.write_text(
            "SF:crates/engine/src/lib.rs\n"
            + "".join(f"DA:{n},{int(n in (1, 9, 12, 14))}\n" for n in
                      (1, 4, 7, 9, 10, 11, 12, 13, 14))
            + "end_of_record\nSF:crates/engine/src/program/mod.rs\nDA:3,0\n"
            + "end_of_record\nSF:crates/module/src/lib.rs\nDA:1,1\nend_of_record\n"
            + "SF:/foreign/crates/engine/src/lib.rs\nDA:10,99\nend_of_record\n",
            encoding="utf-8",
        )
        subprocess.run(
            [sys.executable, "-I", str(helper), str(lcov), str(root),
             "--source-root", str(root), "--scope-helper", sys.argv[2],
             "--profile", f"unit={lcov}"], check=True,
        )
        report = json.loads((root / "rust-line-attribution.json").read_text())
        name = "crates/engine/src/lib.rs"
        assert report["combined_source_inventory"][-1]["selected"] is None
        assert report["excluded"][name] == {"4": "cfg(test)"}
        assert report["unresolved_mixed"][name] == [11, 14]
        assert report["excluded"]["crates/engine/src/program/mod.rs"] == {"3": "const-item"}
        assert report["raw_profiles"]["unit"][name]["10"] == 0
        assert report["input_sha256"]["combined"] == hashlib.sha256(lcov.read_bytes()).hexdigest()
        assert (report["input_sha256"]["profiles"]["unit"]
                == hashlib.sha256(lcov.read_bytes()).hexdigest())
        assert report["profile_source_inventory"]["unit"][-1]["selected"] is None
        assert report["counter_sources"][name]["1"] == ["unit"]
        assert report["counter_sources"][name]["10"] == []
        assert (root / "engine-missing-lines.txt").read_text() == (
            "engine: 3/8 lines covered\nUncovered lines:\n"
            "crates/engine/src/lib.rs: 7, 10, 13\n"
            "Unresolved mixed-source lines (not credited):\n"
            "crates/engine/src/lib.rs: 11, 14\n"
            "Unresolved profile attribution (not credited):\n"
        )
        normal = root / "normal.lcov"
        normal.write_text("SF:crates/engine/src/lib.rs\nDA:1,1\nDA:9,1\nend_of_record\n",
                          encoding="utf-8")
        subprocess.run(
            [sys.executable, "-I", str(helper), str(lcov), str(root), "--source-root", str(root),
             "--scope-helper", sys.argv[2], "--profile", f"normal={normal}",
             "--profile", f"fault={lcov}"], check=True)
        report = json.loads((root / "rust-line-attribution.json").read_text())
        assert report["input_sha256"] == {
            "combined": hashlib.sha256(lcov.read_bytes()).hexdigest(),
            "profiles": {"fault": hashlib.sha256(lcov.read_bytes()).hexdigest(),
                         "normal": hashlib.sha256(normal.read_bytes()).hexdigest()},
        }
        assert report["unresolved_profile"][name] == [12]
        assert report["counter_sources"][name]["1"] == ["fault", "normal"]
        assert report["counter_sources"][name]["12"] == ["fault"]
        assert "engine: 2/8 lines covered" in (root / "engine-missing-lines.txt").read_text()
        invalid = root / "invalid.rs"
        invalid.write_text("fn broken( {", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode != 0
        invalid.write_text("#[cfg(any(test, feature = \"x\"))] fn x() {}", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode != 0
        invalid.write_text("fn x() { if cfg!(test) {} }", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode != 0
        invalid.write_text("fn x(test: bool) { assert_eq!(test, cfg!(unix)); }", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode == 0
        invalid.write_text("fn x() { assert!(cfg!(all(test, unix))); }", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode != 0
        invalid.write_text("fn x() { wrapper!(#[cfg(test)] fn f() {}); }", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode != 0
        invalid.write_text("fn x() { wrapper!(#[cfg_attr(test, inline)] fn f() {}); }",
                           encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode != 0
        invalid.write_text("fn x(test: bool) { wrapper!(test, #[cfg(unix)] fn f() {}); }",
                           encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode == 0
        for source_text in (
            '#[cfg(test)] fn main() { #[path = "test_helper.rs"] mod helper; }',
            'fn main() { #[cfg(test)] { #[path = "test_helper.rs"] mod helper; } }',
            'struct S; impl S { #[cfg(test)] fn f() { #[path = "test_helper.rs"] mod helper; } }',
            ('struct S { n: i32 } fn x() { let _ = S { #[cfg(test)] n: '
             '{ #[path = "test_helper.rs"] mod helper; 0 } }; }'),
        ):
            invalid.write_text(source_text, encoding="utf-8")
            rejected = subprocess.run([sys.argv[2], str(invalid)],
                                      capture_output=True, text=True, check=False)
            assert (rejected.returncode != 0
                    and "unsupported out-of-line test module" in rejected.stderr)
        invalid.write_text('fn main() { #[path = "test_helper.rs"] mod helper; }', encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode == 0
        lcov.write_text(
            "SF:crates/engine/src/lib.rs\nDA:0,1\nend_of_record\n"
            "SF:crates/module/src/lib.rs\nDA:1,1\nend_of_record\n", encoding="utf-8")
        bad_line = subprocess.run([sys.executable, "-I", str(helper), str(lcov), str(root)],
                                  capture_output=True, text=True, check=False)
        assert bad_line.returncode != 0 and "invalid LCOV counter: DA:0,1" in bad_line.stderr
        lcov.write_text(
            "SF:crates/engine/src/lib.rs\nDA:4,1\nend_of_record\n"
            "SF:crates/module/src/lib.rs\nDA:1,1\nend_of_record\n", encoding="utf-8")
        empty = subprocess.run(
            [sys.executable, "-I", str(helper), str(lcov), str(root), "--source-root", str(root),
             "--scope-helper", sys.argv[2]], capture_output=True, text=True, check=False)
        assert empty.returncode != 0 and "no eligible engine production lines" in empty.stderr

    # The declaration has no DA rows; the detached child does. Source discovery
    # must still reject it, including an explicit path and nested declaration.
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        engine = root / "crates/engine/src"
        module = root / "crates/module/src"
        engine.mkdir(parents=True)
        module.mkdir(parents=True)
        (engine / "tests.rs").write_text("fn child() {}\n", encoding="utf-8")
        (module / "lib.rs").write_text("fn module() {}\n", encoding="utf-8")
        lcov = root / "report.lcov"
        lcov.write_text("SF:crates/engine/src/tests.rs\nDA:1,1\nend_of_record\n"
                        "SF:crates/module/src/lib.rs\nDA:1,1\nend_of_record\n", encoding="utf-8")
        command = [sys.executable, "-I", str(helper), str(lcov), str(root),
                   "--source-root", str(root), "--scope-helper", sys.argv[2],
                   "--profile", f"unit={lcov}"]
        for declaration in ("#[cfg(test)] mod tests;",
                            "#[cfg(test)] #[path=\"tests.rs\"] mod tests;",
                            "#[cfg(test)] mod outer { mod tests; }"):
            (engine / "lib.rs").write_text(declaration, encoding="utf-8")
            rejected = subprocess.run(command, capture_output=True, text=True, check=False)
            assert (rejected.returncode != 0
                    and "unsupported out-of-line test module" in rejected.stderr)
        (engine / "lib.rs").write_text("mod tests;", encoding="utf-8")
        subprocess.run(command, check=True)
        assert "engine: 1/1 lines covered" in (root / "engine-missing-lines.txt").read_text()

    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        engine = root / "crates/engine/src"
        module = root / "crates/module/src"
        engine.mkdir(parents=True)
        module.mkdir(parents=True)
        source = engine / "lib.rs"
        source.write_text("fn production() {}\n#[test]\nfn unit() {\n    assert!(true);\n}\n"
                          "#[test] fn unit2() {} fn mixed() {}\n", encoding="utf-8")
        (module / "lib.rs").write_text("fn module() {}\n", encoding="utf-8")
        lcov = root / "report.lcov"
        lcov.write_text(f"SF:{source}\nDA:1,1\nDA:4,1\nDA:6,1\nend_of_record\n"
                        f"SF:{module / 'lib.rs'}\nDA:1,1\nend_of_record\n", encoding="utf-8")
        command = [sys.executable, "-I", str(helper.resolve()), str(lcov), str(root),
                   "--source-root", str(root), "--scope-helper",
                   str(pathlib.Path(sys.argv[2]).resolve()),
                   "--profile", f"unit={lcov}"]
        subprocess.run(command, check=True)
        report_path = root / "rust-line-attribution.json"
        absolute_report = report_path.read_bytes()
        report = json.loads(absolute_report)
        name = "crates/engine/src/lib.rs"
        assert report["excluded"][name] == {"4": "test"}
        assert report["unresolved_mixed"][name] == [6]
        assert "engine: 1/2 lines covered" in (root / "engine-missing-lines.txt").read_text()
        relative = command.copy()
        relative[relative.index("--source-root") + 1] = "."
        subprocess.run(relative, cwd=root, check=True)
        assert report_path.read_bytes() == absolute_report

        invalid = root / "shape.rs"
        for value in ("fn x() { wrapper!(#[test] fn t() {}); }",
                      "fn x() { wrapper!((#[test] fn t() {})); }"):
            invalid.write_text(value, encoding="utf-8")
            rejected = subprocess.run([sys.argv[2], str(invalid)],
                                      capture_output=True, text=True, check=False)
            assert rejected.returncode != 0 and "unsupported test" in rejected.stderr
        invalid.write_text("fn x() { wrapper!(test, fn ordinary() {}); }", encoding="utf-8")
        assert subprocess.run([sys.argv[2], str(invalid)],
                              capture_output=True, check=False).returncode == 0

        support = engine / "support.rs"
        support.write_text("fn child() {}\n", encoding="utf-8")
        lcov.write_text(f"SF:{support}\nDA:1,1\nend_of_record\n"
                        f"SF:{module / 'lib.rs'}\nDA:1,1\nend_of_record\n", encoding="utf-8")
        for declaration in ('#[cfg(test)] mod tests { include!("support.rs"); }',
                            '#[test] fn t() { include!("support.rs"); }',
                            '#[cfg(test)] fn t() { wrapper!((include!("support.rs"))); }'):
            source.write_text(declaration, encoding="utf-8")
            rejected = subprocess.run(command, capture_output=True, text=True, check=False)
            assert (rejected.returncode != 0
                    and "unsupported include! in test-only scope" in rejected.stderr)
        source.write_text('mod production { include!("support.rs"); }', encoding="utf-8")
        subprocess.run(command, check=True)
        assert "engine: 1/1 lines covered" in (root / "engine-missing-lines.txt").read_text()

        reports = []
        for separator, newline in (("ascii", "\n"), ("\u2028", "\n"), ("ascii", "\r\n")):
            content = ("fn production() {}\n/* " + separator + " */\n#[cfg(test)]\n"
                       "mod tests {\n    fn t() {\n        assert!(true);\n}\n"
                       "} fn adjacent() {}\nfn uncovered() {}\n")
            source.write_bytes(content.replace("\n", newline).encode("utf-8"))
            lcov.write_text(f"SF:{source}\nDA:1,1\nDA:6,1\nDA:8,1\nDA:9,0\nend_of_record\n"
                            f"SF:{module / 'lib.rs'}\nDA:1,1\nend_of_record\n", encoding="utf-8")
            subprocess.run(command, check=True)
            report = json.loads(report_path.read_text())
            assert report["excluded"][name] == {"6": "cfg(test)"}
            assert report["unresolved_mixed"][name] == [8]
            result = (root / "engine-missing-lines.txt").read_text()
            assert "engine: 1/3 lines covered" in result and f"{name}: 9" in result
            reports.append(result)
        assert reports[0] == reports[1] == reports[2]

        source.write_text('macro_rules! load { () => { include!("support.rs"); }; }\n'
                          '#[cfg(test)] mod tests { load!(); }\n', encoding="utf-8")
        lcov.write_text(f"SF:{support}\nDA:1,1\nend_of_record\n"
                        f"SF:{module / 'lib.rs'}\nDA:1,1\nend_of_record\n", encoding="utf-8")
        rejected = subprocess.run(command, capture_output=True, text=True, check=False)
        assert (rejected.returncode != 0
                and "unsupported include! in opaque macro" in rejected.stderr)
        for value in ('mod production { include!("support.rs"); }',
                      'macro_rules! m { () => { include_str!("support.rs"); }; }',
                      'macro_rules! m { (include) => { 1 }; }'):
            source.write_text(value, encoding="utf-8")
            subprocess.run(command, check=True)
    # Each input can change between opens. Scope, hashes and counters must
    # describe the bytes first captured, even if the source is replaced then.
    import runpy
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        engine = root / "crates/engine/src/lib.rs"
        module = root / "crates/module/src/lib.rs"
        engine.parent.mkdir(parents=True)
        module.parent.mkdir(parents=True)
        original_source = b"fn production() {}\n#[cfg(test)]\nfn unit() {}\n"
        engine.write_bytes(original_source)
        module.write_bytes(b"fn production() {}\n")
        combined, profile = root / "combined.lcov", root / "profile.lcov"
        original = (b"SF:crates/engine/src/lib.rs\nDA:1,1\nDA:3,1\nend_of_record\n"
                    b"SF:crates/module/src/lib.rs\nDA:1,1\nend_of_record\n")
        replacement = (b"SF:crates/engine/src/lib.rs\nDA:1,0\nend_of_record\n"
                       b"SF:crates/module/src/lib.rs\nDA:1,0\nend_of_record\n"
                       b"SF:/foreign/other.rs\nend_of_record\n")
        combined.write_bytes(original)
        profile.write_bytes(original)
        reads = {combined: 0, profile: 0, engine: 0}
        real_read_bytes, real_read_text = pathlib.Path.read_bytes, pathlib.Path.read_text

        def captured_bytes(path):
            if path in reads:
                reads[path] += 1
                if path == engine:
                    data = real_read_bytes(path)
                    path.write_bytes(b"fn production() {}\n\nfn replacement() {}\n")
                    return data
                return original if reads[path] == 1 else replacement
            return real_read_bytes(path)

        def captured_text(path, *args, **kwargs):
            if path in reads:
                return captured_bytes(path).decode("utf-8")
            return real_read_text(path, *args, **kwargs)

        arguments = [str(helper), str(combined), str(root), "--source-root", str(root),
                     "--scope-helper", sys.argv[2], "--profile", f"normal={profile}"]
        with (patch.object(pathlib.Path, "read_bytes", captured_bytes),
              patch.object(pathlib.Path, "read_text", captured_text),
              patch.object(sys, "argv", arguments)):
            runpy.run_path(str(helper), run_name="__main__")
        report = json.loads((root / "rust-line-attribution.json").read_text())
        digest = hashlib.sha256(original).hexdigest()
        assert reads == {combined: 1, profile: 1, engine: 1}
        assert report["input_sha256"] == {"combined": digest, "profiles": {"normal": digest}}
        assert report["raw_combined"]["crates/engine/src/lib.rs"]["1"] == 1
        assert report["raw_profiles"]["normal"]["crates/engine/src/lib.rs"]["1"] == 1
        assert report["source_sha256"]["crates/engine/src/lib.rs"] == hashlib.sha256(
            original_source).hexdigest()
        assert report["excluded"]["crates/engine/src/lib.rs"] == {"3": "cfg(test)"}
        assert len(report["combined_source_inventory"]) == 2
        assert len(report["profile_source_inventory"]["normal"]) == 2

        published = root / "published"
        staging = root / "staging"
        command = [sys.executable, "-I", str(helper), str(combined), str(staging),
                   "--source-root", str(root), "--scope-helper", sys.argv[2],
                   "--publish-to", str(published), "--profile", f"normal={profile}"]
        # A terminal LF is not another physical line. Neither a positive
        # combined hit nor a zero in a separate profile can refer to it.
        staging.mkdir()
        for lcov_path, record, diagnostic in (
            (combined, b"DA:4,1", "combined: LCOV line 4 exceeds 3 physical lines"),
            (profile, b"DA:4,0", "normal: LCOV line 4 exceeds 3 physical lines"),
        ):
            lcov_path.write_bytes(original.replace(b"DA:3,1", record))
            rejected = subprocess.run(command, capture_output=True, text=True, check=False)
            assert rejected.returncode != 0 and diagnostic in rejected.stderr
            assert not published.exists() and not list(staging.iterdir())
            lcov_path.write_bytes(original)

        (staging / "combined.lcov").write_bytes(original)
        subprocess.run(command, check=True)
        assert not staging.exists()
        previous = {path.name: path.read_bytes() for path in published.iterdir()}
        staging.mkdir()
        module.write_text("#[cfg(test)] fn unit() {}", encoding="utf-8")
        rejected = subprocess.run(command, capture_output=True, text=True, check=False)
        assert rejected.returncode != 0 and "no eligible module production lines" in rejected.stderr
        assert (staging / "engine-missing-lines.txt").is_file()
        assert {path.name: path.read_bytes() for path in published.iterdir()} == previous

        module.write_text("fn production() {}", encoding="utf-8")
        combined.write_bytes(replacement)
        (staging / "combined.lcov").write_bytes(replacement)
        subprocess.run(command, check=True)
        assert {path.name: path.read_bytes() for path in staging.iterdir()} == previous
        report = json.loads((published / "rust-line-attribution.json").read_bytes())
        assert report["input_sha256"]["combined"] == hashlib.sha256(
            (published / "combined.lcov").read_bytes()).hexdigest()
        assert "engine: 0/1 lines covered" in (published / "engine-missing-lines.txt").read_text()
    print("production scope and raw attribution: ok")
