// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The parts of the module that do not need nginx: reading rule files, inheritance and text
//! for the log. `ci/module-test.sh` tests the rest with a real nginx.

#[path = "../src/conf.rs"]
mod conf;
#[path = "../src/disk.rs"]
mod disk;
#[path = "../src/text.rs"]
mod text;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use conf::{Location, RuleFiles, Switch};
use disk::Disk;
use text::shown;
use waf_engine::seclang::Loader;

/// An empty directory for one test.
fn directory(test: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn write(directory: &Path, name: &str, text: &str) -> String {
    let path = directory.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

/// The names that an `Include` in `main.conf` of the directory finds, without the directory.
fn included(directory: &Path, pattern: &str) -> Result<Vec<String>, String> {
    let from = directory.join("main.conf");
    let sources = Disk.include(pattern, from.to_str().unwrap(), 1000)?;
    let names = sources.iter().map(|source| {
        let name = Path::new(&*source.name).strip_prefix(directory).unwrap();
        name.to_str().unwrap().replace('\\', "/")
    });
    Ok(names.collect())
}

#[test]
fn wildcard_from_current_directory() {
    const CHILD: &str = "WAF_DISK_CWD_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let files = Disk.include("*.conf", "main.conf", 100).unwrap();
        let names: Vec<_> = files.iter().map(|file| file.name.as_ref()).collect();
        assert_eq!(names, ["a.conf", "b.conf"]);
        assert_eq!(
            Disk.include("*.missing", "main.conf", 100).unwrap_err(),
            "not found"
        );
        fs::write("child-complete", "").unwrap();
        return;
    }

    let dir = directory(&format!("waf-disk-cwd-{}", std::process::id()));
    fs::write(dir.join("b.conf"), "b").unwrap();
    fs::write(dir.join("a.conf"), "a").unwrap();
    fs::write(dir.join(".hidden.conf"), "hidden").unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "wildcard_from_current_directory", "--nocapture"])
        .env(CHILD, "1")
        .current_dir(&dir)
        .status()
        .unwrap();
    let completed = dir.join("child-complete").is_file();
    fs::remove_dir_all(&dir).unwrap();
    assert!(status.success(), "current-directory child failed: {status}");
    assert!(
        completed,
        "current-directory child did not run its assertions"
    );
}

#[test]
fn an_include_finds_files_next_to_the_file_that_names_them() {
    let dir = directory("include");
    for name in [
        "r/b.conf",
        "r/a.conf",
        "r/.a.conf",
        "r/a.data",
        "s/a.conf",
        "file",
    ] {
        write(&dir, name, "");
    }
    let found = |pattern: &str| included(&dir, pattern).unwrap();
    assert_eq!(found("r/a.conf"), ["r/a.conf"]);
    // Sorted, and without the hidden file.
    assert_eq!(found("r/*.conf"), ["r/a.conf", "r/b.conf"]);
    assert_eq!(found("r/.*.conf"), ["r/.a.conf"]);
    assert_eq!(found("r/?.data"), ["r/a.data"]);
    // Wildcards for directories; `file` is not one.
    assert_eq!(found("*/a.conf"), ["r/a.conf", "s/a.conf"]);
    assert_eq!(found("*/*.data"), ["r/a.data"]);
    // An absolute name does not move.
    let absolute = dir.join("s/*.conf");
    assert_eq!(found(absolute.to_str().unwrap()), ["s/a.conf"]);
}

// Windows does not have these characters in names.
#[cfg(unix)]
#[test]
fn a_wildcard_character_in_the_directory_of_the_file_is_only_a_character() {
    let dir = directory("literal");
    write(&dir, "site?/r/a.conf", "");
    write(&dir, "site1/r/b.conf", "");
    write(&dir, "*/r/c.conf", "");
    let found = |from: &str, pattern: &str| included(&dir.join(from), pattern).unwrap();
    assert_eq!(found("site?", "r/*.conf"), ["r/a.conf"]);
    assert_eq!(found("site?", "./r/?.conf"), ["r/a.conf"]);
    assert_eq!(found("*", "r/*.conf"), ["r/c.conf"]);
}

#[test]
fn a_file_that_is_not_there_is_an_error() {
    let dir = directory("missing");
    write(&dir, "file", "");
    for pattern in ["*.conf", "none/*.conf", "file/*.conf", "*/none.conf"] {
        assert_eq!(
            included(&dir, pattern),
            Err("not found".into()),
            "{pattern}"
        );
    }
    assert!(included(&dir, "none.conf").is_err());
    // A directory that fits the pattern is not left out in silence.
    fs::create_dir(dir.join("d.conf")).unwrap();
    let error = included(&dir, "*.conf").unwrap_err();
    assert!(error.ends_with("d.conf: not a regular file"), "{error}");
}

#[cfg(unix)]
#[test]
fn a_broken_link_is_not_left_out() {
    let dir = directory("link");
    std::os::unix::fs::symlink("nowhere", dir.join("a.conf")).unwrap();
    let error = included(&dir, "*.conf").unwrap_err();
    assert!(error.contains("a.conf: No such file"), "{error}");
}

#[test]
fn the_limit_counts_all_files_of_an_include() {
    let dir = directory("limit");
    let one = write(&dir, "1.conf", "12345");
    let from = dir.join("main.conf");
    let from = from.to_str().unwrap();
    assert_eq!(disk::read(&one, 5).unwrap(), b"12345");
    assert!(disk::read(&one, 4).unwrap_err().contains("size limit"));
    assert!(Disk.data("1.conf", from, 5).is_ok());
    assert!(Disk.data("1.conf", from, 4).is_err());
    write(&dir, "2.conf", "123");
    assert!(Disk.include("*.conf", from, 8).is_ok());
    let error = Disk.include("*.conf", from, 7).unwrap_err();
    assert!(error.contains("2.conf: over the size limit"), "{error}");
}

#[test]
fn a_file_is_loaded_once_and_reports_once() {
    let dir = directory("once");
    write(&dir, "words.data", "attack\n");
    let path = write(
        &dir,
        "main.conf",
        "SecRule ARGS \"@pmFromFile words.data\" \"id:1,phase:2,pass\"\n\
         SecRule ARGS \"@rx a\" \"id:2,phase:4,pass\"\n\
         SecRule ARGS \"@rx (a)\\1\" \"id:3,phase:2,pass,chain\"\n\
         SecRule ARGS \"@rx b\"\n\
         SecAuditEngine On\n",
    );
    let mut files = RuleFiles::default();
    let mut lines = Vec::new();
    let first = files
        .get(&path, |line| lines.push(line.to_owned()))
        .unwrap();
    // Changed on disk within the same cycle: not read again.
    fs::write(&path, "broken").unwrap();
    let second = files.get(&path, |line| panic!("{line}")).unwrap();
    assert!(Arc::ptr_eq(&first, &second));

    let expected = [
        format!("{path}:2: rule 2 skipped: phase 4 is not supported"),
        format!("{path}:5: skipped: directive SecAuditEngine is not supported"),
        format!("{path}:3: rule 3 skipped: @rx: "),
        format!("{path}: skipped 3 of 4 SecRule and SecAction directives and 1 other directives"),
    ];
    assert_eq!(lines.len(), expected.len(), "{lines:#?}");
    for (line, expected) in lines.iter().zip(&expected) {
        assert!(line.starts_with(expected), "{line}\n{expected}");
    }

    // Nothing is kept of a file that does not load.
    assert!(RuleFiles::default().get(&path, |_| ()).is_err());
    fs::write(&path, "SecAction \"id:1,phase:1,pass\"\n").unwrap();
    let mut files = RuleFiles::default();
    files.get(&path, |line| panic!("{line}")).unwrap();
}

#[test]
fn the_rule_engine_mode_is_said_once_at_load() {
    let dir = directory("mode");
    let on = "only detect for now: no request is refused";
    let off = "SecRuleEngine Off: no rule of this file runs";
    for (name, text, expected) in [
        ("unset", "", None),
        ("detect", "SecRuleEngine DetectionOnly\n", None),
        ("on", "SecRuleEngine On\n", Some(on)),
        (
            "both",
            "SecRuleEngine On\nSecAction \"id:1,phase:1,pass,ctl:ruleEngine=On\"\n",
            Some(on),
        ),
        (
            "ctl",
            "SecAction \"id:1,phase:1,pass,ctl:ruleEngine=On\"\n",
            Some(on),
        ),
        ("off", "SecRuleEngine On\nSecRuleEngine Off\n", Some(off)),
    ] {
        let path = write(&dir, &format!("{name}.conf"), text);
        let mut files = RuleFiles::default();
        let mut lines = Vec::new();
        for _ in 0..2 {
            files
                .get(&path, |line| lines.push(line.to_owned()))
                .unwrap();
        }
        assert_eq!(
            lines.len(),
            usize::from(expected.is_some()),
            "{name}: {lines:#?}"
        );
        if let Some(expected) = expected {
            assert!(lines[0].starts_with(&format!("{path}: ")), "{lines:#?}");
            assert!(lines[0].ends_with(expected), "{lines:#?}");
        }
    }
}

#[test]
fn errors_have_a_place_and_no_control_characters() {
    let dir = directory("errors");
    let get = |path: &str| RuleFiles::default().get(path, |_| ()).unwrap_err();
    let path = write(&dir, "main.conf", "\nSecRule ARGS\n");
    assert!(get(&path).starts_with(&format!("{path}:2: ")));

    let missing = get(&format!("/none/\n\x1b[31m{}", "x".repeat(5000)));
    assert!(
        missing.starts_with("cannot read /none/\\n\\u{1b}[31mxxx"),
        "{missing}"
    );
    assert!(missing.len() < 600, "{missing}");

    write(
        &dir,
        "main.conf",
        &format!("Include \"none\x1b{}\"\n", "y".repeat(5000)),
    );
    let missing = get(&path);
    assert!(
        missing.starts_with(&format!("{path}:1: cannot include none")),
        "{missing}"
    );
    assert!(
        missing.len() < 1000 && !missing.contains(char::is_control),
        "{missing}"
    );
}

#[test]
fn a_level_takes_what_it_does_not_set_from_the_level_above() {
    let dir = directory("inherit");
    let rules = |name| {
        let path = write(&dir, name, "SecAction \"id:1,phase:1,pass\"\n");
        RuleFiles::default().get(&path, |_| ()).unwrap()
    };
    let (outer, inner) = (rules("outer.conf"), rules("inner.conf"));
    let at = |on, rules: Option<&Arc<_>>| Location {
        switch: Some(Switch::new(on, "nginx.conf", 7)),
        rules: rules.cloned(),
    };
    let on = |location: &Location| location.switch.as_ref().map(|switch| switch.on);
    let above = at(true, Some(&outer));

    let mut unset = Location::default();
    unset.inherit(&above).unwrap();
    assert_eq!(on(&unset), Some(true));
    assert!(Arc::ptr_eq(unset.rules.as_ref().unwrap(), &outer));

    let mut off = at(false, None);
    off.inherit(&above).unwrap();
    assert_eq!(on(&off), Some(false));

    let mut own = Location {
        switch: None,
        rules: Some(Arc::clone(&inner)),
    };
    own.inherit(&above).unwrap();
    assert_eq!(on(&own), Some(true));
    assert!(Arc::ptr_eq(own.rules.as_ref().unwrap(), &inner));

    // Nothing set anywhere, and rules without a switch: both are off.
    Location::default().inherit(&Location::default()).unwrap();
    let mut only_rules = Location {
        switch: None,
        rules: Some(inner),
    };
    only_rules.inherit(&Location::default()).unwrap();
    assert_eq!(on(&only_rules), None);

    // On without rules names the directive, also when it is inherited.
    let error = at(true, None).inherit(&Location::default()).unwrap_err();
    assert!(error.contains("nginx.conf:7"), "{error}");
    assert_eq!(Location::default().inherit(&at(true, None)), Err(error));
}

#[test]
fn text_for_the_log_is_escaped_and_cut() {
    assert_eq!(shown("a b/\u{e9}", 10), "a b/\u{e9}");
    assert_eq!(
        shown("a\nb\r\t\0\x1b\x7f\u{85}\u{2028}", 100),
        "a\\nb\\r\\t\\u{0}\\u{1b}\\u{7f}\\u{85}\\u{2028}"
    );
    assert_eq!(shown("12345", 5), "12345");
    assert_eq!(shown("123456", 5), "12345...");
    // Never half a character or half an escape.
    assert_eq!(shown("1234\u{e9}", 5), "1234...");
    assert_eq!(shown("1234\n", 5), "1234...");
    assert_eq!(shown("", 0), "");
}
