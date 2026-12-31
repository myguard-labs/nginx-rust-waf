// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! A few requests with the pinned OWASP CRS at paranoia levels 1 to 4, against the rules
//! that report in libmodsecurity 3.0.19 and its anomaly scores. The cases are in
//! `vectors/transaction-crs`; FORMAT there describes the file. The CRS is in the directory
//! in `WAF_CRS_DIR`. Without that variable nothing is checked, and the test says so.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Engine, Event, Flag, Limits, Transaction};

const VECTORS: &str = include_str!("vectors/transaction-crs/crs.tv");

#[derive(Debug, Default)]
struct Case {
    name: &'static str,
    request: [&'static str; 3],
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
    levels: Vec<Level>,
}

#[derive(Clone, Debug, Default)]
struct Level {
    level: u8,
    ids: Vec<u64>,
    skipped: Vec<u64>,
    /// `None` for a variable that is not set.
    tx: Vec<(&'static str, Option<&'static str>)>,
}

fn numbers(text: &str) -> Vec<u64> {
    let ids = text.split_whitespace();
    ids.map(|id| id.parse().expect("an id")).collect()
}

/// `\r`, `\n` and `\\` stand for CR, LF and a backslash.
fn unescape(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut escaped = text.bytes();
    while let Some(byte) = escaped.next() {
        bytes.push(match byte {
            b'\\' => match escaped.next() {
                Some(b'r') => b'\r',
                Some(b'n') => b'\n',
                Some(b'\\') => b'\\',
                other => panic!("escape {other:?}"),
            },
            byte => byte,
        });
    }
    bytes
}

fn cases() -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        if kind == "case" {
            cases.push(Case {
                name: rest,
                ..Case::default()
            });
            continue;
        }
        let case = cases.last_mut().expect("a case first");
        match kind {
            "kind" => {}
            "request" => {
                let parts: Vec<_> = rest.split(' ').collect();
                case.request = parts.try_into().expect("three parts");
            }
            "header" => case.headers.push(rest.split_once(' ').expect("a value")),
            "body" => case.body = unescape(rest),
            "level" => case.levels.push(Level {
                level: rest.parse().expect("a level"),
                ..Level::default()
            }),
            _ => {
                let level = case.levels.last_mut().expect("a level first");
                match kind {
                    "ids" => level.ids = numbers(rest),
                    "skipped" => level.skipped = numbers(rest),
                    "is" => {
                        let (name, value) = rest.split_once(" [").expect("a value");
                        let value = value.strip_suffix(']').expect("a value");
                        level.tx.push((name, Some(value)));
                    }
                    "no" => level.tx.push((rest, None)),
                    _ => panic!("line {line:?}"),
                }
            }
        }
    }
    cases
}

/// The CRS in memory. `None` when there is nothing to test with.
fn crs() -> Option<MemoryLoader> {
    let Some(root) = std::env::var_os("WAF_CRS_DIR") else {
        // Not `eprintln`: the test runner would hide it.
        let note = b"WAF_CRS_DIR is not set: NOTHING was checked with the CRS\n";
        std::io::stderr().write_all(note).unwrap();
        return None;
    };
    let root = Path::new(&root);
    let read = |name: &str| {
        let bytes = std::fs::read(root.join(name));
        bytes.unwrap_or_else(|error| panic!("{}: {error}", root.join(name).display()))
    };
    let mut files = MemoryLoader::new();
    files.insert("crs-setup.conf.example", read("crs-setup.conf.example"));
    for entry in std::fs::read_dir(root.join("rules")).expect("the rules directory") {
        let name = entry.expect("a file").file_name();
        let name = format!("rules/{}", name.to_str().expect("UTF-8"));
        let bytes = read(&name);
        files.insert(name, bytes);
    }
    Some(files)
}

/// The rule set of FORMAT at one paranoia level, and the ids that the loader left out.
fn engine(files: &MemoryLoader, level: u8) -> (Arc<Engine>, Vec<u64>) {
    let config = format!(
        "SecRuleEngine DetectionOnly\n\
         SecRequestBodyAccess On\n\
         Include crs-setup.conf.example\n\
         SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level={level}\"\n\
         Include rules/*.conf\n"
    );
    let first = Source {
        name: "main.conf".into(),
        bytes: config.as_bytes().into(),
    };
    let loaded = load(first, files, &Support::crs(), &LoadLimits::default());
    let loaded = loaded.unwrap_or_else(|error| panic!("{error}"));
    let skipped = loaded.report.skips.iter().filter_map(|skip| skip.id);
    let skipped = skipped.collect();
    let program = Program::new(loaded.rules);
    assert_eq!(program.refused(), []);
    (Arc::new(Engine::new(program, Limits::default())), skipped)
}

fn run(engine: Arc<Engine>, case: &Case) -> Transaction {
    let [method, target, version] = case.request;
    let head = Head {
        method: method.as_bytes(),
        target: target.as_bytes(),
        protocol: &[b"HTTP/", version.as_bytes()].concat(),
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let headers = case.headers.iter();
    let headers = headers.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let mut transaction = Transaction::new(engine, &head, headers);
    transaction.request_headers();
    transaction.request_body(&case.body);
    transaction
}

/// What is different from the vector, one per line.
fn differences(transaction: &Transaction, expected: &Level) -> String {
    let mut ids = Vec::new();
    for event in transaction.events() {
        if let Event::Rule(message) = event {
            ids.push(message.id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    let mut found = String::new();
    let missing = expected.ids.iter().filter(|id| !ids.contains(id));
    let missing: Vec<_> = missing.collect();
    let extra = ids.iter().filter(|id| !expected.ids.contains(id));
    let extra: Vec<_> = extra.collect();
    if !missing.is_empty() || !extra.is_empty() {
        writeln!(found, "  missing {missing:?}, extra {extra:?}").unwrap();
    }
    for &(name, value) in &expected.tx {
        let ours = transaction.tx(name.as_bytes());
        if ours != value.map(str::as_bytes) {
            let ours = ours.map(String::from_utf8_lossy);
            writeln!(found, "  TX:{name} is {ours:?}, not {value:?}").unwrap();
        }
    }
    for flag in Flag::ALL {
        if transaction.has(*flag) && flag.left_out() {
            writeln!(found, "  has {flag:?}").unwrap();
        }
    }
    found
}

#[test]
fn crs_requests_give_the_result_of_the_reference() {
    let Some(files) = crs() else { return };
    let cases = cases();
    assert_eq!(cases.len(), 25);
    let mut failed = String::new();
    for level in 1..=4 {
        let (engine, left_out) = engine(&files, level);
        for case in &cases {
            assert_eq!(case.levels.len(), 4, "{}", case.name);
            let expected = &case.levels[usize::from(level) - 1];
            assert_eq!(expected.level, level, "{}", case.name);
            // The engine cannot report a rule that it does not have, and no other.
            let gone = |id: &u64| left_out.contains(id);
            assert!(!expected.ids.iter().any(gone), "{}", case.name);
            assert!(expected.skipped.iter().all(gone), "{}", case.name);

            let transaction = run(engine.clone(), case);
            let found = differences(&transaction, expected);
            if !found.is_empty() {
                write!(failed, "{}, level {level}\n{found}", case.name).unwrap();
            }
        }
    }
    assert!(failed.is_empty(), "\n{failed}");
}

/// The comparison must see one id that is wrong, in either direction.
#[test]
fn a_changed_id_is_a_difference() {
    let Some(files) = crs() else { return };
    let cases = cases();
    let case = cases.iter().find(|case| !case.levels[0].ids.is_empty());
    let case = case.expect("a case that a rule reports on");
    let transaction = run(engine(&files, 1).0, case);
    let mut changed = case.levels[0].clone();
    assert_eq!(differences(&transaction, &changed), "");
    // Not an id of the case.
    changed.ids[0] = changed.ids.iter().max().expect("an id") + 1;
    let found = differences(&transaction, &changed);
    assert!(found.contains("missing [") && found.contains("extra ["));
    assert!(!found.contains("[]"), "{found}");
}
