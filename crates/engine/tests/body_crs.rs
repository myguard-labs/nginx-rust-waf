// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `conf/waf-base.conf` and the pinned OWASP CRS on every body type, against what
//! libmodsecurity 3.0.19 reports with its own base rules; the cases are in
//! `vectors/body-crs`. Then the ways a backend can read a request in another way, on the
//! transaction, where `body_*.rs` does not show them through the parser.
//!
//! The CRS is in the directory in `WAF_CRS_DIR`. Without that variable nothing is checked
//! with it, and the tests say so.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Engine, Event, Flag, Limits, Transaction};

const BASE: &str = include_str!("../../../conf/waf-base.conf");
const VECTORS: &str = include_str!("vectors/body-crs/crs.tv");

#[derive(Debug, Default)]
struct Case {
    name: &'static str,
    kind: &'static str,
    request: [&'static str; 3],
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
    levels: Vec<Level>,
}

#[derive(Debug, Default)]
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

/// `\r`, `\n`, `\\` and `\xHH` stand for one byte.
fn unescape(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        bytes.push(match byte {
            b'\\' => match rest.next() {
                Some(b'r') => b'\r',
                Some(b'n') => b'\n',
                Some(b'\\') => b'\\',
                Some(b'x') => {
                    let hex = [rest.next().expect("hex"), rest.next().expect("hex")];
                    u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).expect("hex")
                }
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
            "kind" => case.kind = rest,
            "request" => {
                let parts: Vec<_> = rest.split(' ').collect();
                case.request = parts.try_into().expect("three parts");
            }
            "header" => case.headers.push(rest.split_once(' ').expect("a value")),
            "body" => case.body.extend(unescape(rest)),
            "repeat" => {
                let (count, text) = rest.split_once(' ').expect("a text");
                let count = count.parse().expect("a count");
                case.body.extend(unescape(text).repeat(count));
            }
            "expect" => {}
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

/// The CRS and the base file in memory. `None` when there is no CRS.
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
    files.insert("waf-base.conf", BASE.as_bytes().to_vec());
    files.insert("crs-setup.conf.example", read("crs-setup.conf.example"));
    for entry in std::fs::read_dir(root.join("rules")).expect("the rules directory") {
        let name = entry.expect("a file").file_name();
        let name = format!("rules/{}", name.to_str().expect("UTF-8"));
        let bytes = read(&name);
        files.insert(name, bytes);
    }
    Some(files)
}

/// The engine for `config`, and the ids that the loader left out.
fn engine(config: &str, files: &MemoryLoader) -> (Arc<Engine>, Vec<u64>) {
    let first = Source {
        name: "main.conf".into(),
        bytes: config.as_bytes().into(),
    };
    let loaded = load(first, files, &Support::crs(), &LoadLimits::default());
    let loaded = loaded.unwrap_or_else(|error| panic!("{error}"));
    let skips = &loaded.report.skips;
    let skipped = skips.iter().filter_map(|skip| skip.id).collect();
    let program = Program::new(loaded.rules);
    assert_eq!(program.refused(), []);
    (Arc::new(Engine::new(program, Limits::default())), skipped)
}

fn crs_engine(files: &MemoryLoader, base: bool, level: u8) -> (Arc<Engine>, Vec<u64>) {
    let base = if base { "Include waf-base.conf\n" } else { "" };
    let config = format!(
        "{base}Include crs-setup.conf.example\n\
         SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level={level}\"\n\
         Include rules/*.conf\n"
    );
    engine(&config, files)
}

fn run(
    engine: Arc<Engine>,
    request: [&str; 3],
    headers: &[(&str, &str)],
    body: &[u8],
) -> Transaction {
    let [method, target, version] = request;
    let head = Head {
        method: method.as_bytes(),
        target: target.as_bytes(),
        protocol: &[b"HTTP/", version.as_bytes()].concat(),
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let headers = headers.iter();
    let headers = headers.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let mut transaction = Transaction::new(engine, &head, headers);
    transaction.request_headers();
    transaction.request_body(body);
    transaction
}

/// The ids of the rules that reported, sorted, each once.
fn ids(transaction: &Transaction) -> Vec<u64> {
    let events = transaction.events().iter();
    let mut ids: Vec<u64> = events
        .filter_map(|event| match event {
            Event::Rule(message) => Some(message.id),
            Event::Flag { .. } => None,
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// What says that something was left out or could not be read.
fn expected_flags(case: &Case) -> Vec<Flag> {
    match case.name {
        name if name.starts_with("1001 arguments") => vec![Flag::ArgumentsLimit],
        "malformed json"
        | "cut off json"
        | "malformed xml"
        | "cut off xml"
        | "malformed multipart"
        | "cut off multipart" => vec![Flag::BodyError],
        _ => Vec::new(),
    }
}

#[test]
fn the_base_file_loads_without_a_skip() {
    let mut files = MemoryLoader::new();
    files.insert("waf-base.conf", BASE.as_bytes().to_vec());
    let first = Source {
        name: "main.conf".into(),
        bytes: b"Include waf-base.conf\n".as_slice().into(),
    };
    let loaded = load(first, &files, &Support::crs(), &LoadLimits::default());
    let loaded = loaded.unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(loaded.report.skips.len(), 0, "{:?}", loaded.report.skips);
    assert_eq!(loaded.report.counts.sec_rule, 16);
    assert_eq!(Program::new(loaded.rules).refused(), []);
}

#[test]
fn crs_reports_what_the_reference_reports_on_every_body_type() {
    let Some(files) = crs() else { return };
    let cases = cases();
    assert_eq!(cases.len(), 43);
    let engines = [1, 2, 3, 4].map(|level| crs_engine(&files, true, level));
    let mut failures = String::new();
    for case in &cases {
        let levels: Vec<_> = case.levels.iter().map(|level| level.level).collect();
        let all: &[u8] = if case.kind == "limit" {
            &[1]
        } else {
            &[1, 2, 3, 4]
        };
        assert_eq!(levels, all, "{}", case.name);
        for expected in &case.levels {
            let (engine, skipped) = &engines[usize::from(expected.level) - 1];
            assert!(expected.ids.iter().all(|id| !skipped.contains(id)));
            assert!(expected.skipped.iter().all(|id| skipped.contains(id)));
            let transaction = run(engine.clone(), case.request, &case.headers, &case.body);
            let mut found = String::new();
            let ours = ids(&transaction);
            let mut wanted = expected.ids.clone();
            // The one known difference, as in `vectors/body/known-differences`: 3.0.19 drops
            // the arguments of a form over the limit without REQBODY_ERROR. The engine sets
            // the error that 3.0.19 sets for JSON and multipart.
            if case.name == "1001 arguments, form" {
                assert!(!wanted.contains(&200_002));
                wanted.push(200_002);
                wanted.sort_unstable();
            }
            if ours != wanted {
                writeln!(found, "  ids {ours:?}, not {wanted:?}").unwrap();
            }
            for &(name, value) in &expected.tx {
                let ours = transaction.tx(name.as_bytes());
                if ours != value.map(str::as_bytes) {
                    let ours = ours.map(String::from_utf8_lossy);
                    writeln!(found, "  TX:{name} is {ours:?}, not {value:?}").unwrap();
                }
            }
            let flags: Vec<_> = Flag::ALL
                .iter()
                .copied()
                .filter(|&flag| flag.left_out() && transaction.has(flag))
                .collect();
            if flags != expected_flags(case) {
                writeln!(found, "  flags {flags:?}").unwrap();
            }
            // A form has no body error in 3.0.19 either: CRS 920240 reports it.
            let urlencoded = case.name.ends_with("form") && case.kind == "error";
            if transaction.has(Flag::UrlEncoded) != urlencoded {
                writeln!(found, "  UrlEncoded is not {urlencoded}").unwrap();
            }
            if !found.is_empty() {
                let (name, level) = (case.name, expected.level);
                writeln!(failures, "{name}, level {level}:\n{found}").unwrap();
            }
        }
    }
    assert!(failures.is_empty(), "\n{failures}");
}

#[test]
fn json_and_xml_are_only_parsed_with_the_base_file() {
    let Some(files) = crs() else { return };
    let (with, _) = crs_engine(&files, true, 1);
    let (without, _) = crs_engine(&files, false, 1);
    let cases = cases();
    for name in ["sqli in a json body", "sqli in a xml body"] {
        let case = cases
            .iter()
            .find(|case| case.name == name)
            .expect("the case");
        let sqli = |engine: &Arc<Engine>| {
            let transaction = run(engine.clone(), case.request, &case.headers, &case.body);
            ids(&transaction).contains(&942_100)
        };
        assert!(sqli(&with), "{name}");
        assert!(!sqli(&without), "{name}");
    }
}

/// One request with the base file and `rules`, which report what they see.
fn probe(
    rules: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (Vec<u64>, Transaction) {
    let mut files = MemoryLoader::new();
    files.insert("waf-base.conf", BASE.as_bytes().to_vec());
    let (engine, skipped) = engine(&format!("Include waf-base.conf\n{rules}\n"), &files);
    assert_eq!(skipped, [0_u64; 0]);
    let request = ["POST", target, "1.1"];
    let transaction = run(engine, request, headers, body.as_bytes());
    (ids(&transaction), transaction)
}

fn see(targets: &str, operator: &str) -> String {
    format!(r#"SecRule {targets} "{operator}" "id:1,phase:2,pass,log""#)
}

#[test]
fn a_leading_tab_capitals_and_parameters_do_not_switch_a_parser_off() {
    for (content_type, body, target) in [
        ("\tApplication/JSON ; x=1", r#"{"a":"attack"}"#, "ARGS"),
        ("\t TEXT/XML;x=1", "<a>attack</a>", "XML:/*"),
        ("\tApplication/Soap+XML; x=1", "<a>attack</a>", "XML:/*"),
    ] {
        let headers = [("Content-Type", content_type)];
        let (ids, _) = probe(&see(target, "@streq attack"), "/", &headers, body);
        assert_eq!(ids, [1], "{content_type:?}");
    }
}

#[test]
fn xml_attributes_can_be_excluded_too() {
    let headers = [("Content-Type", "application/xml")];
    let body = r#"<a b="attack">text</a>"#;
    for (targets, seen) in [
        ("XML:/*|XML://@*", vec![1]),
        ("XML:/*|XML://@*|!XML://@*", vec![]),
    ] {
        let rules = see(targets, "@streq attack");
        assert_eq!(probe(&rules, "/", &headers, body).0, seen, "{targets}");
    }
}

#[test]
fn control_characters_around_the_equals_sign_do_not_hide_a_cookie() {
    for cookie in [
        "a\t=attack",
        "a=\x0battack",
        "a\x0c=\tattack",
        "a\x01=attack",
    ] {
        let rules = see("REQUEST_COOKIES", "@contains attack");
        let (ids, _) = probe(&rules, "/", &[("Cookie", cookie)], "");
        assert_eq!(ids, [1], "{cookie:?}");
    }
}

#[test]
fn the_query_is_read_of_an_absolute_target_and_of_one_without_a_path() {
    for target in [
        "http://h/p?a=attack",
        "http://h?a=attack",
        "p?a=attack",
        "?a=attack",
    ] {
        let (ids, _) = probe(&see("ARGS_GET:a", "@streq attack"), target, &[], "");
        // The base file refuses a target without a path, as 3.0.19 recommends.
        let expected: &[u64] = if target.starts_with('?') {
            &[1, 200_017]
        } else {
            &[1]
        };
        assert_eq!(ids, expected, "{target}");
    }
}

#[test]
fn a_stray_character_does_not_empty_a_base64_value() {
    // "attack" and then a character that base64 does not have.
    let rules = r#"SecRule ARGS:a "@beginsWith att" "id:1,phase:2,pass,log,t:none,t:base64Decode""#;
    let (ids, _) = probe(rules, "/?a=YXR0YWNr!", &[], "");
    assert_eq!(ids, [1]);
}

#[test]
fn every_one_of_adjacent_comments_is_replaced() {
    let rules = r#"SecRule ARGS:a "@streq a  b" "id:1,phase:2,pass,log,t:none,t:replaceComments""#;
    let (ids, _) = probe(rules, "/?a=a/*x*//*y*/b", &[], "");
    assert_eq!(ids, [1]);
}
