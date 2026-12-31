// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Request-side behaviour that the SecLang specification describes, with the results of
//! libmodsecurity 3.0.19 in `vectors/spec-profiles`; FORMAT there describes the files.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Engine, Event, Limits, Transaction};

const VECTORS: &str = include_str!("vectors/spec-profiles/profiles.tv");
const DIFFERENCES: &str = include_str!("vectors/spec-profiles/known-differences");

#[derive(Debug, Default)]
struct Case<'a> {
    name: &'a str,
    rules: String,
    request: [&'a str; 3],
    headers: Vec<(&'a str, &'a str)>,
    body: Cow<'a, str>,
    ids: Option<&'a str>,
}

fn cases() -> Vec<Case<'static>> {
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
            "rule" => {
                case.rules.push_str(rest);
                case.rules.push('\n');
            }
            "request" => {
                let parts: Vec<_> = rest.split(' ').collect();
                case.request = parts.try_into().expect("three parts");
            }
            "header" => case.headers.push(rest.split_once(' ').expect("a value")),
            "body" => case.body = rest.into(),
            "body-crlf" => case.body = rest.replace("\\r\\n", "\r\n").into(),
            "ids" => case.ids = Some(line),
            _ => panic!("line {line:?}"),
        }
    }
    cases
}

/// The "ids" line that the engine gives for a case.
fn run(case: &Case<'_>) -> String {
    let rules = format!("SecRuleEngine On\nSecRequestBodyAccess On\n{}", case.rules);
    let source = Source {
        name: "main.conf".into(),
        bytes: rules.into_bytes().into(),
    };
    let loaded = load(
        source,
        &MemoryLoader::default(),
        &Support::crs(),
        &LoadLimits::default(),
    );
    let loaded = loaded.unwrap_or_else(|error| panic!("{}: {error}", case.name));
    let report = loaded.report;
    assert_eq!(
        report.skipped_rules(),
        0,
        "{}: {:?}",
        case.name,
        report.skips
    );
    let program = Program::new(loaded.rules);
    assert_eq!(program.refused().len(), 0, "{}", case.name);
    let engine = Arc::new(Engine::new(program, Limits::default()));

    let [method, target, version] = case.request;
    let head = Head {
        method: method.as_bytes(),
        target: target.as_bytes(),
        protocol: &[b"HTTP/", version.as_bytes()].concat(),
        remote_addr: b"127.0.0.1",
        unique_id: b"id",
    };
    let headers = case.headers.iter();
    let headers = headers.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let mut transaction = Transaction::new(engine, &head, headers);
    transaction.request_headers();
    transaction.request_body(case.body.as_bytes());

    let mut ids = Vec::new();
    for event in transaction.events() {
        if let Event::Rule(message) = event
            && !ids.contains(&message.id)
        {
            ids.push(message.id);
        }
    }
    ids.iter()
        .fold("ids".into(), |line, id| format!("{line} {id}"))
}

/// The "ids" line of each case that must differ.
fn known() -> BTreeMap<&'static str, &'static str> {
    let mut known = BTreeMap::new();
    let mut name = None;
    for line in DIFFERENCES.lines().filter(|line| !line.starts_with('#')) {
        if let Some(ids) = line.strip_prefix("    ") {
            known.insert(name.take().expect("a case first"), ids);
        } else {
            let (case, _reason) = line.split_once(" | ").expect("a reason");
            name = Some(case);
        }
    }
    known
}

#[test]
fn specification_cases_report_what_3_0_19_reports() {
    let cases = cases();
    assert!(cases.len() >= 30, "{} cases", cases.len());
    let mut known = known();
    let mut wrong = Vec::new();
    for case in &cases {
        let vector = case.ids.expect("an ids line");
        let expected = match known.remove(case.name) {
            Some(ids) => {
                assert_ne!(ids, vector, "{}: no difference", case.name);
                ids
            }
            None => vector,
        };
        let found = run(case);
        if found != expected {
            wrong.push(format!("{}: {found}, not {expected}", case.name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(known.is_empty(), "no such case: {known:?}");
}
