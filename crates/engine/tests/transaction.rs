// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Whole rule sets on one request, against the results of libmodsecurity 3.0.19 in
//! `vectors/transaction`; FORMAT there describes the files.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use waf_engine::body;
use waf_engine::program::Program;
use waf_engine::request::{self, Head};
use waf_engine::seclang::{
    Limits as LoadLimits, MemoryLoader, Name, Source, Support, Transform, load,
};
use waf_engine::transaction::{Engine, Event, Flag, Limits, Transaction};

const VECTORS: &str = include_str!("vectors/transaction/transaction.tv");
const BASE: &str = include_str!("vectors/base/base.tv");
const DIFFERENCES: &str = include_str!("vectors/transaction/known-differences");

#[derive(Debug, Default)]
struct Case<'a> {
    name: &'a str,
    rules: String,
    /// The files that the rules name.
    data: BTreeMap<&'a str, String>,
    request: [&'a str; 3],
    headers: Vec<(&'a str, &'a str)>,
    body: Cow<'a, str>,
    ids: Vec<u64>,
    /// `None` for a variable that is not set.
    tx: Vec<(&'a str, Option<&'a str>)>,
}

fn cases() -> Vec<Case<'static>> {
    let mut cases: Vec<Case> = Vec::new();
    let lines = VECTORS
        .lines()
        .chain(BASE.lines())
        .filter(|line| !line.starts_with('#'));
    for line in lines {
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
            "data" => {
                let (name, text) = rest.split_once(' ').unwrap_or((rest, ""));
                writeln!(case.data.entry(name).or_default(), "{text}").unwrap();
            }
            "rule" => writeln!(case.rules, "{rest}").unwrap(),
            "request" => {
                let parts: Vec<_> = rest.split(' ').collect();
                case.request = parts.try_into().expect("three parts");
            }
            "header" => case.headers.push(rest.split_once(' ').expect("a value")),
            "body" => case.body = rest.into(),
            "body-crlf" => case.body = rest.replace("\\r\\n", "\r\n").into(),
            "ids" => {
                let ids = rest.split_whitespace();
                case.ids = ids.map(|id| id.parse().expect("an id")).collect();
            }
            "is" => {
                let (name, value) = rest.split_once(" [").expect("a value");
                let value = value.strip_suffix(']').expect("a value");
                case.tx.push((name, Some(value)));
            }
            "no" => case.tx.push((rest, None)),
            _ => panic!("line {line:?}"),
        }
    }
    cases
}

fn engine(rules: &str) -> Arc<Engine> {
    engine_with(rules, Limits::default())
}

fn engine_with(rules: &str, limits: Limits) -> Arc<Engine> {
    engine_from(rules, &MemoryLoader::default(), limits)
}

fn engine_from(rules: &str, files: &MemoryLoader, limits: Limits) -> Arc<Engine> {
    let first = Source {
        name: "main.conf".into(),
        bytes: rules.as_bytes().into(),
    };
    let mut support = Support::crs();
    support
        .transforms
        .insert(Transform::from_name(b"trim").expect("trim"));
    let loaded = load(first, files, &support, &LoadLimits::default());
    let loaded = loaded.unwrap_or_else(|error| panic!("{error}"));
    // A `ctl` that names no rule is reported too, but its rule is there.
    let report = loaded.report;
    assert_eq!(report.skipped_rules(), 0, "{:?}", report.skips);
    Arc::new(Engine::new(Program::new(loaded.rules), limits))
}

fn run(engine: Arc<Engine>, case: &Case<'_>) -> Transaction {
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
    transaction.request_body(case.body.as_bytes());
    transaction
}

/// The ids that reported, each one once.
fn ids(transaction: &Transaction) -> Vec<u64> {
    let mut ids = Vec::new();
    for event in transaction.events() {
        if let Event::Rule(message) = event
            && !ids.contains(&message.id)
        {
            ids.push(message.id);
        }
    }
    ids
}

/// A result as a line of the vectors.
fn ids_line(ids: &[u64]) -> String {
    ids.iter()
        .fold("ids".into(), |line, id| format!("{line} {id}"))
}

fn tx_line(name: &str, value: Option<&[u8]>) -> String {
    match value {
        Some(value) => format!("is {name} [{}]", String::from_utf8_lossy(value)),
        None => format!("no {name}"),
    }
}

/// What is different from the vector: the line that the engine would have there, and the
/// line of the vector.
fn differences(case: &Case<'_>) -> Vec<(String, String)> {
    let files = case.data.iter();
    let files = files.map(|(&name, text)| (name, text.as_str())).collect();
    let engine = engine_from(&case.rules, &files, Limits::default());
    let transaction = run(engine.clone(), case);
    let mut found = Vec::new();
    for refused in engine.program().refused() {
        found.push((format!("refused {refused}"), String::new()));
    }
    found.push((ids_line(&ids(&transaction)), ids_line(&case.ids)));
    for &(name, value) in &case.tx {
        let ours = transaction.tx(name.as_bytes());
        found.push((tx_line(name, ours), tx_line(name, value.map(str::as_bytes))));
    }
    // 3.0.19 has no limits like ours, but does tell of a broken body.
    for flag in Flag::ALL {
        if transaction.has(*flag) && flag.left_out() && *flag != Flag::BodyError {
            found.push((format!("has {flag:?}"), String::new()));
        }
    }
    found.retain(|(ours, reference)| ours != reference);
    found
}

/// The lines of the engine for each case in known-differences.
fn known_differences() -> BTreeMap<&'static str, Vec<&'static str>> {
    let mut known = BTreeMap::new();
    let mut last = None;
    for line in DIFFERENCES.lines().filter(|line| !line.starts_with('#')) {
        if let Some(ours) = line.strip_prefix("    ") {
            let name = last.expect("a case first");
            known.entry(name).or_insert_with(Vec::new).push(ours);
        } else {
            let (name, _) = line.split_once(" | ").expect("a reason");
            assert!(known.insert(name, Vec::new()).is_none(), "twice: {name}");
            last = Some(name);
        }
    }
    known
}

#[test]
fn vectors_give_the_result_of_the_reference() {
    let mut known = known_differences();
    let cases = cases();
    let mut failed = String::new();
    for case in &cases {
        let found = differences(case);
        let listed = known.remove(case.name);
        if listed.as_ref().is_some_and(Vec::is_empty) {
            writeln!(failed, "{}\n  no line that differs", case.name).unwrap();
        }
        let listed = listed.unwrap_or_default();
        if !found.iter().map(|(ours, _)| ours).eq(&listed) {
            writeln!(failed, "{}\n  known: {listed:?}", case.name).unwrap();
            for (ours, reference) in found {
                writeln!(failed, "  {ours}\n    3.0.19: {reference}").unwrap();
            }
        }
    }
    assert!(failed.is_empty(), "\n{failed}");
    assert!(known.is_empty(), "no such case: {known:?}");
    assert_eq!(cases.len(), 337);
}

fn request<'a>(rules: &str, header: &'a str) -> Case<'a> {
    Case {
        rules: rules.into(),
        request: ["GET", "/", "1.1"],
        headers: vec![("x-a", header)],
        ..Case::default()
    }
}

/// Three vectors for this use `t:trim`, which the engine does not have.
#[test]
fn multi_match_inspects_each_different_value() {
    let rules = r#"SecRule REQUEST_HEADERS:x-a "@rx ^(?i:a ?b)$" "id:1,phase:2,pass,log,t:none,t:lowercase,t:removeWhitespace,multiMatch,setvar:tx.n=+1,setvar:tx.all=%{tx.all}[%{MATCHED_VAR}]""#;
    for (value, n, all) in [
        ("A B", "3", "[A B][a b][ab]"),
        ("AB", "2", "[AB][ab]"),
        ("a b", "2", "[a b][ab]"),
        ("ab", "1", "[ab]"),
    ] {
        let case = request(rules, value);
        let transaction = run(engine(rules), &case);
        assert_eq!(transaction.tx(b"n"), Some(n.as_bytes()), "{value}");
        assert_eq!(transaction.tx(b"all"), Some(all.as_bytes()), "{value}");
    }
}

/// The message is made when the whole chain has matched, and that of the first link wins.
#[test]
fn a_chain_reports_the_message_of_its_first_link() {
    let last = r#"SecRule REQUEST_HEADERS:x-a "@rx b" "msg:'last %{MATCHED_VAR}',logdata:'data %{tx.n}',setvar:tx.n=2""#;
    for (msg, expected) in [
        (
            "msg:'first %{MATCHED_VAR_NAME}',",
            "first REQUEST_HEADERS:x-a",
        ),
        ("", "last ab"),
    ] {
        let first = format!(
            r#"SecRule REQUEST_METHOD "@streq GET" "id:7,phase:1,pass,log,{msg}setvar:tx.n=1,chain""#
        );
        let rules = format!("{first}\n{last}\n");
        let transaction = run(engine(&rules), &request(&rules, "ab"));
        let [Event::Rule(message)] = transaction.events() else {
            panic!("one message, not {:?}", transaction.events());
        };
        assert_eq!((message.id, message.link), (7, 0));
        assert_eq!(String::from_utf8_lossy(&message.msg), expected);
        assert_eq!(String::from_utf8_lossy(&message.logdata), "data 2");
    }
}

/// As in 3.0.19, but once for each rule, and the caller can see that it has "nolog".
#[test]
fn multi_match_reports_a_rule_with_nolog() {
    let rules = r#"SecRule ARGS "@rx a" "id:1,phase:1,pass,nolog,multiMatch,t:lowercase,setvar:tx.n=+1,msg:'one'"
        SecRule ARGS "@rx a" "id:2,phase:1,pass,log,multiMatch"
        SecRule ARGS "@rx a" "id:3,phase:1,pass,nolog"
        SecRule ARGS "@rx a" "id:4,phase:1,pass,nolog,chain"
        SecRule ARGS "@rx b" "multiMatch"
        SecRule ARGS "@rx a" "id:5,phase:1,pass,nolog,multiMatch,chain"
        SecRule ARGS "@rx z" "t:none""#;
    let transaction = get(rules, Limits::default(), "a=aB&b=ab");
    let reported = transaction.events().iter().map(|event| match event {
        Event::Rule(message) => (message.id, message.log, &*message.msg),
        Event::Flag { .. } => panic!("{event:?}"),
    });
    let reported: Vec<_> = reported.collect();
    let expected: [(u64, bool, &[u8]); 3] = [(1, false, b"one"), (2, true, b""), (4, false, b"")];
    assert_eq!(reported, expected);
    // Two results for the first value, one for the second.
    assert_eq!(transaction.tx(b"n"), Some(&b"3"[..]));
}

/// One request with `rules` and `limits`. The query can be long, so it is not in a `Case`.
fn get(rules: &str, limits: Limits, query: &str) -> Transaction {
    let target = format!("/?{query}");
    let case = Case {
        request: ["GET", &target, "1.1"],
        ..Case::default()
    };
    run(engine_with(rules, limits), &case)
}

fn text(value: Option<&[u8]>) -> Option<String> {
    value.map(|value| String::from_utf8_lossy(value).into_owned())
}

/// The flags that have an event, in order, with the link.
fn flag_events(transaction: &Transaction) -> Vec<(Flag, Option<usize>)> {
    let flags = transaction.events().iter().filter_map(|event| match event {
        Event::Flag { flag, link } => Some((*flag, *link)),
        Event::Rule(_) => None,
    });
    flags.collect()
}

/// Rules, a query, and the TX variables after it.
type Order<'a> = (&'a str, &'a str, &'a [(&'a str, Option<&'a str>)]);

#[test]
fn rules_links_and_values_run_in_order() {
    let cases: [Order; 8] = [
        (
            "the setvar of a starter stays when the chain fails",
            "a=1",
            &[("one", Some("1")), ("two", None)],
        ),
        (
            "a score is added for each value that matches",
            "a=x&b=y&c=x&d=x",
            &[("score", Some("15"))],
        ),
        (
            "a group that took no part leaves TX.1",
            "a=old&b=new",
            &[("1", Some("old")), ("0", Some("new"))],
        ),
        (
            "a marker directly after the jump skips nothing",
            "a=1",
            &[("after", Some("1"))],
        ),
        (
            "without the marker the rest of the phase is skipped",
            "a=1",
            &[("rest", None), ("next", Some("1"))],
        ),
        (
            "the next link reads MATCHED_VARS",
            "a=ab&b=b&c=ac",
            &[
                ("found", Some("[MATCHED_VARS:ARGS:a=ab]")),
                ("n", Some("2")),
            ],
        ),
        (
            "a rule that does not match leaves TX",
            "a=1",
            &[("one", None), ("0", None), ("kept", Some("1"))],
        ),
        (
            "a skipped setvar does not run later",
            "a=1",
            &[("skipped", None), ("after", Some("1"))],
        ),
    ];
    let rules = [
        r#"SecRule ARGS:a "@streq 1" "id:1,phase:1,pass,setvar:tx.one=1,chain"
           SecRule ARGS:a "@streq 2" "setvar:tx.two=1""#,
        r#"SecAction "id:1,phase:1,pass,setvar:tx.critical=5"
           SecRule ARGS "@streq x" "id:2,phase:1,pass,setvar:tx.score=+%{tx.critical}""#,
        r#"SecRule ARGS:a "@rx (o.*)" "id:1,phase:1,pass,capture"
           SecRule ARGS:b "@rx (o.*)?new" "id:2,phase:1,pass,capture""#,
        r#"SecRule ARGS:a "@streq 1" "id:1,phase:1,pass,skipAfter:END"
           SecMarker END
           SecAction "id:2,phase:1,pass,setvar:tx.after=1""#,
        r#"SecRule ARGS:a "@streq 1" "id:1,phase:1,pass,skipAfter:NONE"
           SecAction "id:2,phase:1,pass,setvar:tx.rest=1"
           SecAction "id:3,phase:2,pass,setvar:tx.next=1""#,
        r#"SecRule ARGS "@beginsWith a" "id:1,phase:1,pass,setvar:tx.n=+1,chain"
           SecRule MATCHED_VARS "@endsWith b" "chain,setvar:tx.found=[%{MATCHED_VAR_NAME}=%{MATCHED_VAR}]"
           SecRule MATCHED_VAR_NAME "@streq MATCHED_VARS:ARGS:a" "t:none""#,
        r#"SecAction "id:1,phase:1,pass,setvar:tx.kept=1"
           SecRule ARGS "@rx ^(2)" "id:2,phase:1,pass,capture,setvar:tx.one=1,setvar:!tx.kept""#,
        r#"SecRule ARGS:a "@streq 1" "id:1,phase:1,pass,skipAfter:END"
           SecAction "id:2,phase:1,pass,setvar:tx.skipped=1"
           SecMarker END
           SecAction "id:3,phase:1,pass,setvar:tx.after=1""#,
    ];
    for ((name, query, expected), rules) in cases.into_iter().zip(rules) {
        let transaction = get(rules, Limits::default(), query);
        for (variable, value) in expected {
            let ours = text(transaction.tx(variable.as_bytes()));
            assert_eq!(ours.as_deref(), *value, "{name}: {variable}");
        }
    }
}

#[test]
fn group_zero_capture_survives_misses_and_negation() {
    let rules = r#"SecRule ARGS:a "@rx a+" "id:1,phase:1,pass,capture"
        SecRule ARGS:b "@rx z+" "id:2,phase:1,pass,capture"
        SecRule ARGS:b "!@rx z+" "id:3,phase:1,pass,capture""#;
    let transaction = get(rules, Limits::default(), "a=baaa&b=bbb");
    assert_eq!(transaction.tx(b"0"), Some(&b"aaa"[..]));
}

/// Each limit at its edge, where nothing is told, and one over.
#[test]
fn a_limit_is_told_when_it_is_passed() {
    let default = Limits::default;
    let message = |msg: &str| {
        format!(r#"SecAction "id:1,phase:1,pass,log,msg:'{msg}',logdata:'%{{ARGS.a}}'""#)
    };
    let three = r#"SecRule ARGS:a "@rx ." "id:1,phase:1,pass,log"
        SecRule ARGS:b "@rx ." "id:2,phase:1,pass,log"
        SecRule ARGS:c "@rx ." "id:3,phase:1,pass,log""#;
    let count = r#"SecRule ARGS "@streq x" "id:1,phase:1,pass,setvar:tx.n=+1""#;
    let matched = r#"SecRule ARGS "@streq x" "id:1,phase:1,pass,chain"
        SecRule &MATCHED_VARS "!@rx (.)" "capture""#;
    let long = r#"SecRule ARGS "@streq x" "id:1,phase:1,pass""#;
    let (text_5, text_6) = (message("12345"), message("123456"));
    let [edge_100, over_100] = [100, 101].map(|length| format!("a={}", "y".repeat(length)));
    let cases = [
        (
            Flag::MatchesLimit,
            count,
            Limits {
                matches: 3,
                ..default()
            },
            "a=x&b=x&c=x",
            "a=x&b=x&c=x&d=x",
            ("n", Some("3")),
        ),
        (
            // One value, and each different result of it.
            Flag::MatchesLimit,
            r#"SecRule ARGS "@rx ^(?i:a ?b)$" "id:1,phase:1,pass,nolog,multiMatch,t:none,t:lowercase,t:removeWhitespace,setvar:tx.n=+1""#,
            Limits {
                matches: 2,
                ..default()
            },
            "a=a+b",
            "a=A+B",
            ("n", Some("2")),
        ),
        (
            Flag::EventsLimit,
            three,
            Limits {
                events: 2,
                ..default()
            },
            "a=1&b=1",
            "a=1&b=1&c=1",
            ("n", None),
        ),
        (
            // "ARGS:a" and "x" are 7 bytes.
            Flag::MatchedVarsLimit,
            matched,
            Limits {
                matched: 14,
                ..default()
            },
            "a=x&b=x",
            "a=x&b=x&c=x",
            ("1", Some("2")),
        ),
        (
            Flag::WorkLimit,
            long,
            Limits {
                work: 100,
                ..default()
            },
            &edge_100,
            &over_100,
            ("n", None),
        ),
        (
            // The value once for the operator and once for MATCHED_VARS.
            Flag::WorkLimit,
            r#"SecRule ARGS "@beginsWith y" "id:1,phase:1,pass,nolog,setvar:tx.n=+1""#,
            Limits {
                work: 200,
                ..default()
            },
            &edge_100,
            &over_100,
            ("n", None),
        ),
        (
            // The value, what the macro needs (one value was looked at) and its result.
            Flag::WorkLimit,
            r#"SecRule ARGS "@streq %{ARGS.a}b" "id:1,phase:1,pass,nolog""#,
            Limits {
                work: 100 + 108 + 101,
                ..default()
            },
            &edge_100,
            &over_100,
            ("n", None),
        ),
        (
            Flag::TextLimit,
            &text_5,
            Limits {
                text: 5,
                ..default()
            },
            "a=12345",
            "a=123456",
            ("n", None),
        ),
        (
            Flag::TextLimit,
            &text_6,
            Limits {
                text: 6,
                ..default()
            },
            "a=1",
            "a=1234567",
            ("n", None),
        ),
    ];
    for (flag, rules, limits, edge, over, (name, value)) in cases {
        let read = format!(
            "{rules}\nSecRule TX:{} \"@eq 1\" \"id:9,phase:2,pass,setvar:tx.told=1\"",
            flag.name()
        );
        let transaction = get(&read, limits, edge);
        assert_eq!(flag_events(&transaction), [], "{flag:?}");
        assert_eq!(transaction.tx(b"told"), None, "{flag:?}");
        let transaction = get(&read, limits, over);
        let events = flag_events(&transaction);
        assert_eq!(events.len(), 1, "{flag:?}: {events:?}");
        assert_eq!(events[0].0, flag);
        assert!(events[0].1.is_some());
        assert_eq!(transaction.tx(b"told"), Some(&b"1"[..]), "{flag:?}");
        assert_eq!(
            text(transaction.tx(name.as_bytes())).as_deref(),
            value,
            "{flag:?}"
        );
    }
}

/// Limits and flags of the head reach the rules of phase 1, those of the body only phase 2.
#[test]
fn flags_of_the_request_reach_the_rules() {
    const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
    const PARTS: (&str, &str) = ("Content-Type", "multipart/form-data; boundary=b");
    let default = Limits::default;
    let head = |change: fn(&mut request::Limits)| {
        let mut limits = default();
        change(&mut limits.request);
        limits
    };
    let in_body = |change: fn(&mut body::Limits)| {
        let mut limits = default();
        change(&mut limits.body);
        limits
    };
    let arguments = head(|limits| limits.arguments = 1);
    let file = "--b\r\nContent-Disposition: form-data; name=f; filename=a; filename*=UTF-8''b\r\n\r\nx\r\n--b--\r\n";
    let json = r#"SecAction "id:1,phase:1,pass,ctl:requestBodyProcessor=JSON""#;
    let xml = r#"SecAction "id:1,phase:1,pass,ctl:requestBodyProcessor=XML""#;
    type Row<'a> = (Flag, &'a str, Limits, &'a str, (&'a str, &'a str), &'a str);
    let rows: [Row; 22] = [
        (Flag::ArgumentsLimit, "", arguments, "/?a=1&b=2", FORM, ""),
        (Flag::ArgumentsLimit, "", arguments, "/", FORM, "a=1&b=2"),
        (Flag::ArgumentsLimit, "", arguments, "/?a=1", FORM, "b=2"),
        (Flag::ArgumentsLimit, json, arguments, "/", FORM, "[1,2]"),
        (
            Flag::CookiesLimit,
            "",
            head(|limits| limits.cookies = 1),
            "/",
            ("Cookie", "a=1; b=2"),
            "",
        ),
        (
            Flag::HeadersLimit,
            "",
            head(|limits| limits.headers = 0),
            "/",
            FORM,
            "",
        ),
        (
            Flag::BytesLimit,
            "",
            head(|limits| limits.bytes = 100),
            "/?a=12345678901234567890123456789012345678901234567890",
            FORM,
            "",
        ),
        (
            Flag::InboundData,
            "",
            in_body(|limits| limits.no_files = 2),
            "/",
            FORM,
            "a=1",
        ),
        (
            Flag::BuiltLimit,
            json,
            in_body(|limits| limits.built = 1),
            "/",
            FORM,
            r#"{"a":1}"#,
        ),
        (
            Flag::DepthLimit,
            json,
            in_body(|limits| limits.depth = 1),
            "/",
            FORM,
            "[[1]]",
        ),
        (Flag::BodyError, json, default(), "/", FORM, "[1,"),
        (Flag::BodyError, xml, default(), "/", FORM, "<a>"),
        (
            Flag::XmlAttributesLimit,
            xml,
            in_body(|limits| limits.xml_attributes = 1),
            "/",
            FORM,
            r#"<a b="1" c="2"/>"#,
        ),
        (
            Flag::XmlInternalDtd,
            xml,
            default(),
            "/",
            FORM,
            "<!DOCTYPE a []><a/>",
        ),
        (
            Flag::XmlExternalDtd,
            xml,
            default(),
            "/",
            FORM,
            r#"<!DOCTYPE a SYSTEM "b"><a/>"#,
        ),
        (
            Flag::XmlVersion,
            xml,
            default(),
            "/",
            FORM,
            r#"<?xml version="1.1"?><a/>"#,
        ),
        (
            Flag::XmlEncoding,
            xml,
            default(),
            "/",
            FORM,
            r#"<?xml version="1.0" encoding="none"?><a/>"#,
        ),
        (Flag::UrlEncoded, "", default(), "/", FORM, "a=%zz"),
        (Flag::Fragment, "", default(), "/a#b", FORM, ""),
        (
            Flag::JsonDuplicateKey,
            json,
            default(),
            "/",
            FORM,
            r#"{"a":1,"a":2}"#,
        ),
        (
            Flag::DataBefore,
            "",
            default(),
            "/",
            PARTS,
            "x\r\n--b--\r\n",
        ),
        (Flag::FilenameMismatch, "", default(), "/", PARTS, file),
    ];
    for (flag, rules, limits, target, header, body) in rows {
        let name = flag.name();
        let read = format!(
            r#"{rules}
            SecRule TX:{name} "@eq 1" "id:8,phase:1,pass,setvar:tx.early=1"
            SecRule TX:{name} "@eq 1" "id:9,phase:2,pass,setvar:tx.told=1""#
        );
        let case = Case {
            request: ["POST", target, "1.1"],
            headers: vec![header],
            body: body.into(),
            ..Case::default()
        };
        let transaction = run(engine_with(&read, limits), &case);
        assert_eq!(transaction.tx(b"told"), Some(&b"1"[..]), "{flag:?}");
        // Only the rows without a body have the flag from the head.
        let early = body.is_empty().then_some(&b"1"[..]);
        assert_eq!(transaction.tx(b"early"), early, "{flag:?}");
        let events = flag_events(&transaction);
        let expected = match flag {
            // The document is refused.
            Flag::XmlInternalDtd | Flag::XmlVersion | Flag::XmlEncoding => {
                vec![(Flag::BodyError, None)]
            }
            _ if flag.left_out() => vec![(flag, None)],
            _ => vec![],
        };
        assert_eq!(events, expected, "{flag:?}");
    }
}

#[test]
fn a_rule_can_read_that_there_is_a_second_content_type() {
    let read =
        r#"SecRule TX:waf_duplicate_content_type "@eq 1" "id:8,phase:1,pass,setvar:tx.told=1""#;
    let form = ("Content-Type", "application/x-www-form-urlencoded");
    for (headers, told) in [(vec![form], None), (vec![form, form], Some(&b"1"[..]))] {
        let case = Case {
            request: ["POST", "/", "1.1"],
            headers,
            ..Case::default()
        };
        let transaction = run(engine_with(read, Limits::default()), &case);
        assert_eq!(transaction.tx(b"told"), told);
        assert_eq!(flag_events(&transaction), []);
    }
}

/// A store that is full keeps the old value, and the flag still has a place in it.
#[test]
fn a_full_tx_store_is_told() {
    let rules = r#"SecAction "id:1,phase:1,pass,setvar:tx.a=old"
        SecRule ARGS:b "@rx ." "id:2,phase:1,pass,setvar:tx.a=%{MATCHED_VAR}"
        SecRule TX:waf_tx_limit "@eq 1" "id:3,phase:1,pass,chain"
        SecRule TX:a "@streq old" "setvar:tx.a=told""#;
    let limits = Limits {
        tx: 4096,
        ..Limits::default()
    };
    let transaction = get(rules, limits, &format!("b={}", "x".repeat(30)));
    assert_eq!(flag_events(&transaction), []);
    assert_eq!(transaction.tx(b"a"), Some("x".repeat(30).as_bytes()));
    let transaction = get(rules, limits, &format!("b={}", "x".repeat(4096)));
    assert_eq!(flag_events(&transaction), [(Flag::TxLimit, Some(1))]);
    assert_eq!(transaction.tx(b"a"), Some(&b"told"[..]));
}

/// Also when it is full of small variables, and has no place for one more name.
#[test]
fn a_tx_store_without_a_place_is_told() {
    let rules = r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=old"
        SecRule ARGS "@rx ." "id:2,phase:1,pass,nolog,setvar:tx.%{MATCHED_VAR}=1"
        SecRule TX:waf_tx_limit "@eq 1" "id:3,phase:1,pass,nolog,setvar:tx.a=told""#;
    let limits = Limits {
        tx: 4096,
        ..Limits::default()
    };
    let many: String = (0..500).map(|n| format!("a=v{n}&")).collect();
    let transaction = get(rules, limits, &many);
    assert_eq!(flag_events(&transaction), [(Flag::TxLimit, Some(1))]);
    assert_eq!(transaction.tx(b"v0"), Some(&b"1"[..]));
    assert_eq!(transaction.tx(b"v499"), None);
    assert_eq!(transaction.tx(b"waf_tx_limit"), Some(&b"1"[..]));
    assert_eq!(transaction.tx(b"a"), Some(&b"told"[..]));
}

/// What the body is like has a place in a full store too, so that a rule can see it.
#[test]
fn a_full_tx_store_has_a_place_for_the_flags_of_the_body() {
    const JSON: &str = "application/json";
    let limits = Limits {
        tx: 4096,
        ..Limits::default()
    };
    let many: String = (0..500).map(|n| format!("a=v{n}&")).collect();
    let target = format!("/?{many}");
    for (flag, kind, body) in [
        (Flag::JsonDuplicateKey, JSON, r#"{"a":"1","a":"2"}"#),
        (
            Flag::BoundaryQuoted,
            r#"multipart/form-data; boundary="b""#,
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n",
        ),
    ] {
        let rules = format!(
            r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=old"
            SecRule REQUEST_HEADERS:Content-Type "@streq {JSON}" "id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
            SecRule ARGS "@rx ." "id:3,phase:1,pass,nolog,setvar:tx.%{{MATCHED_VAR}}=1"
            SecRule TX:{} "@eq 1" "id:4,phase:2,pass,nolog,setvar:tx.a=told""#,
            flag.name()
        );
        let case = Case {
            request: ["POST", &target, "1.1"],
            headers: vec![("Content-Type", kind)],
            body: body.into(),
            ..Case::default()
        };
        let transaction = run(engine_with(&rules, limits), &case);
        assert!(transaction.has(Flag::TxLimit), "{flag:?}");
        assert!(transaction.has(flag), "{flag:?}");
        assert_eq!(transaction.tx(b"a"), Some(&b"told"[..]), "{flag:?}");
    }
}

/// Whoever reads the body can stop before its end. The rules can see that, and the log too.
#[test]
fn a_body_that_was_cut_is_told() {
    let engine = engine(r#"SecRule TX:waf_inbound_data_error "@eq 1" "id:1,phase:2,pass""#);
    for cut in [false, true] {
        let head = Head {
            method: b"POST",
            target: b"/",
            protocol: b"HTTP/1.1",
            remote_addr: b"192.0.2.1",
            unique_id: b"id",
        };
        let none: [(&[u8], &[u8]); 0] = [];
        let mut transaction = Transaction::new(Arc::clone(&engine), &head, none);
        transaction.request_headers();
        if cut {
            transaction.body_cut();
        }
        transaction.request_body(b"a=1");
        let events = if cut {
            vec![(Flag::InboundData, None)]
        } else {
            vec![]
        };
        assert_eq!(flag_events(&transaction), events);
        assert_eq!(ids(&transaction), if cut { vec![1] } else { vec![] });
    }
}

/// `@detectSQLi` gives up on this value. That is no match, also not with "!", but not
/// silent, and each link says it.
#[test]
fn a_value_that_is_not_read_to_its_end_is_told() {
    let rules = r#"SecRule ARGS "@detectSQLi" "id:1,phase:1,pass,setvar:tx.n=+1"
        SecRule ARGS "!@detectSQLi" "id:2,phase:1,pass,setvar:tx.n=+1""#;
    let transaction = get(
        rules,
        Limits::default(),
        &format!("a={0}&b={0}", "DIV.".repeat(4096)),
    );
    let events = [(Flag::Incomplete, Some(0)), (Flag::Incomplete, Some(1))];
    assert_eq!(flag_events(&transaction), events);
    assert_eq!(transaction.tx(b"waf_incomplete"), Some(&b"1"[..]));
    assert_eq!(transaction.tx(b"n"), None);
}

/// Copies that a request makes large and the rules make many: each kind stops at the work
/// limit, is reported, and a score can still be added after it.
#[test]
fn copies_count_as_work() {
    const LINKS: usize = 500;
    // 200 variables of 100 bytes, or 200 matches in MATCHED_VARS. The first is longer.
    let many: String = (0..200)
        .map(|n| format!("v{n}={}&", "x".repeat(if n == 0 { 1000 } else { 100 })))
        .collect();
    let store = r#"SecRule ARGS "@rx ." "id:1,phase:1,pass,nolog,setvar:tx.%{MATCHED_VAR_NAME}=%{MATCHED_VAR}""#;
    let end = r#"SecAction "id:2,phase:2,pass,setvar:tx.critical=5"
        SecAction "id:3,phase:2,pass,setvar:tx.score=+%{tx.critical}"
        SecRule TX:score "@ge 5" "id:4,phase:2,pass,log"
        SecRule &TX "@lt 200" "id:5,phase:2,pass,nolog,setvar:tx.few=1""#;
    let limits = Limits {
        work: 200_000,
        ..Limits::default()
    };
    for rule in [
        r#"SecRule TX "@streq no" "id:ID,phase:1,pass,nolog""#,
        r#"SecRule &TX "@eq 0" "id:ID,phase:1,pass,nolog""#,
        r#"SecRule &TX:ARGS:v0 "@eq 0" "id:ID,phase:1,pass,nolog""#,
        r#"SecRule TX:/no$/ "@streq no" "id:ID,phase:1,pass,nolog""#,
        r#"SecRule ARGS:v0 "@rx ." "id:ID,phase:1,pass,nolog,setvar:tx.a=%{ARGS.v0}%{ARGS.v1}""#,
        r#"SecRule ARGS:v0 "@rx ." "id:ID,phase:1,pass,nolog,setvar:tx.%{ARGS.v0}%{ARGS.v1}=1""#,
        r#"SecRule ARGS:v0 "@streq %{ARGS.v1}%{ARGS.v2}" "id:ID,phase:1,pass,nolog""#,
        r#"SecRule ARGS "@rx ." "id:ID,phase:1,pass,nolog,chain"
           SecRule MATCHED_VARS "@streq no""#,
    ] {
        let rules = |links: usize| {
            let repeated = (0..links).map(|n| rule.replace("ID", &(n + 100).to_string()));
            let repeated: Vec<_> = repeated.collect();
            format!("{store}\n{}\n{end}", repeated.join("\n"))
        };
        let transaction = get(&rules(1), limits, &many);
        assert_eq!(flag_events(&transaction), [], "{rule}");
        let transaction = get(&rules(LINKS), limits, &many);
        let events = flag_events(&transaction);
        assert_eq!(events.len(), 1, "{rule}: {events:?}");
        // Not in the first rule, which every request here has.
        assert_eq!(events[0].0, Flag::WorkLimit, "{rule}");
        assert!(events[0].1 > Some(1), "{rule}: {events:?}");
        assert_eq!(ids(&transaction).last(), Some(&4), "{rule}");
        assert_eq!(transaction.tx(b"score"), Some(&b"5"[..]), "{rule}");
        // A count that is not whole is not inspected.
        assert_eq!(transaction.tx(b"few"), None, "{rule}");
    }
}

/// The search for the value of a macro is work too: 8 for each argument that it looks at.
/// What it took is gone, also when it was too much. So it cannot be done again for each value.
#[test]
fn a_search_for_a_macro_counts_as_work() {
    let many: String = (0..100).map(|n| format!("v{n}=1&")).collect();
    let end = r#"SecRule ARGS:long "@rx ^x+$" "id:2,phase:1,pass,nolog,setvar:tx.n=1""#;
    for rule in [
        r#"SecRule REQUEST_METHOD "@streq %{ARGS.no}" "id:1,phase:1,pass,nolog""#,
        r#"SecRule REQUEST_METHOD "@streq a%{ARGS.no}" "id:1,phase:1,pass,nolog""#,
        r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=%{ARGS.no}""#,
        r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.a%{ARGS.no}=1""#,
    ] {
        // 101 arguments, and then a value of 100 bytes for the operator and MATCHED_VARS.
        for (work, told, n) in [
            (808 + 200, false, Some(&b"1"[..])),
            (808 + 199, true, None),
            (807, true, None),
        ] {
            let limits = Limits {
                work,
                ..Limits::default()
            };
            let query = format!("{many}long={}", "x".repeat(100));
            let transaction = get(&format!("{rule}\n{end}"), limits, &query);
            assert_eq!(transaction.has(Flag::WorkLimit), told, "{rule} {work}");
            assert_eq!(transaction.tx(b"n"), n, "{rule} {work}");
        }
    }
}

/// A key regex that cannot read a long name leaves the value out. The count is then not
/// whole, and is not inspected.
#[test]
fn a_count_without_a_name_that_was_not_read_is_not_inspected() {
    let name = "n".repeat(70);
    let args = r#"SecRule &ARGS:/^n/ "@eq 0" "id:1,phase:1,pass,nolog,setvar:tx.none=1"
        SecRule &ARGS:/^n/ "@eq 1" "id:2,phase:1,pass,nolog,setvar:tx.one=1""#;
    let tx = r#"SecRule ARGS_NAMES "@unconditionalMatch" "id:1,phase:1,pass,nolog,setvar:tx.%{MATCHED_VAR}=1"
        SecRule &TX:/^n+$/ "@eq 0" "id:2,phase:1,pass,nolog,setvar:tx.none=1"
        SecRule &TX:/^n+$/ "@eq 1" "id:3,phase:1,pass,nolog,setvar:tx.one=1""#;
    // Each count of ARGS reads the name once. Rule 1 of TX takes 4 times the name and 8: as
    // value for the operator, as name and value for MATCHED_VARS, and to build the new name.
    // Each count of TX takes it twice: for the copy and for the regex.
    for (rules, enough, short) in [(args, 140, 69), (tx, 288 + 280, 288 + 139)] {
        let limits = |work| Limits {
            work,
            ..Limits::default()
        };
        let transaction = get(rules, limits(enough), &format!("{name}=1"));
        assert_eq!(flag_events(&transaction), [], "{rules}");
        assert_eq!(transaction.tx(b"none"), None, "{rules}");
        assert_eq!(transaction.tx(b"one"), Some(&b"1"[..]), "{rules}");
        let transaction = get(rules, limits(short), &format!("{name}=1"));
        assert_eq!(flag_events(&transaction).len(), 1, "{rules}");
        assert!(transaction.has(Flag::WorkLimit), "{rules}");
        assert_eq!(transaction.tx(b"none"), None, "{rules}");
        assert_eq!(transaction.tx(b"one"), None, "{rules}");
    }
}

/// A count or an exclusion that is whole does not hide that an earlier value of its link was
/// not.
#[test]
fn what_was_left_out_before_a_count_or_an_exclusion_is_told() {
    let limits = Limits {
        work: 99,
        ..Limits::default()
    };
    for targets in ["ARGS|&ARGS:b", "ARGS:a|&ARGS:b", "ARGS|!ARGS:/^z/"] {
        let rules =
            format!(r#"SecRule {targets} "@streq 1" "id:1,phase:1,pass,nolog,setvar:tx.n=1""#);
        let transaction = get(&rules, limits, &format!("a={}&b=1", "x".repeat(100)));
        let events = [(Flag::WorkLimit, Some(0))];
        assert_eq!(flag_events(&transaction), events, "{targets}");
        assert_eq!(transaction.tx(b"n"), Some(&b"1"[..]), "{targets}");
    }
}

/// A match that does not count, since its value cannot be kept, leaves no captures.
#[test]
fn a_match_that_was_too_much_work_captures_nothing() {
    let rules = r#"SecRule ARGS "@rx ^(x)x+$" "id:1,phase:1,pass,nolog,capture,setvar:tx.n=+1"
        SecRule TX:1 "@streq x" "id:2,phase:1,pass,nolog,setvar:tx.seen=1""#;
    // The operator reads the value and MATCHED_VARS copies it.
    for (work, told, value) in [(200, false, Some(&b"1"[..])), (199, true, None)] {
        let limits = Limits {
            work,
            ..Limits::default()
        };
        let transaction = get(rules, limits, &format!("a={}", "x".repeat(100)));
        assert_eq!(transaction.has(Flag::WorkLimit), told, "{work}");
        assert_eq!(transaction.tx(b"n"), value, "{work}");
        assert_eq!(transaction.tx(b"seen"), value, "{work}");
        assert_eq!(transaction.tx(b"0").is_some(), !told, "{work}");
    }
}

/// An argument that a key regex can take out is not inspected when there is too little work
/// left to read its name: it does not match, and with "!" leaves no captures.
#[test]
fn an_exclusion_that_was_not_read_gives_no_match() {
    let rules = r#"SecRule ARGS|!ARGS:/^n/ "@streq x" "id:1,phase:1,pass,nolog,setvar:tx.n=+1"
        SecRule ARGS|!ARGS:/^n/ "!@rx ^(y)" "id:2,phase:1,pass,nolog,capture,setvar:tx.n=+1""#;
    // Each rule reads the name once. Rule 2 would capture "y".
    for (work, told) in [(140, false), (139, true), (69, true)] {
        let limits = Limits {
            work,
            ..Limits::default()
        };
        for value in ["x", "y"] {
            let query = format!("{}={value}&b=x", "n".repeat(70));
            let transaction = get(rules, limits, &query);
            assert_eq!(transaction.has(Flag::WorkLimit), told, "{work} {value}");
            assert_eq!(transaction.tx(b"n"), Some(&b"2"[..]), "{work} {value}");
            assert_eq!(transaction.tx(b"1"), None, "{work} {value}");
        }
    }
}

/// `rules` on an XML body. Rule 1 selects the parser, as in the CRS.
fn xml(rules: &str, body: &str) -> Transaction {
    let first = r#"SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/xml" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML""#;
    let rules = format!("{first}\n{rules}");
    let case = Case {
        request: ["POST", "/", "1.1"],
        headers: vec![("Content-Type", "text/xml")],
        body: body.into(),
        ..Case::default()
    };
    run(engine(&rules), &case)
}

/// Each target has its own rule, that counts its matches in `TX:text` or `TX:attribute`.
const XML_RULES: &str = r#"
    SecRule ARGS|XML:/* "@rx <script" "id:2,phase:2,pass,log,setvar:tx.text=+1,setvar:tx.name=%{MATCHED_VAR_NAME}"
    SecRule ARGS|XML://@* "@rx <script" "id:3,phase:2,pass,log,setvar:tx.attribute=+1,setvar:tx.name=%{MATCHED_VAR_NAME}"
    SecRule REQBODY_ERROR "@eq 0" "id:4,phase:2,pass,nolog,setvar:tx.whole=1""#;

/// The names and values of the TX variables that [`XML_RULES`] sets.
fn assert_xml(transaction: &Transaction, text: Option<&str>, attribute: Option<&str>, name: &str) {
    for (variable, value) in [
        ("text", text),
        ("attribute", attribute),
        ("name", Some(name)),
        ("whole", Some("1")),
    ] {
        let ours = transaction.tx(variable.as_bytes());
        assert_eq!(ours, value.map(str::as_bytes), "{variable}");
    }
    assert_eq!(flag_events(transaction), []);
}

#[test]
fn an_attack_in_the_text_of_an_xml_body_matches() {
    let transaction = xml(XML_RULES, r#"<a b="script"><c>1</c>&lt;scr<d>ipt></d></a>"#);
    assert_eq!(ids(&transaction), [2]);
    assert_xml(&transaction, Some("1"), None, "XML:/*");
}

#[test]
fn an_attack_in_an_attribute_of_an_xml_body_matches() {
    let body = r#"<a b="ok"><c d="&lt;script>" e='&#60;script'>script</c></a>"#;
    let transaction = xml(XML_RULES, body);
    assert_eq!(ids(&transaction), [3]);
    assert_xml(&transaction, None, Some("2"), "XML://@*");
}

/// By the rule itself, by a later directive and by `ctl`: only the text is left out.
#[test]
fn the_text_of_an_xml_body_can_be_excluded() {
    let body = r#"<a b="&lt;script">&lt;script</a>"#;
    let rule = |targets: &str| {
        format!(
            r#"SecRule {targets} "@rx <script" "id:2,phase:2,pass,log,setvar:tx.n=+1,setvar:tx.name=%{{MATCHED_VAR_NAME}}""#
        )
    };
    let both = rule("XML:/*|XML://@*");
    let transaction = xml(&both, body);
    assert_eq!(transaction.tx(b"n"), Some(&b"2"[..]));
    for rules in [
        rule("XML:/*|XML://@*|!XML:/*"),
        format!("{both}\nSecRuleUpdateTargetById 2 \"!XML:/*\""),
        format!("SecAction \"id:5,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;XML:/*\"\n{both}"),
    ] {
        let transaction = xml(&rules, body);
        assert_eq!(transaction.tx(b"n"), Some(&b"1"[..]), "{rules}");
        assert_eq!(transaction.tx(b"name"), Some(&b"XML://@*"[..]), "{rules}");
    }
}

#[test]
fn two_spellings_of_a_tx_name_are_one_variable_that_reports_as_written() {
    // Both targets of rule 3 and 4 differ only in the spelling, which reports and no
    // exclusion may see.
    let rules = r#"SecAction "id:1,phase:2,pass,log,setvar:tx.MyKey=a"
SecAction "id:2,phase:2,pass,log,setvar:tx.MYKEY=b"
SecRule TX:mykey "@streq b" "id:3,phase:2,pass,log,setvar:'tx.one=%{MATCHED_VAR_NAME}'"
SecRule TX:MYkey "@streq b" "id:4,phase:2,pass,log,setvar:'tx.two=%{MATCHED_VAR_NAME}'"
SecRule TX:/^my/ "@streq b" "id:5,phase:2,pass,log,setvar:'tx.stored=%{MATCHED_VAR_NAME}'"
SecRule &TX:myKEY|!TX:MYKEY "@ge 0" "id:6,phase:2,pass,log"
SecRule REQUEST_METHOD "@streq GET" "id:7,phase:2,pass,log,setvar:'tx.all=%{tx.one} %{tx.two} %{tx.stored}'""#;
    let case = request(rules, "");
    let transaction = run(engine(&case.rules), &case);
    assert_eq!(ids(&transaction), [3, 4, 5, 7]);
    let all = transaction.tx(b"all");
    assert_eq!(all, Some(&b"TX:mykey TX:MYkey TX:MyKey"[..]));
}

#[test]
fn shared_transforms_keep_query_and_form_values_in_order() {
    let rules = r#"SecRule ARGS_GET:v "@streq first" "id:1,phase:1,pass,log,t:lowercase"
SecRule ARGS:v "@streq first" "id:2,phase:1,pass,log,t:lowercase"
SecRule ARGS:v "@rx ^(first|second)$" "id:3,phase:2,pass,log,t:lowercase,capture,setvar:tx.values=%{tx.values}[%{tx.1}]"
SecRule ARGS_POST:v "@streq second" "id:4,phase:2,pass,log,t:lowercase"
SecRule ARGS_GET:v "@streq first" "id:5,phase:2,pass,log,t:lowercase"
"#;
    let case = Case {
        request: ["POST", "/?v=FIRST", "1.1"],
        headers: vec![("Content-Type", "application/x-www-form-urlencoded")],
        body: "v=SECOND&v=First".into(),
        ..Case::default()
    };
    let transaction = run(engine(rules), &case);
    assert_eq!(ids(&transaction), [1, 2, 3, 4, 5]);
    assert_eq!(
        transaction.tx(b"values"),
        Some(&b"[first][second][first]"[..])
    );
}

#[test]
fn repeated_exact_selectors_keep_collection_order_across_phases() {
    let target = format!("/?v=first{}&V=second", "&filler=green".repeat(64));
    let body = format!("V=third{}&v=fourth", "&filler=blue".repeat(64));
    let cookie = format!("Pick=one{}; pICK=two", "; filler=green".repeat(64));
    let mut headers = vec![("X-Filler", "green"); 64];
    headers.splice(0..0, [("X-Pick", "one")]);
    headers.extend([
        ("x-pICK", "two"),
        ("Cookie", cookie.as_str()),
        ("Content-Type", "application/x-www-form-urlencoded"),
    ]);

    let mut rules = String::new();
    let mut id = 100;
    for (phase, var) in [
        (1, "ARGS"),
        (2, "ARGS"),
        (2, "ARGS_GET"),
        (2, "ARGS_POST"),
        (2, "REQUEST_HEADERS"),
        (2, "REQUEST_COOKIES"),
    ] {
        for _ in 0..8 {
            id += 1;
            writeln!(
                rules,
                r#"SecRule &{var}:absent "@eq 0" "id:{id},phase:{phase},pass,nolog""#,
            )
            .unwrap();
        }
    }
    rules.push_str(
        r#"SecRule &ARGS:v "@eq 2" "id:1,phase:1,pass,log"
SecRule &ARGS:v "@eq 4" "id:2,phase:2,pass,log"
SecRule &ARGS_GET:v "@eq 2" "id:3,phase:2,pass,log"
SecRule &ARGS_POST:v "@eq 2" "id:4,phase:2,pass,log"
SecRule &REQUEST_HEADERS:x-pick "@eq 2" "id:5,phase:2,pass,log"
SecRule &REQUEST_COOKIES:pick "@eq 2" "id:6,phase:2,pass,log"
SecRule ARGS:v "@rx ^(first|second|third|fourth)$" "id:7,phase:2,pass,log,capture,setvar:tx.values=%{tx.values}[%{tx.1}]"
SecRule ARGS_NAMES:v "@rx ^([Vv])$" "id:8,phase:2,pass,log,capture,setvar:tx.names=%{tx.names}%{tx.1}"
SecRule REQUEST_HEADERS_NAMES:X-Pick "@rx ^(X-Pick|x-pICK)$" "id:9,phase:2,pass,log,capture,setvar:tx.headers=%{tx.headers}[%{tx.1}]"
SecRule REQUEST_COOKIES_NAMES:Pick "@rx ^(Pick|pICK)$" "id:10,phase:2,pass,log,capture,setvar:tx.cookies=%{tx.cookies}[%{tx.1}]"
SecRule &ARGS:absent "@eq 0" "id:11,phase:2,pass,log"
"#,
    );
    let engine = engine(&rules);
    let case = Case {
        request: ["POST", &target, "1.1"],
        headers,
        body: body.into(),
        ..Case::default()
    };
    let transaction = run(engine, &case);
    assert_eq!(ids(&transaction), (1..=11).collect::<Vec<_>>());
    for (name, value) in [
        ("values", "[first][second][third][fourth]"),
        ("names", "vVVv"),
        ("headers", "[X-Pick][x-pICK]"),
        ("cookies", "[Pick][pICK]"),
    ] {
        assert_eq!(
            transaction.tx(name.as_bytes()),
            Some(value.as_bytes()),
            "{name}"
        );
    }
}

#[test]
fn repeated_exact_selectors_charge_the_same_work_as_scans() {
    let mut rules = String::new();
    for id in 10..18 {
        writeln!(
            rules,
            r#"SecRule &ARGS:absent "@eq 0" "id:{id},phase:1,pass,nolog""#,
        )
        .unwrap();
    }
    rules.push_str(
        r#"SecRule ARGS:pick|&ARGS:pick "@streq 2" "id:1,phase:1,pass,log,setvar:tx.n=1""#,
    );
    let query = format!("Pick={}&pick=green", "x".repeat(100));
    let limits = Limits {
        work: 99,
        ..Limits::default()
    };
    for query in [
        query.clone(),
        format!("{query}{}", "&filler=green".repeat(64)),
    ] {
        let transaction = get(&rules, limits, &query);
        assert_eq!(flag_events(&transaction), [(Flag::WorkLimit, Some(8))]);
        assert_eq!(ids(&transaction), [1]);
        assert_eq!(transaction.tx(b"n"), Some(&b"1"[..]));
    }
}

#[test]
fn coverage_check_debug_and_body_flag_conversions() {
    use waf_engine::transaction::Checks;
    assert_eq!(
        format!("{:?}", Checks::default()),
        "Checks { headers: 0, body: 0 }"
    );
    for (body, transaction) in [
        (body::Flag::JsonNul, Flag::JsonNul),
        (body::Flag::JsonInvalidText, Flag::JsonInvalidText),
        (body::Flag::DuplicatePartHeader, Flag::DuplicatePartHeader),
    ] {
        assert_eq!(Flag::from(body), transaction);
    }
}
