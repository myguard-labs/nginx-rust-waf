// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `conf/waf-base.conf` in blocking mode: an attack that the engine does not see,
//! behind a limit or a parser difference, is refused by a base rule. Every case
//! also runs without the base file, and then it gets through.

use std::sync::Arc;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Engine, Event, Limits, Transaction};

const BASE: &str = include_str!("../../../conf/waf-base.conf");

const ATTACK: &str = "SecRule ARGS|REQUEST_COOKIES|REQUEST_HEADERS:b|REQUEST_HEADERS:c \
    \"@contains attack\" \"id:1,phase:2,deny,status:403,log\"";

fn engine(base: bool, after: &str, limits: Limits) -> Arc<Engine> {
    let mut files = MemoryLoader::new();
    files.insert("waf-base.conf", BASE.as_bytes().to_vec());
    let base = if base { "Include waf-base.conf\n" } else { "" };
    let config = format!("SecRuleEngine On\n{base}{ATTACK}\n{after}\n");
    let first = Source {
        name: "main.conf".into(),
        bytes: config.into_bytes().into(),
    };
    let loaded = load(first, &files, &Support::crs(), &LoadLimits::default());
    let loaded = loaded.unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(loaded.report.skips.len(), 0, "{:?}", loaded.report.skips);
    Arc::new(Engine::new(Program::new(loaded.rules), limits))
}

struct Case<'a> {
    target: &'a str,
    headers: Vec<(&'a str, String)>,
    body: String,
    cut: bool,
}

impl Default for Case<'_> {
    fn default() -> Self {
        Self {
            target: "/",
            headers: Vec::new(),
            body: String::new(),
            cut: false,
        }
    }
}

/// The transaction after both phases, and the rule that refused it.
fn run(engine: Arc<Engine>, case: &Case<'_>) -> (Transaction, Option<u64>) {
    let head = Head {
        method: b"POST",
        target: case.target.as_bytes(),
        protocol: b"HTTP/1.1",
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let headers = case.headers.iter();
    let headers = headers.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let mut transaction = Transaction::new(engine, &head, headers);
    let mut decided = transaction.request_headers().map(|decision| decision.id);
    if case.cut {
        transaction.body_cut();
    }
    let body = transaction.request_body(case.body.as_bytes());
    decided = decided.or(body.map(|decision| decision.id));
    (transaction, decided)
}

/// The ids that reported, and the one that refused.
fn outcome((transaction, decided): (Transaction, Option<u64>)) -> (Vec<u64>, Option<u64>) {
    let events = transaction.events().iter();
    let ids = events
        .filter_map(|event| match event {
            Event::Rule(message) => Some(message.id),
            Event::Flag { .. } => None,
        })
        .collect();
    (ids, decided)
}

/// `id` refuses the case with the base file, and nothing refuses it without.
fn hidden(limits: Limits, case: &Case<'_>, id: u64) {
    let (ids, decided) = outcome(run(engine(true, "", limits), case));
    assert_eq!(decided, Some(id), "{ids:?}");
    let (ids, decided) = outcome(run(engine(false, "", limits), case));
    assert_eq!(decided, None, "{ids:?}");
}

fn small() -> Limits {
    let mut limits = Limits::default();
    limits.request.cookies = 2;
    limits.request.headers = 2;
    limits.request.arguments = 2;
    limits.body.no_files = 64;
    limits
}

fn form(body: &str) -> Case<'_> {
    Case {
        headers: vec![("Content-Type", "application/x-www-form-urlencoded".into())],
        body: body.into(),
        ..Case::default()
    }
}

#[test]
fn an_attack_behind_the_cookie_limit_is_refused() {
    let case = Case {
        headers: vec![("Cookie", "a=1; b=2; c=attack".into())],
        ..Case::default()
    };
    hidden(small(), &case, 200_101);
}

#[test]
fn an_attack_behind_the_header_limit_is_refused() {
    let case = Case {
        headers: vec![("a", "1".into()), ("b", "2".into()), ("c", "attack".into())],
        ..Case::default()
    };
    hidden(small(), &case, 200_102);
}

#[test]
fn an_attack_behind_the_byte_limit_is_refused() {
    let mut limits = Limits::default();
    limits.request.bytes = 120;
    let long = "x".repeat(200);
    let case = Case {
        headers: vec![("a", long), ("b", format!("attack{}", "y".repeat(200)))],
        ..Case::default()
    };
    hidden(limits, &case, 200_103);
}

#[test]
fn an_attack_behind_the_argument_limit_is_refused() {
    // 200002, since the parser of the body fails; 200007 has the number 1000.
    hidden(small(), &form("a=1&b=2&c=attack"), 200_002);
}

#[test]
fn a_body_that_was_cut_is_refused() {
    let mut case = Case {
        headers: vec![("Content-Type", "application/octet-stream".into())],
        body: "harmless".into(),
        ..Case::default()
    };
    case.cut = true;
    hidden(Limits::default(), &case, 200_104);
    // A whole one is only logged: no parser for its type.
    case.cut = false;
    let (ids, decided) = outcome(run(engine(true, "", Limits::default()), &case));
    assert_eq!((ids, decided), (vec![200_105], None));
}

#[test]
fn a_part_header_hiding_a_file_name_is_refused() {
    let body = "--x\r\nContent-Disposition: form-data; name=\"a; filename=s.php; \"\r\n\r\n\
                v\r\n--x--\r\n";
    let case = Case {
        headers: vec![("Content-Type", "multipart/form-data; boundary=x".into())],
        body: body.into(),
        ..Case::default()
    };
    hidden(Limits::default(), &case, 200_016);
}

#[test]
fn two_file_names_that_differ_are_refused() {
    let body = "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"; \
                filename*=UTF-8''b\r\n\r\nv\r\n--x--\r\n";
    let case = Case {
        headers: vec![("Content-Type", "multipart/form-data; boundary=x".into())],
        body: body.into(),
        ..Case::default()
    };
    hidden(Limits::default(), &case, 200_005);
}

#[test]
fn a_raw_fragment_and_a_target_without_a_path_are_refused() {
    for (target, id) in [("/?a=1#attack", 200_009), ("?a=1", 200_017)] {
        let case = Case {
            target,
            ..Case::default()
        };
        hidden(Limits::default(), &case, id);
    }
}

#[test]
fn a_second_content_type_is_refused() {
    let case = Case {
        headers: vec![
            ("Content-Type", "text/plain".into()),
            ("Content-Type", "application/json".into()),
        ],
        ..Case::default()
    };
    hidden(Limits::default(), &case, 200_100);
}

#[test]
fn an_ordinary_request_is_not_refused_at_the_limits() {
    let case = Case {
        headers: vec![
            ("Cookie", "a=1; b=2".into()),
            ("Content-Type", "application/x-www-form-urlencoded".into()),
        ],
        body: "a=1&b=2".into(),
        ..Case::default()
    };
    let (ids, decided) = outcome(run(engine(true, "", small()), &case));
    assert_eq!((ids, decided), (vec![], None));
}

#[test]
fn a_limit_of_the_rules_can_be_refused_after_them() {
    let limits = Limits {
        matches: 1,
        ..Limits::default()
    };
    let case = Case {
        target: "/?a=x&b=y",
        ..Case::default()
    };
    let first = "SecRule ARGS \"@unconditionalMatch\" \"id:3,phase:2,pass,nolog\"";
    let after = "SecRule TX:waf_matches_limit \"@eq 1\" \"id:2,phase:2,deny,status:400,log\"";
    // Without the last rule the second value is left out and nothing refuses.
    let (_, decided) = run(engine(true, first, limits), &case);
    assert_eq!(decided, None);
    let seen = engine(true, &format!("{first}\n{after}"), limits);
    let (transaction, decided) = run(seen, &case);
    assert_eq!(decided, Some(2));
    let told = transaction.events().iter().any(
        |event| matches!(event, Event::Flag { flag, .. } if flag.name() == "waf_matches_limit"),
    );
    assert!(told);
}

#[test]
fn a_body_over_the_limit_is_not_a_processor_error() {
    let after = "SecRuleRemoveById 200002 200104\n\
         SecRule REQBODY_PROCESSOR_ERROR \"@streq 1\" \"id:2,phase:2,pass,log\"\n\
         SecRule REQBODY_PROCESSOR_ERROR \"@streq 0\" \"id:3,phase:2,pass,log\"\n\
         SecRule REQBODY_ERROR \"@eq 1\" \"id:4,phase:2,pass,log\"\n\
         SecRule INBOUND_DATA_ERROR \"@streq 1\" \"id:5,phase:2,pass,log\"";
    let over = format!("a={}", "x".repeat(64));
    let (ids, _) = outcome(run(engine(true, after, small()), &form(&over)));
    // Empty, not "0": the parser did not fail. The parser tells that the body is over.
    assert_eq!(ids, [4, 5]);
    let case = Case {
        headers: vec![("Content-Type", "application/json".into())],
        body: "{".into(),
        ..Case::default()
    };
    let (ids, _) = outcome(run(engine(true, after, small()), &case));
    assert_eq!(ids, [2, 4]);
}

#[test]
fn only_a_body_of_an_unknown_type_is_told() {
    let mut case = Case {
        headers: vec![("Content-Type", "application/octet-stream".into())],
        ..Case::default()
    };
    let (ids, decided) = outcome(run(engine(true, "", Limits::default()), &case));
    assert_eq!((ids, decided), (vec![], None));
    case.body = "attack".into();
    let (ids, decided) = outcome(run(engine(true, "", Limits::default()), &case));
    assert_eq!((ids, decided), (vec![200_105], None));
}

/// The reference vectors cannot hold a bare line feed.
#[test]
fn bare_line_feeds_in_a_multipart_body_are_told() {
    let after = "SecRule MULTIPART_LF_LINE \"@streq 1\" \"id:2,phase:2,pass,log\"\n\
         SecRule MULTIPART_CRLF_LF_LINES \"@streq 1\" \"id:3,phase:2,pass,log\"";
    let part = "--x\nContent-Disposition: form-data; name=a\n\nv\n";
    for (body, expected) in [
        (format!("{part}--x--\n"), &[2][..]),
        (format!("{part}--x--\r\n"), &[2, 3][..]),
    ] {
        let case = Case {
            headers: vec![("Content-Type", "multipart/form-data; boundary=x".into())],
            body,
            ..Case::default()
        };
        let (ids, _) = outcome(run(engine(false, after, Limits::default()), &case));
        assert_eq!(ids, expected, "{}", case.body);
    }
}
