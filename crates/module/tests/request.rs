// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The parts of the request handler that do not need nginx: the request line and the log line.

#[path = "../src/event.rs"]
mod event;
#[path = "../src/request_line.rs"]
mod request_line;

use std::sync::Arc;

use event::{Escaped, Line, is_body_error};
use request_line::RequestLine;
use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{self, Engine, Transaction};

#[test]
fn a_request_line_has_three_parts() {
    let cases: [(&[u8], [&[u8]; 3]); 9] = [
        (b"GET /a?b=c HTTP/1.1", [b"GET", b"/a?b=c", b"HTTP/1.1"]),
        (b"GET   /a   HTTP/1.0  ", [b"GET", b"/a", b"HTTP/1.0"]),
        (
            b"GET http://h/a HTTP/1.1",
            [b"GET", b"http://h/a", b"HTTP/1.1"],
        ),
        (b"GET /a", [b"GET", b"/a", b"HTTP/0.9"]),
        // nginx refuses these two, but an error page can bring them here.
        (b"GET /a b c HTTP/1.1", [b"GET", b"/a b c", b"HTTP/1.1"]),
        (b"GET /a b", [b"GET", b"/a b", b"HTTP/0.9"]),
        (b"\x16\x03\xff", [b"\x16\x03\xff", b"", b"HTTP/0.9"]),
        (b"  ", [b"", b"", b"HTTP/0.9"]),
        (b"", [b"", b"", b"HTTP/0.9"]),
    ];
    for (line, [method, target, protocol]) in cases {
        let expected = RequestLine {
            method,
            target,
            protocol,
        };
        assert_eq!(RequestLine::new(line), expected);
    }
}

#[test]
fn a_field_cannot_end_itself_or_its_line() {
    let escaped = |text: &[u8], max| Escaped { text, max }.to_string();
    assert_eq!(escaped(b"a b/%", 5), "a b/%");
    assert_eq!(
        escaped(b"\"] [id \"9\"]\n\\\0\x1b\x7f\xe9", 100),
        r#"\"] [id \"9\"]\n\\\x00\x1b\x7f\xe9"#
    );
    // Cut before what does not fit, never in the middle of an escape.
    assert_eq!(escaped(b"123456", 5), "12345...");
    assert_eq!(escaped(b"1234\0", 5), "1234...");
    assert_eq!(escaped(b"", 0), "");
}

/// The lines for a request with these rules, each with whether it is about a body error.
fn events(rules: &str, target: &[u8], limits: transaction::Limits) -> Vec<(String, bool)> {
    let first = Source {
        name: "rules.conf".into(),
        bytes: rules.as_bytes().into(),
    };
    let loaded = load(
        first,
        &MemoryLoader::default(),
        &Support::crs(),
        &Limits::default(),
    )
    .unwrap();
    let engine = Arc::new(Engine::new(Program::new(loaded.rules), limits));
    let head = Head {
        method: b"GET",
        target,
        protocol: b"HTTP/1.1",
        remote_addr: b"192.0.2.1",
        unique_id: b"0",
    };
    let mut transaction = Transaction::new(Arc::clone(&engine), &head, []);
    transaction.request_headers();
    transaction.request_body(&[]);
    let rules = engine.program().rules();
    let events = transaction.events().iter();
    let line = |event| {
        let line = Line {
            event,
            rules,
            uri: target,
        };
        (line.to_string(), is_body_error(event, rules))
    };
    events.map(line).collect()
}

fn lines(rules: &str, target: &[u8], limits: transaction::Limits) -> Vec<String> {
    let events = events(rules, target, limits).into_iter();
    events.map(|(line, _)| line).collect()
}

#[test]
fn a_line_has_the_rule_and_the_texts() {
    let rules = "SecRule ARGS \"@rx attack\" \
         \"id:7,phase:2,pass,log,msg:'in %{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}'\"\n\
         SecRule REQUEST_METHOD \"@streq GET\" \"id:8,phase:2,pass,log\"\n";
    let limits = transaction::Limits::default();
    assert_eq!(
        lines(rules, b"/?a%22]=attack%0a", limits),
        [
            r#"rule matched [id "7"] [msg "in ARGS:a\"]"] [data "attack\n"] [uri "/?a%22]=attack%0a"]"#,
            r#"rule matched [id "8"] [uri "/?a%22]=attack%0a"]"#,
        ]
    );

    let cut = transaction::Limits { text: 2, ..limits };
    let lines = lines(rules, b"/?a=attack", cut);
    let flag = r#"not inspected in full [flag "waf_text_limit"] [rule "7"] [uri "/?a=attack"]"#;
    assert!(lines.iter().any(|line| line == flag), "{lines:#?}");
}

#[test]
fn an_error_of_the_body_is_told_apart() {
    let rules = "SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:2,phase:2,pass,log\"\n\
         SecRule ARGS \"@rx attack\" \"id:3,phase:2,pass,log\"\n\
         SecRule ARGS|REQBODY_ERROR_MSG \"@rx attack\" \"id:4,phase:2,pass,log\"\n\
         SecAction \"id:5,phase:2,pass,log,msg:'no targets'\"\n\
         SecRule REQBODY_PROCESSOR_ERROR \"!@eq 0\" \"id:6,phase:2,pass,log\"\n\
         SecRule REQBODY_PROCESSOR_ERROR_MSG \"@rx .\" \"id:7,phase:2,pass,log\"\n";
    assert_eq!(
        events(rules, b"/?a=attack", transaction::Limits::default()),
        [
            (
                r#"not inspected in full [flag "waf_body_error"] [uri "/?a=attack"]"#.into(),
                true
            ),
            (r#"rule matched [id "2"] [uri "/?a=attack"]"#.into(), true),
            (r#"rule matched [id "3"] [uri "/?a=attack"]"#.into(), false),
            (r#"rule matched [id "4"] [uri "/?a=attack"]"#.into(), false),
            (
                r#"rule matched [id "5"] [msg "no targets"] [uri "/?a=attack"]"#.into(),
                false
            ),
            (r#"rule matched [id "6"] [uri "/?a=attack"]"#.into(), true),
            (r#"rule matched [id "7"] [uri "/?a=attack"]"#.into(), true),
        ]
    );
}
