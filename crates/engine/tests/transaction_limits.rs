// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Input far over a limit of one transaction: the limit sets its flag, a rule can read
//! it, what is kept stays at the limit, and the time grows with the input, with the limit
//! and without one. The edges of the limits are in `transaction.rs` and `request.rs`.

mod scaling_support;

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

use scaling_support::scaling;
use waf_engine::program::Program;
use waf_engine::request::{self, Head};
use waf_engine::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Engine, Event, Flag, Limits, Transaction};

/// Far over every limit of items.
const HOSTILE: usize = 100_000;
const FORM: &[u8] = b"application/x-www-form-urlencoded";

type Headers<'a> = Vec<(&'a [u8], &'a [u8])>;

/// `rules`, and a rule that sets `tx.told` when it can read `flag`.
fn engine(rules: &str, flag: Flag, limits: Limits) -> Arc<Engine> {
    let name = flag.name();
    let rules = format!(
        "{rules}\nSecRule TX:{name} \"@eq 1\" \"id:999999,phase:2,pass,nolog,setvar:tx.told=1\""
    );
    let source = Source {
        name: "limits.conf".into(),
        bytes: rules.into_bytes().into(),
    };
    let files = MemoryLoader::default();
    let loaded = load(source, &files, &Support::crs(), &LoadLimits::default());
    let rules = loaded.expect("the rules load").rules;
    Arc::new(Engine::new(Program::new(rules), limits))
}

/// No limit on the number of anything. The limits on bytes and work stay.
fn open() -> Limits {
    Limits {
        request: request::Limits {
            arguments: usize::MAX,
            cookies: usize::MAX,
            headers: usize::MAX,
            ..request::Limits::default()
        },
        matches: usize::MAX,
        events: usize::MAX,
        text: usize::MAX,
        ..Limits::default()
    }
}

fn run(engine: &Arc<Engine>, target: &[u8], headers: &Headers<'_>, body: &[u8]) -> Transaction {
    let head = Head {
        method: b"POST",
        target,
        protocol: b"HTTP/1.1",
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let mut transaction = Transaction::new(Arc::clone(engine), &head, headers.iter().copied());
    transaction.request_headers();
    transaction.request_body(body);
    transaction
}

fn number(transaction: &Transaction, name: &str) -> Option<usize> {
    let value = transaction.tx(name.as_bytes())?;
    Some(std::str::from_utf8(value).unwrap().parse().unwrap())
}

fn told(transaction: &Transaction, flag: Flag) {
    assert!(transaction.has(flag), "{flag:?}");
    assert_eq!(number(transaction, "told"), Some(1), "{flag:?}");
}

fn list(n: usize, separator: &str, item: impl Fn(usize) -> String) -> String {
    (0..n).map(item).collect::<Vec<_>>().join(separator)
}

/// Many times one name, and as many different names.
fn names(i: usize, same: bool) -> String {
    if same { "a".into() } else { format!("a{i}") }
}

fn query(n: usize, same: bool) -> Vec<u8> {
    let pairs = list(n, "&", |i| format!("{}=A+b", names(i, same)));
    format!("/?{pairs}").into_bytes()
}

/// Times `input` with the request that `request` makes of it.
fn linear(
    engine: &Arc<Engine>,
    shape: &str,
    n: usize,
    input: impl Fn(usize) -> Vec<u8>,
    request: impl for<'a> Fn(&'a [u8]) -> (&'a [u8], Headers<'a>, &'a [u8]),
) {
    let time = |bytes: &[u8]| {
        let (target, headers, body) = request(bytes);
        let start = Instant::now();
        let transaction = run(engine, target, &headers, body);
        let spent = start.elapsed();
        // Work that ran out would make the large input look cheap.
        assert!(!transaction.has(Flag::WorkLimit), "{shape}");
        assert!(!transaction.has(Flag::BytesLimit), "{shape}");
        assert!(!transaction.has(Flag::InboundData), "{shape}");
        spent
    };
    if let Err(failure) = scaling(input, n, time) {
        panic!("{shape}: {failure}");
    }
}

fn as_target(bytes: &[u8]) -> (&[u8], Headers<'_>, &[u8]) {
    (bytes, Vec::new(), b"")
}

fn as_form(bytes: &[u8]) -> (&[u8], Headers<'_>, &[u8]) {
    (b"/", vec![(&b"Content-Type"[..], FORM)], bytes)
}

#[test]
fn arguments_far_over_the_limit() {
    let rules = r#"SecRule &ARGS "@ge 0" "id:1,phase:2,pass,nolog,setvar:tx.kept=%{MATCHED_VAR}"
        SecRule ARGS "@rx ." "id:2,phase:2,pass,nolog,setvar:tx.seen=+1""#;
    let flag = Flag::ArgumentsLimit;
    let limit = Limits::default().request.arguments;
    let limited = engine(rules, flag, Limits::default());
    let unlimited = engine(rules, flag, open());
    let form = |n, same| query(n, same).split_off(2);
    for same in [true, false] {
        // A form body has a limit on its bytes too, 128 KiB, so it gets fewer pairs.
        let as_it_came = [
            run(&limited, &query(HOSTILE, same), &Vec::new(), b""),
            run(&limited, b"/", &as_form(b"").1, &form(HOSTILE / 10, same)),
        ];
        for transaction in as_it_came {
            told(&transaction, flag);
            assert_eq!(number(&transaction, "kept"), Some(limit));
            assert_eq!(number(&transaction, "seen"), Some(limit));
        }
        for engine in [&limited, &unlimited] {
            let shape = format!("query, same name {same}");
            linear(engine, &shape, 1500, |n| query(n, same), as_target);
            let shape = format!("form, same name {same}");
            linear(engine, &shape, 1000, |n| form(n, same), as_form);
        }
    }
}

#[test]
fn cookies_far_over_the_limit() {
    let rules = r#"SecRule &REQUEST_COOKIES "@ge 0" "id:1,phase:1,pass,nolog,setvar:tx.kept=%{MATCHED_VAR}"
        SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES "@rx ." "id:2,phase:1,pass,nolog,setvar:tx.seen=+1""#;
    let flag = Flag::CookiesLimit;
    let limit = Limits::default().request.cookies;
    let limited = engine(rules, flag, Limits::default());
    let unlimited = engine(rules, flag, open());
    let cookies = |n, same| list(n, "; ", |i| format!("{}=v", names(i, same))).into_bytes();
    fn as_cookie(bytes: &[u8]) -> (&[u8], Headers<'_>, &[u8]) {
        (b"/", vec![(&b"Cookie"[..], bytes)], b"")
    }
    for same in [true, false] {
        let input = cookies(HOSTILE, same);
        let (target, headers, body) = as_cookie(&input);
        let transaction = run(&limited, target, &headers, body);
        told(&transaction, flag);
        assert_eq!(number(&transaction, "kept"), Some(limit));
        // Two targets, each with the matches of its own up to the limit of a link.
        assert_eq!(
            number(&transaction, "seen"),
            Some(Limits::default().matches)
        );
        for engine in [&limited, &unlimited] {
            let shape = format!("cookies, same name {same}");
            linear(engine, &shape, 1500, |n| cookies(n, same), as_cookie);
        }
    }
}

#[test]
fn headers_far_over_the_limit() {
    let rules = r#"SecRule &REQUEST_HEADERS "@ge 0" "id:1,phase:1,pass,nolog,setvar:tx.kept=%{MATCHED_VAR}"
        SecRule REQUEST_HEADERS|REQUEST_HEADERS_NAMES "@rx ." "id:2,phase:1,pass,nolog,setvar:tx.seen=+1""#;
    let flag = Flag::HeadersLimit;
    let limit = Limits::default().request.headers;
    let limited = engine(rules, flag, Limits::default());
    let unlimited = engine(rules, flag, open());
    // One name on each line.
    let lines = |n, same| list(n, "\n", |i| names(i, same)).into_bytes();
    fn as_headers(bytes: &[u8]) -> (&[u8], Headers<'_>, &[u8]) {
        let lines = bytes.split(|&b| b == b'\n');
        (b"/", lines.map(|name| (name, &b"v"[..])).collect(), b"")
    }
    for same in [true, false] {
        let input = lines(HOSTILE, same);
        let (target, headers, body) = as_headers(&input);
        let transaction = run(&limited, target, &headers, body);
        told(&transaction, flag);
        assert_eq!(number(&transaction, "kept"), Some(limit));
        assert_eq!(
            number(&transaction, "seen"),
            Some(Limits::default().matches)
        );
        for engine in [&limited, &unlimited] {
            let shape = format!("headers, same name {same}");
            linear(engine, &shape, 1500, |n| lines(n, same), as_headers);
        }
    }
}

/// Plain rules, multiMatch, and chains whose second link reads what the first matched.
#[test]
fn matches_far_over_the_limit() {
    let rules = r#"SecRule ARGS "@rx ." "id:1,phase:2,pass,nolog,setvar:tx.plain=+1,setvar:tx.%{MATCHED_VAR_NAME}=1"
        SecRule ARGS "@rx ." "id:2,phase:2,pass,nolog,multiMatch,t:none,t:lowercase,t:removeWhitespace,setvar:tx.multi=+1"
        SecRule ARGS "@rx ." "id:3,phase:2,pass,nolog,chain"
            SecRule MATCHED_VARS "@rx ." "setvar:tx.chain=+1"
        SecRule ARGS "@rx ." "id:4,phase:2,pass,nolog,multiMatch,t:none,t:lowercase,chain"
            SecRule MATCHED_VARS_NAMES "@rx ." "multiMatch,t:none,t:lowercase,setvar:tx.names=+1""#;
    let flag = Flag::MatchesLimit;
    let limit = Limits::default().matches;
    // Only the matches are limited.
    let mut limits = open();
    limits.matches = limit;
    let limited = engine(rules, flag, limits);
    let unlimited = engine(rules, flag, open());
    for same in [true, false] {
        let transaction = run(&limited, &query(HOSTILE / 4, same), &Vec::new(), b"");
        told(&transaction, flag);
        for name in ["plain", "multi", "chain", "names"] {
            assert_eq!(number(&transaction, name), Some(limit), "{name} {same}");
        }
        for engine in [&limited, &unlimited] {
            let shape = format!("matches, same name {same}");
            linear(engine, &shape, 600, |n| query(n, same), as_target);
        }
    }
}

/// `count` rules that each log the value of the argument `a`.
fn logging(count: usize) -> String {
    list(count, "\n", |i| {
        let mut rule = String::new();
        let id = i + 1;
        write!(
            rule,
            r#"SecRule ARGS:a "@rx ." "id:{id},phase:2,pass,log,msg:'%{{MATCHED_VAR}}',logdata:'%{{ARGS.a}}'""#
        )
        .unwrap();
        rule
    })
}

fn long_value(n: usize) -> Vec<u8> {
    format!("/?a={}", "x".repeat(n)).into_bytes()
}

#[test]
fn log_messages_far_over_the_limit() {
    let rules = logging(300);
    let flag = Flag::EventsLimit;
    let limit = Limits::default().events;
    let limited = engine(&rules, flag, Limits::default());
    let unlimited = engine(&rules, flag, open());
    let transaction = run(&limited, &long_value(1 << 16), &Vec::new(), b"");
    told(&transaction, flag);
    let events = transaction.events();
    // The first event of a flag is kept also when there is no room.
    assert_eq!(events.len(), limit + 1);
    let messages = events.iter().filter(|e| matches!(e, Event::Rule(_)));
    assert_eq!(messages.count(), limit - 1);
    for engine in [&limited, &unlimited] {
        linear(engine, "long value logged", 1024, long_value, as_target);
        let shape = "many values logged";
        linear(engine, shape, 100, |n| query(n, true), as_target);
    }
}

#[test]
fn log_text_far_over_the_limit() {
    let rules = logging(20);
    let flag = Flag::TextLimit;
    let limit = Limits::default().text;
    let limited = engine(&rules, flag, Limits::default());
    let unlimited = engine(&rules, flag, open());
    let transaction = run(&limited, &long_value(1 << 20), &Vec::new(), b"");
    told(&transaction, flag);
    let mut messages = 0;
    for event in transaction.events() {
        if let Event::Rule(message) = event {
            messages += 1;
            assert_eq!(message.msg.len(), limit);
            assert_eq!(message.logdata.len(), limit);
        }
    }
    assert_eq!(messages, 20);
    for engine in [&limited, &unlimited] {
        linear(engine, "long text", 16 << 10, long_value, as_target);
    }
}

#[test]
fn macro_expansion_charges_each_lookup_at_the_exact_boundary() {
    // The wanted name is the ninth entry. The later duplicate must not win.
    let tail = b"&a=0&b=0&c=0&d=0&e=0&f=0&g=0&want=x&want=y";
    let flag = Flag::WorkLimit;
    for (argument, first, exact) in [
        ("%{ARGS.want}", &b"/?v=x"[..], 72),
        ("%{ARGS.want}:%{ARGS.want}", &b"/?v=x:x"[..], 146),
    ] {
        let target = [first, tail].concat();
        let rules = format!(
            r#"SecRule ARGS:v "@streq {argument}" "id:1,phase:1,pass,nolog,setvar:tx.found=1""#
        );
        for work in [exact - 1, exact, exact + 1] {
            let limits = Limits {
                work,
                ..Limits::default()
            };
            let transaction = run(&engine(&rules, flag, limits), &target, &Vec::new(), b"");
            assert_eq!(transaction.has(flag), work < exact, "{argument}, {work}");
            assert_eq!(number(&transaction, "found"), (work >= exact).then_some(1));
        }
    }

    // A missing value at the exact cap expands to nothing after searching every entry.
    let rules =
        r#"SecRule ARGS:v "@streq x%{ARGS.missing}" "id:1,phase:1,pass,nolog,setvar:tx.found=1""#;
    let target = [&b"/?v=x"[..], tail].concat();
    for work in [79, 80] {
        let limits = Limits {
            work,
            ..Limits::default()
        };
        let transaction = run(&engine(rules, flag, limits), &target, &Vec::new(), b"");
        assert_eq!(transaction.has(flag), work < 80);
        assert_eq!(number(&transaction, "found"), (work == 80).then_some(1));
    }
}

#[test]
fn macro_expansion_reads_fresh_names_values_and_captures() {
    let rules = r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.destination=before,setvar:tx.1=old"
SecRule ARGS:capture "@rx ^(.*)$" "id:2,phase:1,pass,nolog,capture,setvar:tx.%{TX.destination}=%{TX.1}-%{ARGS.missing}-%{ARGS.pick},setvar:tx.destination=after,setvar:tx.1=7,setvar:tx.%{TX.destination}=%{TX.1},setvar:tx.%{TX.destination}=+%{ARGS.number},setvar:tx.%{TX.destination}=-%{TX.1},setvar:tx.wide=[%{ARGS.pick}]+%{ARGS.missing}=%{TX.after}"
SecRule ARGS:check "@streq %{TX.after}" "id:3,phase:1,pass,nolog,setvar:tx.checked=1""#;
    let flag = Flag::WorkLimit;
    let transaction = run(
        &engine(rules, flag, Limits::default()),
        b"/?capture=new&pick=first&pick=second&number=2&check=2",
        &Vec::new(),
        b"",
    );
    assert!(!transaction.has(flag));
    assert_eq!(transaction.tx(b"before"), Some(&b"new--first"[..]));
    assert_eq!(number(&transaction, "after"), Some(2));
    assert_eq!(transaction.tx(b"wide"), Some(&b"[first]+=2"[..]));
    assert_eq!(number(&transaction, "checked"), Some(1));
}

#[test]
fn macro_expansion_rejects_both_setvar_texts_before_truncating() {
    let rules =
        r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.%{ARGS.destination}=%{ARGS.value}""#;
    let target = format!(
        "/?destination={}&value={}",
        "x".repeat(4097),
        "y".repeat(1024)
    );
    let flag = Flag::WorkLimit;
    for (work, rejected) in [(5000, true), (6000, false)] {
        let limits = Limits {
            tx: 4096,
            work,
            ..Limits::default()
        };
        let transaction = run(
            &engine(rules, flag, limits),
            target.as_bytes(),
            &Vec::new(),
            b"",
        );
        assert_eq!(transaction.has(flag), rejected, "{work}");
        assert_eq!(transaction.has(Flag::TxLimit), !rejected, "{work}");
    }
}
