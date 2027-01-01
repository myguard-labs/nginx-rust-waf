// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Exclusions made while a request runs, and the extra checks. The results of the rules
//! are those of libmodsecurity 3.0.19, as in `vectors/transaction`.

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{
    Limits as LoadLimits, MemoryLoader, Name, Source, Support, Unsupported, Var, load,
};
use waf_engine::transaction::{
    Check, Checks, Engine, Event, Finding, Findings, Flag, Limits, Transaction, View,
};

fn program(rules: &str) -> Program {
    let first = Source {
        name: "main.conf".into(),
        bytes: rules.as_bytes().into(),
    };
    let loaded = load(
        first,
        &MemoryLoader::default(),
        &Support::crs(),
        &LoadLimits::default(),
    );
    let loaded = loaded.unwrap_or_else(|error| panic!("{error}"));
    let report = loaded.report;
    assert_eq!(report.skipped_rules(), 0, "{:?}", report.skips);
    let program = Program::new(loaded.rules);
    assert_eq!(program.refused().len(), 0);
    program
}

fn engine(rules: &str) -> Arc<Engine> {
    Arc::new(Engine::new(program(rules), Limits::default()))
}

fn start(engine: &Arc<Engine>, target: &str, headers: &[(&str, &str)]) -> Transaction {
    let head = Head {
        method: b"GET",
        target: target.as_bytes(),
        protocol: b"HTTP/1.1",
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let headers = headers.iter();
    let headers = headers.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let mut transaction = Transaction::new(engine.clone(), &head, headers);
    transaction.request_headers();
    transaction
}

fn run(engine: &Arc<Engine>, target: &str, headers: &[(&str, &str)], body: &str) -> Transaction {
    let mut transaction = start(engine, target, headers);
    transaction.request_body(body.as_bytes());
    transaction
}

/// The ids of the rules that reported, and `tx.n` and `tx.m`.
fn result(transaction: &Transaction) -> (Vec<u64>, Option<String>, Option<String>) {
    let ids = transaction.events().iter().filter_map(|event| match event {
        Event::Rule(message) => Some(message.id),
        _ => None,
    });
    let tx = |name: &[u8]| {
        let value = transaction.tx(name);
        value.map(|value| String::from_utf8_lossy(value).into_owned())
    };
    (ids.collect(), tx(b"n"), tx(b"m"))
}

fn expected(
    ids: &[u64],
    n: Option<&str>,
    m: Option<&str>,
) -> (Vec<u64>, Option<String>, Option<String>) {
    (ids.to_vec(), n.map(Into::into), m.map(Into::into))
}

/// Rule 1 has the `ctl`, rule 2 has the tag, rule 3 is the neighbour.
fn three(ctl: &str) -> String {
    format!(
        r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,log,ctl:{ctl}"
SecRule ARGS "@streq x" "id:2,phase:2,pass,log,tag:t-a,setvar:tx.n=+1"
SecRule ARGS "@streq x" "id:3,phase:2,pass,log,setvar:tx.m=+1""#
    )
}

/// A `ctl`, the ids that report, `tx.n` and `tx.m`.
type Case = (
    &'static str,
    &'static [u64],
    Option<&'static str>,
    Option<&'static str>,
);

#[test]
fn ctl_removes_rules_and_targets() {
    let (none, one, two) = (None, Some("1"), Some("2"));
    // A rule is reported once, its setvar runs once per matching value.
    let cases: [Case; 10] = [
        ("ruleRemoveById=2", &[1, 3], none, two),
        ("ruleRemoveById=2-3", &[1], none, none),
        ("ruleRemoveByTag=t-a", &[1, 3], none, two),
        ("ruleRemoveTargetById=2;ARGS:a", &[1, 2, 3], one, two),
        ("ruleRemoveTargetById=2;ARGS:A", &[1, 2, 3], one, two),
        ("ruleRemoveTargetById=2;ARGS", &[1, 3], none, two),
        ("ruleRemoveTargetByTag=t-a;ARGS:a", &[1, 2, 3], one, two),
        ("ruleRemoveTargetByTag=t-a;ARGS:A", &[1, 2, 3], one, two),
        ("ruleRemoveTargetByTag=t-a;args:a", &[1, 2, 3], one, two),
        // The case of a tag counts.
        ("ruleRemoveTargetByTag=T-A;ARGS:a", &[1, 2, 3], two, two),
    ];
    for (ctl, ids, n, m) in cases {
        let transaction = run(&engine(&three(ctl)), "/?a=x&b=x", &[], "");
        assert_eq!(result(&transaction), expected(ids, n, m), "{ctl}");
    }
}

#[test]
fn a_cookie_exclusion_leaves_the_argument_of_that_name() {
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,log,ctl:ruleRemoveTargetById=2;REQUEST_COOKIES:a"
SecRule ARGS|REQUEST_COOKIES "@streq x" "id:2,phase:2,pass,log,setvar:tx.n=+1,setvar:tx.m=%{MATCHED_VAR_NAME}""#;
    let transaction = run(&engine(rules), "/?a=x", &[("Cookie", "a=x")], "");
    assert_eq!(
        result(&transaction),
        expected(&[1, 2], Some("1"), Some("ARGS:a"))
    );
}

#[test]
fn repeated_exact_selectors_respect_target_exclusions() {
    let mut rules = String::from(
        "SecRule REQUEST_METHOD \"@streq GET\" \"id:1,phase:1,pass,log,ctl:ruleRemoveTargetById=2;REQUEST_COOKIES:pick\"\n",
    );
    for id in 10..18 {
        writeln!(
            rules,
            r#"SecRule &REQUEST_COOKIES:absent "@eq 0" "id:{id},phase:2,pass,nolog""#,
        )
        .unwrap();
    }
    rules.push_str(
        r#"SecRule REQUEST_COOKIES:pick "@streq value" "id:2,phase:2,pass,log,setvar:tx.n=+1"
SecRule REQUEST_COOKIES:pick|!REQUEST_COOKIES:PICK "@streq value" "id:3,phase:2,pass,log,setvar:tx.n=+1"
SecRule REQUEST_COOKIES:pick "@streq value" "id:4,phase:2,pass,log,setvar:tx.m=+1"
"#,
    );
    let cookies = format!("Pick=value{}; pICK=value", "; filler=green".repeat(64));
    let transaction = run(&engine(&rules), "/", &[("Cookie", &cookies)], "");
    assert_eq!(result(&transaction), expected(&[1, 4], None, Some("2")));
}

#[test]
fn an_exclusion_is_only_for_later_rules() {
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,log"
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,log,ctl:ruleRemoveById=2"
SecRule REQUEST_METHOD "@streq GET" "id:3,phase:2,pass,log""#;
    let transaction = run(&engine(rules), "/", &[], "");
    assert_eq!(result(&transaction), expected(&[2, 1, 3], None, None));
}

#[test]
fn a_target_removal_leaves_a_rule_that_already_ran() {
    for ctl in [
        "ruleRemoveTargetById=2;ARGS:a",
        "ruleRemoveTargetById=2;ARGS",
        "ruleRemoveTargetByTag=t-a;ARGS:a",
    ] {
        let rules = format!(
            r#"SecRule ARGS "@streq x" "id:2,phase:1,pass,log,tag:t-a,setvar:tx.n=+1"
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,log,ctl:{ctl}"
SecRule ARGS "@streq x" "id:3,phase:2,pass,log,setvar:tx.m=+1""#
        );
        let transaction = run(&engine(&rules), "/?a=x&b=x", &[], "");
        let two = Some("2");
        assert_eq!(
            result(&transaction),
            expected(&[2, 1, 3], two, two),
            "{ctl}"
        );
    }
}

/// libmodsecurity 3.0.19 does not load these two. Here the rule with one is left out.
#[test]
fn a_ctl_by_message_is_refused() {
    for ctl in ["ruleRemoveByMsg=m-a", "ruleRemoveTargetByMsg=m-a;ARGS:a"] {
        let rules = three(ctl);
        let first = Source {
            name: "main.conf".into(),
            bytes: rules.as_bytes().into(),
        };
        let loaded = load(
            first,
            &MemoryLoader::default(),
            &Support::crs(),
            &LoadLimits::default(),
        );
        let report = loaded.unwrap_or_else(|error| panic!("{error}")).report;
        assert_eq!(report.skipped_rules(), 1, "{ctl}");
        let option = ctl.split('=').next().unwrap();
        let skip = &report.skips[0];
        assert_eq!(skip.reason, Unsupported::Ctl, "{ctl}");
        assert_eq!(skip.item, option, "{ctl}");
    }
}

const PER_REQUEST: &str = r#"SecRule ARGS:skip "@streq rule" "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=3"
SecRule ARGS:skip "@streq target" "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=3;ARGS:a"
SecRule ARGS:a "@streq x" "id:3,phase:2,pass,log,setvar:tx.n=+1""#;

#[test]
fn an_exclusion_holds_for_one_request() {
    let engine = engine(PER_REQUEST);
    let all = expected(&[3], Some("1"), None);
    for skip in ["rule", "target"] {
        let target = format!("/?a=x&skip={skip}");
        // Both are between their phases at the same time.
        let mut with = start(&engine, &target, &[]);
        let mut without = start(&engine, "/?a=x", &[]);
        with.request_body(b"");
        without.request_body(b"");
        assert_eq!(result(&with), expected(&[], None, None), "{skip}");
        assert_eq!(result(&without), all, "{skip}");
        assert_eq!(result(&run(&engine, "/?a=x", &[], "")), all, "next: {skip}");
    }
}

#[test]
fn requests_on_two_threads_keep_their_own_exclusions() {
    let engine = engine(PER_REQUEST);
    let barrier = Barrier::new(2);
    // A panic is caught until the end: the other thread would wait at the barrier forever.
    let many = |target: &str, ids: &[u64]| {
        let mut wrong = 0;
        for _ in 0..200 {
            let started = catch_unwind(AssertUnwindSafe(|| start(&engine, target, &[])));
            barrier.wait();
            let seen = started.and_then(|mut transaction| {
                catch_unwind(AssertUnwindSafe(|| {
                    transaction.request_body(b"");
                    result(&transaction).0
                }))
            });
            wrong += usize::from(!seen.is_ok_and(|seen| seen == ids));
        }
        assert_eq!(wrong, 0, "{target}");
    };
    thread::scope(|scope| {
        scope.spawn(|| many("/?a=x&skip=rule", &[]));
        scope.spawn(|| many("/?a=x", &[3]));
    });
}

type Seen = Arc<Mutex<Vec<String>>>;

/// Notes every value of the variables that it looks at, and reports each one.
struct Note(Seen, &'static [Var]);

impl Check for Note {
    fn run(&self, view: &View<'_>, found: &mut Findings<'_>) {
        for &var in self.1 {
            view.each(var, |name, value| {
                let line = [var.name().as_bytes(), b" ", name, b" ", value].concat();
                found.report(&line);
                let line = String::from_utf8_lossy(&line).into_owned();
                self.0.lock().unwrap().push(line);
            });
        }
    }
}

const VARS: &[Var] = &[
    Var::ArgsGet,
    Var::RequestHeaders,
    Var::RequestCookies,
    Var::ArgsPost,
    Var::RequestBody,
    Var::Xml,
    Var::Tx,
    Var::MatchedVar,
];

fn checked(rules: &str, checks: Checks, limits: Limits) -> Arc<Engine> {
    Arc::new(Engine::new(program(rules), limits).with_checks(checks))
}

/// One check in each phase that notes [`VARS`].
fn noting(rules: &str, limits: Limits) -> (Arc<Engine>, Seen, Seen) {
    let (first, second) = (Seen::default(), Seen::default());
    let checks = Checks {
        headers: vec![Box::new(Note(first.clone(), VARS))],
        body: vec![Box::new(Note(second.clone(), VARS))],
    };
    (checked(rules, checks, limits), first, second)
}

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

#[test]
fn a_check_sees_every_value_of_the_request() {
    let (engine, first, second) = noting("SecRuleEngine On", Limits::default());
    let headers = [FORM, ("Cookie", "c=1; d=2")];
    run(&engine, "/?q=a&q=b", &headers, "p=3");
    let head = [
        "ARGS_GET q a",
        "ARGS_GET q b",
        "REQUEST_HEADERS Content-Type application/x-www-form-urlencoded",
        "REQUEST_HEADERS Cookie c=1; d=2",
        "REQUEST_COOKIES c 1",
        "REQUEST_COOKIES d 2",
    ];
    // No body yet in phase 1.
    let mut expected = head.to_vec();
    expected.push("REQUEST_BODY  ");
    assert_eq!(*first.lock().unwrap(), expected);
    let mut expected = head.to_vec();
    expected.extend(["ARGS_POST p 3", "REQUEST_BODY  p=3"]);
    assert_eq!(*second.lock().unwrap(), expected);
}

#[test]
fn a_check_sees_the_values_of_an_xml_body() {
    let rules = r#"SecAction "id:1,phase:1,pass,ctl:requestBodyProcessor=XML""#;
    let (engine, _, second) = noting(rules, Limits::default());
    run(&engine, "/", &[], r#"<a k="v">text</a>"#);
    let seen = second.lock().unwrap();
    let xml: Vec<_> = seen
        .iter()
        .filter(|line| line.starts_with("XML "))
        .collect();
    assert_eq!(xml, ["XML //@* v", "XML /* text"]);
}

/// Reports these texts.
struct Say(&'static [&'static str]);

impl Check for Say {
    fn run(&self, _view: &View<'_>, found: &mut Findings<'_>) {
        for text in self.0 {
            found.report(text.as_bytes());
        }
    }
}

fn finding(phase: usize, check: usize, text: &str) -> Finding {
    Finding {
        phase,
        check,
        text: text.as_bytes().into(),
    }
}

#[test]
fn findings_are_apart_from_the_rules_and_change_nothing() {
    let rules = three("ruleRemoveTargetById=2;ARGS:a");
    let checks = Checks {
        headers: vec![Box::new(Say(&["one"])), Box::new(Say(&["two"]))],
        body: vec![Box::new(Say(&["three"]))],
    };
    let with = run(
        &checked(&rules, checks, Limits::default()),
        "/?a=x&b=x",
        &[],
        "",
    );
    let without = run(&engine(&rules), "/?a=x&b=x", &[], "");
    assert_eq!(
        with.findings(),
        [
            finding(1, 0, "one"),
            finding(1, 1, "two"),
            finding(2, 0, "three")
        ]
    );
    assert!(without.findings().is_empty());
    assert_eq!(with.events(), without.events());
    assert_eq!(result(&with), result(&without));
}

#[test]
fn findings_have_the_limits_of_events() {
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:2,pass,log""#;
    let limits = |events, text| Limits {
        events,
        text,
        ..Limits::default()
    };
    let say = || Checks {
        headers: vec![Box::new(Say(&["abc", "de"]))],
        body: vec![Box::new(Say(&["f"]))],
    };
    let all = [
        finding(1, 0, "abc"),
        finding(1, 0, "de"),
        finding(2, 0, "f"),
    ];

    let at = run(&checked(rules, say(), limits(3, 3)), "/", &[], "");
    assert_eq!(at.findings(), all);
    assert!(!at.has(Flag::EventsLimit) && !at.has(Flag::TextLimit));

    let over = run(&checked(rules, say(), limits(2, 3)), "/", &[], "");
    assert_eq!(over.findings(), &all[..2]);
    assert!(over.has(Flag::EventsLimit));

    let cut = run(&checked(rules, say(), limits(3, 2)), "/", &[], "");
    assert_eq!(cut.findings()[0], finding(1, 0, "ab"));
    assert!(cut.has(Flag::TextLimit) && !cut.has(Flag::EventsLimit));
}

#[test]
fn a_limit_of_findings_changes_nothing_for_the_rules() {
    let rules = r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:2,pass,log"
SecRule TX:waf_events_limit|TX:waf_text_limit "@streq 1" "id:2,phase:2,pass,nolog,setvar:tx.n=+1""#;
    // With one place for an event: too many findings, and a text that is too long.
    for (say, text, flag) in [
        (&["a", "b"][..], 1, Flag::EventsLimit),
        (&["ab"], 1, Flag::TextLimit),
    ] {
        let checks = Checks {
            headers: vec![Box::new(Say(say))],
            body: Vec::new(),
        };
        let limits = Limits {
            events: 1,
            text,
            ..Limits::default()
        };
        let transaction = run(&checked(rules, checks, limits), "/", &[], "");
        assert_eq!(transaction.events().len(), 1, "{flag:?}");
        assert_eq!(result(&transaction), expected(&[1], None, None), "{flag:?}");
        assert!(transaction.has(flag), "{flag:?}");
    }
}

/// `ctl:ruleEngine=Off` in the phase that the request names; `Off` set in phase 1 is used
/// in phase 2. The rules of the phase that set it run on, as in the vectors.
const SWITCH: &str = r#"SecRule ARGS:off "@streq headers" "id:1,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecRule ARGS:off "@streq body" "id:2,phase:2,pass,nolog,ctl:ruleEngine=Off"
SecRule ARGS:off "@streq detect" "id:3,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule REQUEST_METHOD "@streq GET" "id:4,phase:1,pass,log,setvar:tx.n=+1"
SecRule REQUEST_METHOD "@streq GET" "id:5,phase:2,pass,log,setvar:tx.m=+1""#;

#[test]
fn an_engine_that_is_off_runs_no_check_and_reads_no_body() {
    let checks = Checks {
        headers: vec![Box::new(Say(&["one"]))],
        body: vec![Box::new(Say(&["two"]))],
    };
    let engine = checked(SWITCH, checks, Limits::default());
    let both = [finding(1, 0, "one"), finding(2, 0, "two")];
    // Multipart without a boundary, so that reading it would be seen.
    let broken = [("Content-Type", "multipart/form-data")];
    let ask = |off: &str| run(&engine, &format!("/?off={off}"), &[FORM], "a=%zz");

    let on = ask("no");
    assert_eq!(result(&on), expected(&[4, 5], Some("1"), Some("1")));
    assert_eq!(on.findings(), both);
    assert_eq!(result(&ask("detect")), result(&on));
    assert_eq!(ask("detect").findings(), both);

    let headers = ask("headers");
    assert_eq!(result(&headers), expected(&[4], Some("1"), None));
    assert!(headers.findings().is_empty());

    let body = ask("body");
    assert_eq!(result(&body), expected(&[4, 5], Some("1"), Some("1")));
    assert_eq!(body.findings(), [finding(1, 0, "one")]);

    let read = run(&engine, "/?off=no", &broken, "{");
    assert!(read.has(Flag::BodyError));
    // Nothing of the request before stays.
    let unread = run(&engine, "/?off=headers", &broken, "{");
    assert!(!unread.has(Flag::BodyError));
    assert_eq!(result(&ask("no")), result(&on));
}
