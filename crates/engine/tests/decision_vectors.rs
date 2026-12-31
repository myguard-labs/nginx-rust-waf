// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The cases of `vectors/decision`, which its FORMAT describes: every case in every mode, and
//! what only this engine has.

use std::sync::Arc;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Error, Limits, Loaded, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{
    Check, Checks, Decision, Engine, Event, Findings, Flag, Limits as RunLimits, Transaction, View,
};

const VECTORS: &str = include_str!("vectors/decision/decision.tv");

#[derive(Default)]
struct Case<'a> {
    name: &'a str,
    rules: String,
    method: &'a str,
    target: &'a str,
    protocol: String,
    headers: Vec<(&'a str, &'a str)>,
    body: &'a str,
    /// The mode, and what 3.0.19 did.
    runs: Vec<(&'a str, &'a str)>,
}

fn cases() -> Vec<Case<'static>> {
    let mut cases = Vec::<Case>::new();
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
            "rule" => case.rules += &format!("{rest}\n"),
            "run" => case.runs.push(rest.split_once(' ').expect("a mode")),
            "request" => {
                let words: Vec<_> = rest.split(' ').collect();
                let [method, target, version] = words[..] else {
                    panic!("{line}");
                };
                (case.method, case.target) = (method, target);
                case.protocol = format!("HTTP/{version}");
            }
            "header" => case.headers.push(rest.split_once(' ').expect("a value")),
            "body" => case.body = rest,
            _ => panic!("unknown line: {line}"),
        }
    }
    cases
}

fn load_rules(mode: &str, rules: &str) -> Result<Loaded, Error> {
    let engine = match mode {
        "-" => String::new(),
        mode => format!("SecRuleEngine {mode}\n"),
    };
    let text = format!("{engine}{rules}");
    let first = Source {
        name: "main.conf".into(),
        bytes: text.as_bytes().into(),
    };
    load(
        first,
        &MemoryLoader::new(),
        &Support::crs(),
        &Limits::default(),
    )
}

/// The bytes of `HEX*COUNT,HEX`.
fn decode(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for chunk in text.split(',') {
        let (hex, count) = chunk.split_once('*').unwrap_or((chunk, "1"));
        let part: Vec<_> = hex
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = str::from_utf8(pair).expect("ASCII");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect();
        bytes.extend(part.repeat(count.parse().expect("a count")));
    }
    bytes
}

/// What came out, with the phase of the decision.
type Outcome = (Vec<u64>, Option<(u8, u16, u64, Option<Vec<u8>>)>);

/// Reads `ids ID... decision D`. The logging phase does not run here, so its rules are left
/// out.
fn expected(case: &Case, result: &str) -> Outcome {
    let result = result.strip_prefix("ids ").expect("ids");
    let (ids, decision) = result.split_once("decision ").expect("a decision");
    let ids = ids
        .split_whitespace()
        .filter(|id| !case.rules.contains(&format!("\"id:{id},phase:5")))
        .map(|id| id.parse().expect("an id"))
        .collect();
    if decision == "-" {
        return (ids, None);
    }
    let parts: Vec<_> = decision.splitn(4, ':').collect();
    let [phase, status, rule, url] = parts[..] else {
        panic!("{decision}");
    };
    let decision = (
        phase.parse().expect("a phase"),
        status.parse().expect("a status"),
        rule.parse().expect("an id"),
        (url != "!").then(|| decode(url)),
    );
    (ids, Some(decision))
}

fn start(case: &Case, engine: Engine) -> Transaction {
    let head = Head {
        method: case.method.as_bytes(),
        target: case.target.as_bytes(),
        protocol: case.protocol.as_bytes(),
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let headers = case.headers.iter();
    let headers = headers.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    Transaction::new(Arc::new(engine), &head, headers)
}

/// The decision of each phase, and the rules that reported.
fn run(case: &Case, engine: Engine) -> ([Option<Decision>; 2], Vec<u64>, Transaction) {
    let mut transaction = start(case, engine);
    let first = transaction.request_headers().cloned();
    let second = transaction.request_body(case.body.as_bytes()).cloned();
    let mut ids = Vec::new();
    for event in transaction.events() {
        if let Event::Rule(message) = event
            && !ids.contains(&message.id)
        {
            ids.push(message.id);
        }
    }
    ([first, second], ids, transaction)
}

#[test]
fn every_case_is_decided_as_in_3_0_19() {
    let (mut runs, mut decided, mut wrong) = (0, 0, Vec::new());
    for case in cases() {
        for &(mode, result) in &case.runs {
            if result == "load-error" {
                continue;
            }
            let name = format!("{} ({mode})", case.name);
            let loaded = load_rules(mode, &case.rules);
            let loaded = loaded.unwrap_or_else(|error| panic!("{name}: {error}"));
            let program = Program::new(loaded.rules);
            assert_eq!(program.refused().len(), 0, "{name}");
            let (decisions, ids, _) = run(&case, Engine::new(program, RunLimits::default()));
            let mut found = decisions
                .into_iter()
                .zip([1, 2])
                .filter_map(|(decision, phase)| {
                    let Decision {
                        status,
                        id,
                        redirect,
                        ..
                    } = decision?;
                    Some((phase, status, id, redirect.map(<[u8]>::into_vec)))
                });
            let outcome = (ids, found.next());
            assert_eq!(found.next(), None, "{name}: a second decision");
            let expected = expected(&case, result);
            runs += 1;
            decided += usize::from(expected.1.is_some());
            if outcome != expected {
                wrong.push(format!("{name}: {outcome:?}, not {expected:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(runs > 300 && decided > 70, "{runs} and {decided}");
}

/// For a caller that cannot refuse: with `On` the same rules match as with `DetectionOnly`,
/// those after a `deny` and in phase 2 too, and nothing is decided.
#[test]
fn with_detection_only_on_reports_as_detection_only() {
    let (mut cases_run, mut changed, mut wrong) = (0, 0, Vec::new());
    for case in cases() {
        let mut outcomes = Vec::new();
        for mode in ["On", "DetectionOnly"] {
            let Ok(loaded) = load_rules(mode, &case.rules) else {
                continue;
            };
            let mut rules = loaded.rules;
            changed += usize::from(rules.detection_only());
            assert!(!rules.detection_only(), "{}: a second time", case.name);
            let engine = Engine::new(Program::new(rules), RunLimits::default());
            let (decisions, ids, _) = run(&case, engine);
            assert_eq!(decisions, [None, None], "{} ({mode})", case.name);
            outcomes.push(ids);
        }
        cases_run += usize::from(outcomes.len() == 2);
        if outcomes.windows(2).any(|pair| pair[0] != pair[1]) {
            wrong.push(format!("{}: {outcomes:?}", case.name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(
        cases_run > 100 && changed > 100,
        "{cases_run} and {changed}"
    );
}

/// Tells that it ran.
struct Seen;

impl Check for Seen {
    fn run(&self, _: &View<'_>, findings: &mut Findings<'_>) {
        findings.report(b"seen");
    }
}

fn run_with_checks(rules: &str) -> ([Option<Decision>; 2], usize) {
    let case = Case {
        method: "GET",
        target: "/?a=1",
        protocol: "HTTP/1.1".into(),
        ..Case::default()
    };
    let loaded = load_rules("On", rules).unwrap_or_else(|error| panic!("{error}"));
    let checks = Checks {
        headers: vec![Box::new(Seen)],
        body: vec![Box::new(Seen)],
    };
    let engine = Engine::new(Program::new(loaded.rules), RunLimits::default());
    let (decisions, _, transaction) = run(&case, engine.with_checks(checks));
    (decisions, transaction.findings().len())
}

#[test]
fn checks_stop_where_the_rules_stop() {
    for (actions, count) in [
        ("phase:1,pass", 2),
        ("phase:1,deny", 0),
        ("phase:1,allow", 0),
        ("phase:1,allow:request", 0),
        ("phase:1,allow:phase", 1),
        ("phase:1,pass,ctl:ruleEngine=Off", 0),
        ("phase:2,deny", 1),
        ("phase:2,allow", 1),
        ("phase:2,allow:phase", 1),
        ("phase:2,pass,ctl:ruleEngine=Off", 1),
    ] {
        let (_, findings) = run_with_checks(&format!("SecAction \"id:1,{actions}\""));
        assert_eq!(findings, count, "{actions}");
    }
}

#[test]
fn a_decision_says_which_rule_and_whether_it_drops() {
    let decide = |default: &str, actions: &str| {
        let rules = format!(
            "SecDefaultAction \"phase:2,{default}\"\n\
             SecRule ARGS:a \"@rx .\" \"id:1,phase:1,pass,chain\"\nSecRule ARGS:a \"@rx .\"\n\
             SecAction \"id:2,phase:2,{actions}\""
        );
        let ([first, second], _) = run_with_checks(&rules);
        assert_eq!(first, None);
        second.expect("a decision")
    };
    let drop = decide("pass", "drop");
    // The links of rule 1 are 0 and 1.
    let expected = Decision {
        status: 403,
        redirect: None,
        drop: true,
        link: 2,
        id: 2,
    };
    assert_eq!(drop, expected);
    assert!(!decide("pass", "deny").drop);
    assert!(!decide("drop", "block,deny").drop);
    assert!(!decide("drop", "block,redirect:/x").drop);
    assert!(decide("deny", "block,drop").drop);
}

/// The address is cut at the limit of the TX variables, and that is seen without a report too.
#[test]
fn a_cut_address_sets_the_flag() {
    let target = format!("/?a={}", "x".repeat(3000));
    let case = Case {
        method: "GET",
        target: &target,
        protocol: "HTTP/1.1".into(),
        ..Case::default()
    };
    for log in ["log", "nolog"] {
        for (address, length, cut) in [
            ("/%{ARGS.a}", 3001, false),
            ("%{ARGS.a}%{ARGS.a}", 4096, true),
        ] {
            let rules =
                format!("SecRule ARGS:a \"@rx .\" \"id:1,phase:1,{log},redirect:{address}\"");
            let loaded = load_rules("On", &rules).unwrap_or_else(|error| panic!("{error}"));
            let limits = RunLimits {
                tx: 4096,
                ..RunLimits::default()
            };
            let engine = Engine::new(Program::new(loaded.rules), limits);
            let ([first, _], _, transaction) = run(&case, engine);
            let found = first
                .and_then(|decision| decision.redirect)
                .expect("an address");
            assert_eq!(found.len(), length, "{log} {address}");
            assert_eq!(transaction.has(Flag::TxLimit), cut, "{log} {address}");
        }
    }
}

/// A rule set loads here when it loads in 3.0.19, and then no rule is left out for the
/// actions in it. Only the logging phase is not supported.
#[test]
fn the_same_rules_load() {
    let (mut loads, mut errors) = (0, 0);
    for case in cases() {
        assert!(!case.runs.is_empty(), "{}", case.name);
        for (mode, result) in &case.runs {
            let loaded = load_rules(mode, &case.rules);
            let name = format!("{} ({mode})", case.name);
            match loaded {
                Ok(loaded) => {
                    assert_ne!(*result, "load-error", "{name}");
                    loads += 1;
                    for skip in &loaded.report.skips {
                        let skip = skip.to_string();
                        assert!(skip.ends_with("phase 5 is not supported"), "{name}: {skip}");
                    }
                }
                Err(error) => {
                    assert_eq!(*result, "load-error", "{name}: {error}");
                    errors += 1;
                }
            }
        }
    }
    assert!(loads > 300 && errors > 10, "{loads} and {errors}");
}
