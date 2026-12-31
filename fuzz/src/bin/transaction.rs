// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Whole requests through rule sets that come from the input too, with small limits.
//!
//! An input is up to six parts, each ended by a byte 0xff but the last: the rules (two
//! bytes each: a place in `RULES`, and which rule a `ctl` of it names), the text that
//! rules put where "%A" stands, directives of free text, the request target, the headers
//! (one "name:value" per line) and the body. Phase 1 runs, then phase 2 with the body.
//!
//! Checks, besides no panic and the time and memory limits of libFuzzer:
//! - No more events than `Limits::events`, apart from the first event of a flag. A flag
//!   that says something was left out has its one event.
//! - A message and its data are no longer than `Limits::text`.
//! - A link sees no more values than `Limits::matches`, and a request has no more
//!   arguments, cookies and headers than their limits. Not with free directives: those
//!   can set the TX variables that tell it, or change the rules that set them.
//! - The same request gives the same result twice on one `Engine`, also when another
//!   request runs between its phases, and on another `Engine` with the same rules.
//! - Another request gives the same result on a used `Engine` as on a new one.
//! - A request gets at most one decision, and none after `RuleSet::detection_only`.
//! - Not with free directives: up to the first decision or `allow`, the events are those
//!   after `RuleSet::detection_only`, and without both they are all the same.

#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Decision, Engine, Event, Flag, Limits, Transaction};
use waf_engine::{body, request};

const EVENTS: usize = 8;
const MATCHES: usize = 6;
const TEXT: usize = 32;

/// How many rules an input can pick.
const PICKS: usize = 8;

/// Rules before those of the input, so that none of these can skip or remove them.
const PROBES: &str = r#"SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS "@unconditionalMatch" "id:9001,phase:2,pass,nolog,setvar:tx.probe=+1"
SecRule &ARGS "@gt 10" "id:9002,phase:2,pass,nolog,setvar:tx.over=1"
SecRule &REQUEST_COOKIES "@gt 6" "id:9003,phase:2,pass,nolog,setvar:tx.over=1"
SecRule &REQUEST_HEADERS "@gt 12" "id:9004,phase:2,pass,nolog,setvar:tx.over=1"
"#;

/// The TX variables that are compared.
const NAMES: [&[u8]; 5] = [b"probe", b"over", b"score", b"copy", b"big"];

/// "%N" is the id of the rule, "%L" the id that its `ctl` names, "%A" the text of the
/// input.
const RULES: &[&str] = &[
    r#"SecRule ARGS "@rx %A" "id:%N,phase:2,pass,log,capture,t:lowercase,tag:'t1',msg:'m %{MATCHED_VAR}',logdata:'%{TX.0} %{MATCHED_VAR_NAME}'""#,
    r#"SecRule REQUEST_HEADERS|ARGS_NAMES "@contains %A" "id:%N,phase:1,pass,log,multiMatch,t:urlDecodeUni,t:removeWhitespace""#,
    "SecRule ARGS_GET \"@contains %A\" \"id:%N,phase:2,pass,log,chain,setvar:tx.score=+1\"\n SecRule MATCHED_VARS \"@rx .\" \"t:none,setvar:tx.score=+1\"",
    r#"SecRule ARGS "@unconditionalMatch" "id:%N,phase:2,pass,log,msg:'%{MATCHED_VAR}%{MATCHED_VAR}',setvar:tx.score=+1,setvar:tx.k_%{MATCHED_VAR_NAME}=%{MATCHED_VAR}""#,
    r#"SecRule TX:/^k_/ "@rx %A" "id:%N,phase:2,pass,log,msg:'%{MATCHED_VARS}'""#,
    r#"SecRule REQUEST_HEADERS:x-a|ARGS_GET:a "@rx ." "id:%N,phase:1,pass,nolog,ctl:ruleRemoveById=%L""#,
    r#"SecRule ARGS_GET:a "@rx ." "id:%N,phase:1,pass,log,ctl:ruleRemoveByTag=t1""#,
    r#"SecRule REQUEST_HEADERS:x-a|ARGS_GET:a "@rx ." "id:%N,phase:1,pass,nolog,ctl:ruleRemoveTargetById=%L;ARGS:a""#,
    "SecRule ARGS \"@contains %A\" \"id:%N,phase:2,pass,log,skipAfter:M%N\"\nSecRule ARGS \"@rx .\" \"id:8%N,phase:2,pass,log,tag:'t1'\"\nSecMarker M%N",
    r#"SecRule XML:/*|XML://@*|REQBODY_ERROR "@contains %A" "id:%N,phase:2,pass,log,logdata:'%{MATCHED_VAR}'""#,
    r#"SecRule REQUEST_HEADERS:content-type "@contains json" "id:%N,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON""#,
    r#"SecRule REQUEST_HEADERS:content-type "@contains xml" "id:%N,phase:1,pass,nolog,ctl:requestBodyProcessor=XML""#,
    r#"SecRule REQUEST_COOKIES|REQUEST_URI|REQUEST_BODY "@pm %A" "id:%N,phase:2,pass,log,capture,t:htmlEntityDecode,t:compressWhitespace,msg:'%{TX.0}'""#,
    r#"SecRule &ARGS "@ge 1" "id:%N,phase:2,pass,log,setvar:tx.copy=%{ARGS.a},msg:'%{REQUEST_URI}'""#,
    r#"SecRule FILES|FILES_NAMES|MULTIPART_PART_HEADERS|REQUEST_BASENAME "!@streq %A" "id:%N,phase:2,pass,log,logdata:'%{MATCHED_VAR_NAME}'""#,
    r#"SecAction "id:%N,phase:2,pass,log,msg:'%{REQUEST_LINE}',setvar:tx.big=%{REQUEST_BODY}%{REQUEST_BODY}""#,
    r#"SecRule ARGS|REQUEST_BODY "@detectSQLi" "id:%N,phase:2,pass,log,capture,t:urlDecodeUni,logdata:'%{TX.0}'""#,
    r#"SecRule ARGS|REQUEST_HEADERS "@detectXSS" "id:%N,phase:2,pass,log,tag:'t1'""#,
    r#"SecRule ARGS "@contains %A" "id:%N,phase:2,deny,log,status:405""#,
    r#"SecRule REQUEST_HEADERS:x-a|ARGS_GET:a "@rx ." "id:%N,phase:1,log,drop""#,
    r#"SecRule ARGS "@contains %A" "id:%N,phase:2,log,redirect:'/r?%{MATCHED_VAR}'""#,
    r#"SecRule ARGS_GET:a "@rx %A" "id:%N,phase:1,log,allow""#,
    r#"SecRule REQUEST_HEADERS:x-a|ARGS_GET:a "@rx ." "id:%N,phase:1,log,allow:request""#,
    r#"SecRule ARGS "@contains %A" "id:%N,phase:2,log,allow:phase""#,
    r#"SecRule ARGS_GET:a "@rx ." "id:%N,phase:1,pass,log,ctl:ruleEngine=On""#,
    r#"SecRule ARGS "@contains %A" "id:%N,phase:2,pass,log,ctl:ruleEngine=DetectionOnly""#,
    r#"SecRule ARGS_GET:a "@contains %A" "id:%N,phase:1,pass,log,ctl:ruleEngine=Off""#,
];

/// The second request: it has what the `ctl` rules of the table look at.
const OTHER: Input<'static> = Input {
    target: b"/p?a=1&b=select",
    headers: b"x-a:1\ncontent-type:application/x-www-form-urlencoded",
    body: b"c=<script>&a=2",
};

#[derive(Clone, Copy)]
struct Input<'a> {
    target: &'a [u8],
    headers: &'a [u8],
    body: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    decisions: [Option<Decision>; 2],
    events: Vec<Event>,
    flags: Vec<Flag>,
    tx: Vec<Option<Vec<u8>>>,
}

fn limits() -> Limits {
    Limits {
        request: request::Limits {
            arguments: 10,
            cookies: 6,
            headers: 12,
            bytes: 4096,
        },
        body: body::Limits {
            arguments: 10,
            no_files: 2048,
            depth: 8,
            built: 4096,
            xml_attributes: 16,
        },
        tx: 16 * 1024,
        matches: MATCHES,
        events: EVENTS,
        matched: 256,
        work: 16 * 1024,
        text: TEXT,
    }
}

/// A text that can stand in a rule.
fn printable(text: &[u8]) -> String {
    text.iter()
        .take(48)
        .map(|&b| match b {
            b'"' => '.',
            b' '..=b'~' => char::from(b),
            _ => '_',
        })
        .collect()
}

fn rules(picks: &[u8], argument: &[u8]) -> String {
    let argument = printable(argument);
    let picks = picks.chunks(2).take(PICKS);
    let count = picks.len();
    let mut rules = PROBES.to_string();
    for (number, pick) in picks.enumerate() {
        let template = RULES[usize::from(pick[0]) % RULES.len()];
        let named = 100 + usize::from(pick.get(1).copied().unwrap_or(0)) % count;
        let rule = template
            .replace("%N", &(100 + number).to_string())
            .replace("%L", &named.to_string())
            .replace("%A", &argument);
        rules.push_str(&rule);
        rules.push('\n');
    }
    rules
}

/// The ids of the picked rules that have `allow`.
fn allows(picks: &[u8]) -> Vec<u64> {
    let picks = picks.chunks(2).take(PICKS).zip(100..);
    picks
        .filter(|(pick, _)| RULES[usize::from(pick[0]) % RULES.len()].contains(",allow"))
        .map(|(_, id)| id)
        .collect()
}

fn engine(rules: &str, detect: bool) -> Option<Arc<Engine>> {
    let source = Source {
        name: "main.conf".into(),
        bytes: rules.as_bytes().into(),
    };
    let loader = MemoryLoader::default();
    let loaded = load(source, &loader, &Support::crs(), &LoadLimits::default()).ok()?;
    let mut rules = loaded.rules;
    if detect {
        rules.detection_only();
    }
    Some(Arc::new(Engine::new(Program::new(rules), limits())))
}

fn start(engine: &Arc<Engine>, input: Input<'_>) -> (Transaction, Option<Decision>) {
    let head = Head {
        method: b"POST",
        target: input.target,
        protocol: b"HTTP/1.1",
        remote_addr: b"192.0.2.1",
        unique_id: b"id",
    };
    let headers = input.headers.split(|&b| b == b'\n').take(16);
    let headers = headers.filter_map(|line| {
        let colon = line.iter().position(|&b| b == b':')?;
        Some((&line[..colon], &line[colon + 1..]))
    });
    let mut transaction = Transaction::new(engine.clone(), &head, headers);
    let decision = transaction.request_headers().cloned();
    (transaction, decision)
}

/// The rest of a request, with the checks of the limits.
fn finish(
    (mut transaction, first): (Transaction, Option<Decision>),
    input: Input<'_>,
    probed: bool,
) -> Outcome {
    let second = transaction.request_body(input.body).cloned();
    let decisions = [first, second];
    let events = transaction.events().to_vec();
    let mut seen = Vec::new();
    for (place, event) in events.iter().enumerate() {
        match event {
            Event::Rule(message) => {
                assert!(place < EVENTS, "a message over the event limit");
                assert!(message.msg.len() <= TEXT, "a long msg");
                assert!(message.logdata.len() <= TEXT, "long logdata");
            }
            Event::Flag { flag, .. } => {
                assert!(flag.left_out(), "an event of a flag that left nothing out");
                let first = !seen.contains(flag);
                assert!(place < EVENTS || first, "a flag over the event limit");
                assert!(first || *flag == Flag::Incomplete, "a flag twice");
                seen.push(*flag);
            }
        }
    }
    let flags: Vec<_> = Flag::ALL
        .iter()
        .copied()
        .filter(|&f| transaction.has(f))
        .collect();
    for flag in flags.iter().filter(|flag| flag.left_out()) {
        assert!(seen.contains(flag), "a flag without its event");
    }
    let tx: Vec<_> = NAMES
        .iter()
        .map(|name| transaction.tx(name).map(<[u8]>::to_vec))
        .collect();
    if probed {
        if let Some(probe) = &tx[0] {
            let seen: usize = std::str::from_utf8(probe).unwrap().parse().unwrap();
            assert!(seen <= MATCHES, "a link saw more values than the limit");
        }
        assert!(
            tx[1].is_none(),
            "more arguments, cookies or headers than the limit"
        );
    }
    Outcome {
        decisions,
        events,
        flags,
        tx,
    }
}

fn run(engine: &Arc<Engine>, input: Input<'_>, probed: bool) -> Outcome {
    finish(start(engine, input), input, probed)
}

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(6, |&b| b == 0xff);
    let mut part = |most: usize| {
        let part = parts.next().unwrap_or_default();
        &part[..part.len().min(most)]
    };
    let picks = part(2 * PICKS);
    let argument = part(48);
    let free = part(512);
    let input = Input {
        target: part(2048),
        headers: part(1024),
        body: part(4096),
    };

    let mut text = rules(picks, argument);
    // The free directives stay out when the rule file does not load with them.
    let with_free = format!("{text}{}\n", String::from_utf8_lossy(free));
    // No `Include` and no phrase file: there is no file to read.
    let (first, probed) = match engine(&with_free, false) {
        Some(first) => {
            text = with_free;
            (first, free.is_empty())
        }
        None => match engine(&text, false) {
            Some(first) => (first, true),
            None => return,
        },
    };
    let second = engine(&text, false).expect("the same rules load again");

    let result = run(&first, input, probed);
    assert!(
        result.decisions.iter().flatten().count() <= 1,
        "two decisions"
    );
    let detect = engine(&text, true).expect("the same rules load again");
    let detected = run(&detect, input, probed);
    assert!(detected.decisions == [None, None], "a decision to detect");
    if probed {
        let allows = allows(picks);
        if allows.is_empty() && result.decisions == [None, None] {
            assert!(detected.events == result.events, "other events");
        } else {
            let allowed = result
                .events
                .iter()
                .position(|e| matches!(e, Event::Rule(m) if allows.contains(&m.id)));
            let mut end = allowed.map_or(result.events.len(), |at| at + 1);
            // An `allow` over the event limit has no message.
            if !allows.is_empty() {
                end = end.min(EVENTS);
            }
            let end = end.min(result.events.len());
            assert!(
                detected.events.get(..end) == Some(&result.events[..end]),
                "other events before the decision"
            );
        }
    }
    let started = start(&first, input);
    let other = run(&first, OTHER, probed);
    assert!(
        finish(started, input, probed) == result,
        "the same request gives another result"
    );
    assert!(
        run(&second, OTHER, probed) == other,
        "a request changed the one after it"
    );
    assert!(
        run(&second, input, probed) == result,
        "another engine, another result"
    );
});
