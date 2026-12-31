// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The operators against the results of libmodsecurity 3.0.19. A test of an
//! operator without code is ignored; `pending_is_right` keeps that list honest.

#[macro_use]
mod operator_support;

use std::collections::{BTreeSet, HashMap};

use operator_support::adapter::{self, Captures, Error, Operator, Options, PENDING};
use operator_support::checks;
use operator_support::crs;
use operator_support::vectors::{self, Case, OPERATORS, load, load_crs};

fn run(operator: &str) {
    let result = checks::vectors(&adapter::compile, operator, &load(operator));
    if let Err(failures) = result {
        panic!("{failures}");
    }
}

operator_tests! { run:
    begins_with "beginsWith";
    contains "contains";
    detect_sqli "detectSQLi";
    detect_xss "detectXSS";
    ends_with "endsWith";
    eq "eq";
    ge "ge";
    gt "gt";
    ip_match "ipMatch";
    lt "lt";
    pm "pm";
    pm_from_file "pmFromFile";
    rx "rx";
    streq "streq";
    unconditional_match "unconditionalMatch";
    validate_byte_range "validateByteRange";
    validate_url_encoding "validateUrlEncoding";
    validate_utf8_encoding "validateUtf8Encoding";
    within "within";
}

/// The CRS cases, each with the argument of its rule.
fn crs_cases() -> Vec<Case> {
    let arguments = crs::rx_arguments();
    load_crs()
        .into_iter()
        .map(|c| Case {
            argument: arguments[&(c.rule, c.link)].clone().into_bytes(),
            ..c.case
        })
        .collect()
}

#[test]
fn rx_on_crs_patterns() {
    if let Err(failures) = checks::vectors(&adapter::compile, "rx", &crs_cases()) {
        panic!("{failures}");
    }
}

/// A repeated group that can also match nothing: PCRE2 keeps the last, empty round
/// as its capture, the regex crate the last one with bytes.
const REPEATED_EMPTY: [&[u8]; 2] = [b"(a*)+", b"(?:(a?))*"];

/// Patterns that PCRE2 and the regex crate read differently, with those that have
/// no equal.
#[test]
fn rx_syntax() {
    let cases = vectors::parse(&vectors::read("op-crs/syntax.tv")).expect("syntax.tv");
    assert_eq!(cases.len(), 106);
    let (refused, cases): (Vec<Case>, Vec<Case>) =
        cases.into_iter().partition(|c| c.argument == b"[^a]^$");
    let (repeated, cases): (Vec<Case>, Vec<Case>) = cases
        .into_iter()
        .partition(|c| REPEATED_EMPTY.contains(&c.argument.as_slice()));
    assert_eq!(repeated.len(), 2);
    for case in repeated {
        // The verdict is that of 3.0.19, the capture is not.
        assert_eq!(case.captures.get(1), Some(&Some(Vec::new())));
        let mut ours = case.clone();
        ours.captures[1] = Some(b"a".to_vec());
        assert_eq!(checks::vectors(&adapter::compile, "rx", &[ours]), Ok(()));
    }
    if let Err(failures) = checks::vectors(&adapter::compile, "rx", &cases) {
        panic!("{failures}");
    }
    for case in refused {
        let result = checks::compile_case(&adapter::compile, "rx", &case, Options::default());
        assert!(matches!(result, Err(Error::Refused(reason)) if reason.contains("last newline")));
    }
}

/// The patterns with "\x{HH}" are the ones that need another text for the regex
/// crate: it refuses four of them and reads the others differently.
const REWRITTEN: usize = 9;
/// The changes in them; a class with several of "\x{HH}" counts once.
const REWRITES: usize = 46;

fn distinct_patterns() -> BTreeSet<String> {
    crs::rx_arguments().into_values().collect()
}

#[test]
fn every_crs_pattern_compiles() {
    let mut refused = Vec::new();
    let (mut rewritten, mut places) = (0, 0);
    for pattern in distinct_patterns() {
        match adapter::compile("rx", pattern.as_bytes(), &[], Options::default()) {
            Ok(operator) => {
                rewritten += usize::from(operator.rewrites() > 0);
                places += operator.rewrites();
            }
            Err(error) => refused.push(format!("{pattern}: {error:?}")),
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    assert_eq!((rewritten, places), (REWRITTEN, REWRITES));
}

#[test]
fn crs_patterns_are_read() {
    assert_eq!(crs::rx_arguments().len(), 339);
    let patterns = distinct_patterns();
    assert_eq!(patterns.len(), 305);
    let wide = patterns.iter().filter(|p| p.contains("\\x{")).count();
    assert_eq!(wide, REWRITTEN);
    assert_eq!(crs_cases().len(), 169);
}

#[test]
fn every_vector_is_read() {
    let files: BTreeSet<String> = std::fs::read_dir(vectors::dir().join("op"))
        .expect("vectors/op")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .collect();
    let listed: BTreeSet<String> = OPERATORS.map(|(name, _)| format!("{name}.tv")).into();
    assert_eq!(files, listed);
    assert_eq!(NAMES, OPERATORS.map(|(name, _)| name));
    for (name, count) in OPERATORS {
        assert_eq!(load(name).len(), count, "{name}.tv");
    }
}

#[test]
fn pending_is_right() {
    assert_eq!(checks::pending(&adapter::compile, PENDING), Ok(()));
    assert_eq!(IGNORED, PENDING, "bring the ignore reasons up to date");
}

// Controls: the same checks against a fake that knows the answers from the file.

struct Replay(HashMap<Vec<u8>, (bool, Captures)>);

impl Operator for Replay {
    fn call(&self, value: &[u8], captures: &mut Captures) -> bool {
        captures.clear();
        let Some((matched, found)) = self.0.get(value) else {
            return false;
        };
        captures.clone_from(found);
        *matched
    }
}

type Built = Result<Box<dyn Operator>, Error>;

fn replay(cases: Vec<Case>, spoil: fn(&mut Captures)) -> Box<adapter::Compile> {
    Box::new(
        move |_: &str, argument: &[u8], _: &[(&str, &[u8])], _: Options| -> Built {
            let answers = cases
                .iter()
                .filter(|c| c.argument == argument)
                .map(|c| {
                    let mut captures = c.captures.clone();
                    spoil(&mut captures);
                    (c.input.clone(), (c.matched, captures))
                })
                .collect();
            Ok(Box::new(Replay(answers)))
        },
    )
}

fn check_text(text: &str, spoil: fn(&mut Captures)) -> Result<(), String> {
    let fake = replay(load("rx"), spoil);
    checks::vectors(&*fake, "rx", &vectors::parse(text)?)
}

#[test]
fn an_empty_data_file_is_passed_on() {
    let cases = vectors::parse("66 - 616263 0").expect("case");
    let result = checks::vectors(&adapter::compile, "pmFromFile", &cases);
    assert_eq!(result, Ok(()));
}

#[test]
fn a_changed_vector_byte_is_seen() {
    let text = vectors::read("op/rx.tv");
    assert_eq!(check_text(&text, |_| {}), Ok(()));
    let line = "616263 - 6162630a 1 616263\n";
    assert!(text.contains(line));
    for changed in [
        "616263 - 6162630b 1 616263\n",
        "616263 - 6162630a 1 616264\n",
        "616263 - 6162630a 0\n",
    ] {
        let result = check_text(&text.replacen(line, changed, 1), |_| {});
        assert!(
            result.is_err_and(|e| e.starts_with("1 differences:")),
            "{changed}"
        );
    }
}

#[test]
fn a_missing_capture_is_seen() {
    let text = vectors::read("op/rx.tv");
    let result = check_text(&text, |captures| {
        captures.pop();
    });
    assert!(result.is_err_and(|e| e.contains("ours:   match=1 []")));
}

#[test]
fn a_wrong_pending_list_is_seen() {
    // On the list with code.
    let result = checks::pending(&adapter::compile, &["detectXSS"]);
    assert!(result.is_err_and(|e| e.contains("detectXSS: not implemented is false")));
    // Not on the list without code.
    let missing = |name: &str, _: &[u8], _: &[(&str, &[u8])], _: Options| -> Built {
        if name == "detectXSS" {
            return Err(Error::NotImplemented);
        }
        Ok(Box::new(Replay(HashMap::new())))
    };
    let result = checks::pending(&missing, PENDING);
    assert!(result.is_err_and(|e| e.contains("detectXSS: not implemented is true")));
}
