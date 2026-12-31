// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the vectors do not show: the time grows with the value, not with its
//! square, and a prefilter changes no result. A test of an operator without code
//! is ignored.

#[macro_use]
mod operator_support;

use std::collections::BTreeSet;
use std::hint::black_box;

use operator_support::adapter::{self, Captures, Operator, Options, PENDING};
use operator_support::checks::{self, compile_case};
use operator_support::crs;
use operator_support::vectors::{OPERATORS, load};

/// Argument and repeated unit. The values do not match, so that all of it is
/// read; several hold the literal a prefilter would look for.
type Shapes = &'static [(&'static str, &'static [u8])];

fn shapes(operator: &str) -> Shapes {
    match operator {
        "rx" => &[
            (r"(?i)union\s+(?:all\s+)?select", b"union "),
            (r"(?i)union[\s\S]{0,100}?from", b"union all "),
            (r"^(?:\d+)?$", b"a\n"),
            (r"(?:a+a+)+b", b"a"),
        ],
        "pm" => &[("abcd abce bcde", b"abc"), ("aaaaaaaaab", b"a")],
        // The first five are quadratic in the library without our limit.
        "detectSQLi" => &[
            ("", b"DIV.DIV."),
            ("", b"DIV`"),
            ("", b"a."),
            ("", b"MD5`.\xc3\xa9."),
            ("", b"'DIV.\"--x"),
            ("", b"1,"),
            ("", b"<a "),
            ("", b"/*"),
            ("", b"--x\n"),
            ("", b"$a"),
            ("", b"$abc$x"),
            ("", b"x'0g"),
            ("", b"'\\"),
            ("", b"%sp_passwor"),
        ],
        "detectXSS" => &[
            ("", b"<"),
            ("", b"<a "),
            ("", b"/*"),
            ("", b"a=\""),
            ("", b"<a href=x "),
            ("", b"<!-- -\0"),
            ("", b"on\0"),
            ("", b"href=&#0"),
        ],
        _ => panic!("no shapes for {operator}"),
    }
}

fn scaling(operator: &str) {
    for &(argument, unit) in shapes(operator) {
        let compiled = adapter::compile(operator, argument.as_bytes(), &[], Options::default())
            .unwrap_or_else(|e| panic!("{operator} {argument}: {e:?}"));
        if let Err(failure) = checks::scaling(&*compiled, unit) {
            panic!("{operator} {argument}: {failure}");
        }
    }
}

mod scale {
    use super::scaling;

    operator_tests! { scaling:
        rx "rx";
        pm "pm";
        detect_sqli "detectSQLi";
        detect_xss "detectXSS";
    }

    #[test]
    fn pending_is_right() {
        super::ignored_is_right(NAMES, IGNORED);
    }
}

fn ignored_is_right(names: &[&str], ignored: &[&str]) {
    let want: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| PENDING.contains(n))
        .collect();
    assert_eq!(ignored, want, "bring the ignore reasons up to date");
}

fn both(operator: &str, argument: &[u8], data: &[(&str, &[u8])]) -> [Box<dyn Operator>; 2] {
    [true, false].map(|prefilter| {
        adapter::compile(operator, argument, data, Options { prefilter })
            .unwrap_or_else(|e| panic!("{operator} {}: {e:?}", checks::show(argument)))
    })
}

/// Every vector argument on every input of its file.
fn prefilter(operator: &str) {
    let cases = load(operator);
    let values: Vec<&[u8]> = cases
        .iter()
        .map(|c| &c.input[..])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut done = BTreeSet::new();
    for case in &cases {
        if !done.insert((&case.argument, &case.data)) {
            continue;
        }
        let [on, off] = [true, false].map(|prefilter| {
            compile_case(&adapter::compile, operator, case, Options { prefilter })
                .unwrap_or_else(|e| panic!("line {}: {e:?}", case.line))
        });
        if let Err(failure) = checks::prefilter(&*on, &*off, &values) {
            panic!("{operator} {}: {failure}", checks::show(&case.argument));
        }
    }
}

mod same {
    use super::prefilter;

    operator_tests! { prefilter:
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

    #[test]
    fn pending_is_right() {
        assert_eq!(NAMES, super::OPERATORS.map(|(name, _)| name));
        super::ignored_is_right(NAMES, IGNORED);
    }
}

/// Patterns that must match at least one of their values, so that the comparison
/// is not one of nothing against nothing.
const MATCHING: usize = 200;

/// Every CRS pattern on the vector inputs and on the lines of its rule's
/// regression tests, as written and in upper case.
#[test]
fn prefilter_on_crs_patterns() {
    let mut common = BTreeSet::new();
    for (operator, _) in OPERATORS {
        common.extend(load(operator).into_iter().map(|c| c.input));
    }
    common.retain(|value| value.len() <= 4096);
    let regression = crs::regression_lines();
    let mut done = BTreeSet::new();
    let (mut matching, mut prefiltered) = (0, 0);
    for ((rule, _), pattern) in crs::rx_arguments() {
        if !done.insert(pattern.clone()) {
            continue;
        }
        let own: Vec<Vec<u8>> = regression
            .get(&rule)
            .into_iter()
            .flatten()
            .flat_map(|line| [line.clone(), line.to_ascii_uppercase()])
            .collect();
        let values: Vec<&[u8]> = common.iter().chain(&own).map(Vec::as_slice).collect();
        let [on, off] = both("rx", pattern.as_bytes(), &[]);
        prefiltered += usize::from(on.prefiltered());
        match checks::prefilter(&*on, &*off, &values) {
            Ok(any) => matching += usize::from(any),
            Err(failure) => panic!("rule {rule} {pattern}: {failure}"),
        }
    }
    assert!(matching >= MATCHING, "only {matching} patterns matched");
    assert!(prefiltered > 0, "no pattern has a prefilter");
}

// Controls with fakes.

/// Work that grows with the length, or with its square.
struct Work {
    square: bool,
}

impl Operator for Work {
    fn call(&self, value: &[u8], _: &mut Captures) -> bool {
        let steps = if self.square {
            (value.len() / 1024).pow(2)
        } else {
            value.len() / 16
        };
        for step in 0..steps {
            black_box(step);
        }
        false
    }
}

#[test]
fn quadratic_time_is_seen() {
    assert_eq!(checks::scaling(&Work { square: false }, b"a"), Ok(()));
    let result = checks::scaling(&Work { square: true }, b"a");
    assert!(result.is_err_and(|e| e.contains("times as long")));
}

/// Equality, or with `lossy` a prefilter that wrongly drops upper case.
struct Equal {
    lossy: bool,
}

impl Operator for Equal {
    fn call(&self, value: &[u8], captures: &mut Captures) -> bool {
        captures.clear();
        value.eq_ignore_ascii_case(b"ab") && !(self.lossy && value == b"AB")
    }

    fn prefiltered(&self) -> bool {
        self.lossy
    }
}

#[test]
fn a_prefilter_that_changes_a_result_is_seen() {
    let values: [&[u8]; 3] = [b"ab", b"AB", b"c"];
    let (full, lossy) = (Equal { lossy: false }, Equal { lossy: true });
    assert_eq!(checks::prefilter(&full, &full, &values), Ok(true));
    assert_eq!(checks::prefilter(&full, &full, &values[2..]), Ok(false));
    let result = checks::prefilter(&lossy, &full, &values);
    assert!(result.is_err_and(|e| e.starts_with("\"AB\"")));
    // The switch did nothing.
    assert!(checks::prefilter(&lossy, &lossy, &values).is_err());
}
