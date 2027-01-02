// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What a rule engine needs beside a call: `@le`, regular expressions on collection
//! keys, the places of captures, the number reading of `@eq` and the shortest value
//! that can match. The fixed results are those of libmodsecurity 3.0.19.

mod operator_support;

use std::collections::BTreeSet;

use operator_support::crs;
use operator_support::vectors::{self, Case, OPERATORS, load, load_crs};
use waf_engine::operators::{
    Captured, Captures, Comparison, KeyPattern, Operator, Options, leading_int,
};

fn compile(name: &str, argument: &[u8], data: &[(&str, &[u8])]) -> Operator {
    Operator::compile(name, argument, data, Options::default())
        .unwrap_or_else(|e| panic!("{name} {}: {e}", argument.escape_ascii()))
}

#[test]
fn le_compares_as_3_0_19_does() {
    for (argument, value, matched) in [
        (&b"5"[..], &b"5"[..], true),
        (b"5", b"6", false),
        (b"5", b"4", true),
        (b"-1", b"", false),
        (b"0", b"abc", true),
        (b"9223372036854775807", b"99999999999999999999", true),
        (b"-9223372036854775808", b"-99999999999999999999", true),
        (b"12", b" \t\x0b12x", true),
        (b"4", b"5\x001", false),
        (b"5", b"5\x009", true),
        // Not read as "int", as @eq does.
        (b"0", b"2147483648", false),
        (b"", b"0", true),
        (b"", b"1", false),
        (b"", b"-1", true),
    ] {
        let at = format!("{} {}", argument.escape_ascii(), value.escape_ascii());
        let compiled = compile("le", argument, &[]);
        assert_eq!(compiled.call(value, None).matched, matched, "{at}");
        let comparison = Comparison::from_name("LE").expect("le");
        assert_eq!(comparison.matches(argument, value), matched, "{at}");
    }
}

#[test]
fn leading_int_reads_as_eq_does() {
    for (text, number) in [
        (&b""[..], 0),
        (b"+-1", 0),
        (b"0x10", 0),
        (b"010", 10),
        (b" \t\n\x0b\x0c\r+7x", 7),
        (b"7\x001", 7),
        (b"-7", -7),
        (b"2147483647", i32::MAX),
        (b"2147483648", 0),
        (b"-2147483648", i32::MIN),
        (b"-2147483649", 0),
        (b"99999999999999999999", 0),
    ] {
        assert_eq!(leading_int(text), number, "{}", text.escape_ascii());
        // @eq with the same number agrees.
        let argument = number.to_string();
        assert!(Comparison::Eq.matches(argument.as_bytes(), text));
        assert!(
            compile("eq", argument.as_bytes(), &[])
                .call(text, None)
                .matched
        );
    }
}

#[test]
fn coverage_operator_checks_the_address_length_limit() {
    let address = b"2001:0db8:0000:0000:0000:0000:192.168.100.100";
    assert_eq!(address.len(), 45);
    let operator = compile("ipMatch", address, &[]);
    assert!(operator.call(address, None).matched);
    let mut overlong = address.to_vec();
    overlong.push(b' ');
    assert!(!operator.call(&overlong, None).matched);
}

#[test]
fn coverage_operator_reports_rewrites_only_for_patterns() {
    let plain = compile("streq", b"a{", &[]);
    assert!(plain.call(b"a{", None).matched);
    assert_eq!(plain.rewrites(), 0);
    let pattern = compile("rx", b"a{", &[]);
    assert!(pattern.call(b"a{", None).matched);
    assert_eq!(pattern.rewrites(), 1);
}

#[test]
fn coverage_operator_preserves_pattern_parse_diagnostics() {
    assert!(Operator::compile("rx", b"(a)", &[], Options::default()).is_ok());
    let error = Operator::compile("rx", b"(a", &[], Options::default()).unwrap_err();
    assert_eq!(error.to_string(), "pattern: unclosed group");
}

#[test]
fn coverage_operator_preserves_grouped_captures() {
    let operator = compile("rx", b"(red)( blue)?", &[]);
    let mut captures = Captures::new();
    let value = b"a red blue";
    assert!(operator.call(value, Some(&mut captures)).matched);
    assert_eq!(captures.len(), 3);
    assert_eq!(captures.part(0), Some(Captured::Value(2..10)));
    assert_eq!(captures.part(1), Some(Captured::Value(2..5)));
    assert_eq!(captures.part(2), Some(Captured::Value(5..10)));
    assert!(operator.call(b"red", Some(&mut captures)).matched);
    assert_eq!(captures.part(2), None);
    assert!(!operator.call(b"blue", Some(&mut captures)).matched);
    assert!(captures.is_empty());
}

/// Key pattern, key, and whether 3.0.19 selects the key with `REQUEST_HEADERS:/re/`
/// and leaves it out with `!REQUEST_HEADERS:/re/`.
const KEYS: &[(&[u8], &[u8], bool)] = &[
    (b"^abc$", b"abc", true),
    (b"^abc$", b"ABC", true),
    (b"^abc$", b"aBc", true),
    (b"^abc$", b"abc\n", true),
    (b"^abc$", b"x\nabc", true),
    (b"^abc$", b"abc\nx", true),
    (b"^abc$", b"xabc", false),
    (b"a.c", b"a\nc", true),
    (b"a.c", b"abc", true),
    (b"a.c", b"xxAbCxx", true),
    (b"a.c", b"ac", false),
    (b"a.c", b"a\r\nc", false),
    (b"(?m)^abc$", b"x\nabc\ny", true),
    (b"(?m)^abc$", b"xabc", false),
    (b"(?m)^", b"a\n", true),
    (b"(?m)^", b"\n", true),
    (b"\\xc9", b"\xc9", true),
    (b"\\xc9", b"\xe9", false),
    (b"[^a]b", b"Ab", false),
    (b"[^a]b", b"ab", false),
    (b"[^a]b", b"cb", true),
    (b"a\\/b", b"A/B", true),
    (b"a\\/b", b"a\\b", false),
    (b"^x[[:lower:]]+$", b"XAB", true),
    (b"^x[[:lower:]]+$", b"xa1", false),
    (b"^\\d+\\s\\w$", b"12\x0b_", true),
    (b"a$b", b"a\nb", false),
    (b"^$", b"a", false),
    (b"^$", b"\n", true),
    // A set operator to the regex crate, which it applies with case ignored.
    (b"^[a~~A~]$", b"a", true),
    (b"^[a~~A~]$", b"A", true),
    (b"^[^a~~A~]$", b"a", false),
];

#[test]
fn key_patterns_select_as_3_0_19_does() {
    for &(pattern, key, matched) in KEYS {
        let compiled = KeyPattern::compile(pattern).expect("pattern");
        assert_eq!(
            compiled.is_match(key),
            matched,
            "/{}/ {}",
            pattern.escape_ascii(),
            key.escape_ascii()
        );
    }
    // 3.0.19 reads an empty one as ".*".
    let empty = KeyPattern::compile(b"").expect("empty");
    assert!(empty.is_match(b"") && empty.is_match(b"a\nb"));
}

#[test]
fn key_patterns_have_the_limits_of_rx() {
    assert!(KeyPattern::compile(b"(?:[ab]{100}){100}").is_ok());
    for (pattern, reason) in [
        (&b"(?:[ab]{1000}){200}"[..], "size limit"),
        (b"a(?=b)", "not supported"),
        (b"a++", "never gives back"),
        (b"(", "pattern"),
        (b"a\0", "NUL"),
        (b"[^a]^$", "after the last newline"),
        // 3.0.19 takes these two; @rx refuses them too.
        (b"(?m)b^", "after the last newline"),
        (b"x^$|q$", "after the last newline"),
    ] {
        let error = KeyPattern::compile(pattern).expect_err("refused");
        assert!(error.to_string().contains(reason), "{error}");
    }
}

/// Every vector with its argument: our own, those of CRS and those on syntax.
fn all_cases() -> Vec<(&'static str, Case)> {
    let mut cases: Vec<(&str, Case)> = Vec::new();
    for (operator, _) in OPERATORS {
        cases.extend(load(operator).into_iter().map(|case| (operator, case)));
    }
    let syntax = vectors::parse(&vectors::read("op-crs/syntax.tv")).expect("syntax.tv");
    // Without those that differ from 3.0.19, see operator_vectors.rs.
    let differ: [&[u8]; 3] = [b"[^a]^$", b"(a*)+", b"(?:(a?))*"];
    let syntax = syntax
        .into_iter()
        .filter(|case| !differ.contains(&case.argument.as_slice()));
    cases.extend(syntax.map(|case| ("rx", case)));
    let arguments = crs::rx_arguments();
    cases.extend(load_crs().into_iter().map(|c| {
        let argument = arguments[&(c.rule, c.link)].clone().into_bytes();
        ("rx", Case { argument, ..c.case })
    }));
    cases
}

fn of_case(operator: &str, case: &Case) -> Operator {
    let name = String::from_utf8_lossy(&case.argument);
    // Passed also when empty; operators without files ignore it.
    compile(operator, &case.argument, &[(&name, &case.data)])
}

#[test]
fn a_case_with_an_empty_data_file_compiles() {
    let cases = vectors::parse("66 - 616263 0").expect("case");
    let compiled = of_case("pmFromFile", &cases[0]);
    assert!(!compiled.call(&cases[0].input, None).matched);
}

#[test]
fn the_parts_of_captures_are_their_places() {
    let (mut places, mut unset, mut texts) = (0, 0, 0);
    let mut captures = Captures::new();
    for (operator, case) in all_cases() {
        of_case(operator, &case).call(&case.input, Some(&mut captures));
        let at = format!("{operator} {}", case.argument.escape_ascii());
        for number in 0..captures.len().max(case.captures.len()) + 1 {
            let expected = case.captures.get(number).and_then(Option::as_deref);
            let part = match captures.part(number) {
                Some(Captured::Value(range)) => {
                    places += 1;
                    Some(&case.input[range])
                }
                Some(Captured::Text(text)) => {
                    assert_ne!(operator, "rx", "{at}: a copy");
                    texts += 1;
                    Some(text)
                }
                None => {
                    unset += usize::from(number < captures.len());
                    None
                }
            };
            assert_eq!(part, expected, "{at}: capture {number}");
        }
    }
    assert!(
        places > 200 && unset > 0 && texts > 0,
        "{places} {unset} {texts}"
    );
}

/// A group that takes no part in the match still has its place.
#[test]
fn len_counts_the_captures_that_are_not_set() {
    let operator = compile("rx", b"(a)|(b)", &[]);
    let mut captures = Captures::new();
    assert!(operator.call(b"a", Some(&mut captures)).matched);
    assert_eq!(captures.len(), 3);
    assert_eq!(captures.get(b"a", 1), Some(&b"a"[..]));
    assert!(captures.part(2).is_none());
}

#[test]
fn shortest_is_known_where_it_is_evident() {
    for (name, argument, shortest) in [
        ("rx", "", 0),
        ("rx", "a{3}b", 4),
        ("rx", "ab|c", 1),
        ("rx", r"^$", 0),
        ("rx", r"\b\d*", 0),
        ("rx", r"(?i)union\s+select", 12),
        ("pm", "abc de fghi", 2),
        ("pm", "", 0),
        ("beginsWith", "abc", 3),
        ("contains", "abcd", 4),
        ("contains", "", 0),
        ("endsWith", "ab", 2),
        ("streq", "hello", 5),
        ("within", "abc", 0),
        ("eq", "0", 0),
        ("eq", "5", 1),
        ("ge", "0", 0),
        ("ge", "1", 1),
        ("gt", "-1", 0),
        ("gt", "0", 1),
        ("le", "0", 0),
        ("le", "-1", 1),
        ("lt", "1", 0),
        ("lt", "0", 1),
        ("unconditionalMatch", "", 0),
        ("ipMatch", "10.0.0.1", 7),
        ("ipMatch", "10.0.0.1,::1", 2),
        ("validateByteRange", "1-255", 1),
        ("validateUrlEncoding", "", 1),
        ("validateUtf8Encoding", "", 1),
        ("detectSQLi", "", 1),
        ("detectXSS", "", 1),
    ] {
        for prefilter in [true, false] {
            let options = Options {
                prefilter,
                ..Options::default()
            };
            let compiled =
                Operator::compile(name, argument.as_bytes(), &[], options).expect("operator");
            assert_eq!(compiled.shortest(), shortest, "{name} {argument}");
            if shortest > 0 {
                assert!(!compiled.call(b"", None).matched, "{name} {argument}");
            }
        }
    }
}

/// No value that 3.0.19 matches is shorter than the bound.
#[test]
fn no_match_of_a_vector_is_shorter_than_shortest() {
    let mut bounded = 0;
    for (operator, case) in all_cases() {
        if case.matched {
            let shortest = of_case(operator, &case).shortest();
            assert!(
                case.input.len() >= shortest,
                "{operator} {}: {} bytes match, shortest {shortest}",
                case.argument.escape_ascii(),
                case.input.len()
            );
            bounded += usize::from(shortest > 0);
        }
    }
    assert!(bounded > 100, "{bounded}");
}

/// Stretches of the texts that are shorter than `bound`: every one that lacks one
/// byte, some shorter ones, and all values of up to one byte.
fn shorter(texts: &[Vec<u8>], bound: usize) -> BTreeSet<Vec<u8>> {
    let mut values = BTreeSet::from([Vec::new()]);
    if bound > 1 {
        values.extend((0..=255).map(|byte| vec![byte]));
    }
    for length in [bound / 2, bound.saturating_sub(2), bound - 1] {
        for text in texts.iter().filter(|_| length > 0) {
            values.extend(text.windows(length).map(<[u8]>::to_vec));
        }
    }
    values
}

/// Fails on a match of a value shorter than the bound; says whether a value of just
/// that length matched.
fn check_bound(operator: &Operator, texts: &[Vec<u8>], at: &str) -> bool {
    let bound = operator.shortest();
    if bound == 0 {
        return false;
    }
    for value in shorter(texts, bound) {
        assert!(
            !operator.call(&value, None).matched,
            "{at}: \"{}\" matches, shortest {bound}",
            value.escape_ascii()
        );
    }
    texts.iter().any(|text| {
        text.windows(bound)
            .any(|value| operator.call(value, None).matched)
    })
}

#[test]
fn no_short_value_matches_a_crs_pattern() {
    let regression = crs::regression_lines();
    let mut common = BTreeSet::new();
    for (_, case) in all_cases() {
        if case.matched && case.input.len() <= 256 {
            common.insert(case.input);
        }
    }
    let mut done = BTreeSet::new();
    let (mut bounded, mut reached) = (0, 0);
    for ((rule, _), pattern) in crs::rx_arguments() {
        if !done.insert(pattern.clone()) {
            continue;
        }
        let mut texts: Vec<Vec<u8>> = common.iter().cloned().collect();
        let own = regression.get(&rule).into_iter().flatten();
        texts.extend(
            own.take(40)
                .map(|line| line[..line.len().min(256)].to_vec()),
        );
        let compiled = compile("rx", pattern.as_bytes(), &[]);
        bounded += usize::from(compiled.shortest() > 0);
        reached += usize::from(check_bound(&compiled, &texts, &pattern));
    }
    assert!(bounded > 250, "{bounded}");
    // The bound is not just low: for these, a value of that length matches.
    assert!(reached >= REACHED, "{reached}");
}

/// Set from a run; a lower number means that the texts lost matches.
const REACHED: usize = 132;

#[test]
fn no_short_value_matches_a_crs_phrase_list() {
    let data = crs::data_files();
    let mut lists: Vec<(Operator, Vec<Vec<u8>>)> = Vec::new();
    for (name, content) in &data {
        let operator = compile(
            "pmFromFile",
            name.as_bytes(),
            &[(name.as_str(), content.as_slice())],
        );
        let phrases = content
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty() && line[0] != b'#')
            .map(<[u8]>::to_vec);
        lists.push((operator, phrases.collect()));
    }
    for argument in crs::pm_arguments().values() {
        let phrases = argument.split_whitespace().map(|p| p.as_bytes().to_vec());
        lists.push((compile("pm", argument.as_bytes(), &[]), phrases.collect()));
    }
    assert_eq!(lists.len(), 24);
    for (number, (operator, phrases)) in lists.iter().enumerate() {
        assert!(operator.shortest() > 0, "list {number}");
        let reached = check_bound(operator, phrases, &format!("list {number}"));
        assert!(reached, "list {number}: no phrase has the shortest length");
    }
}
