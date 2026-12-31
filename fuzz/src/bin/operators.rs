// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The operators on arbitrary arguments and values. An argument is refused when it is
//! compiled. Each call that is not refused is checked as listed below.
//!
//! An input is: the operator (a place in `NAMES`), the flags (1: the rule is negated,
//! 2: also compare `@rx` with a key pattern, or a phrase file with a list too long for a
//! DFA), the length of the argument in two bytes, low byte first, the argument, and the value.
//! A length beyond the input is cut to the input. Phrase arguments are cut to 512 bytes.
//!
//! Checks:
//! - With captures and without, the outcome is the same. Without a match, no capture is kept.
//! - Each capture is a range of the value or a text, and `get` returns what `part` names.
//! - `rx` groups lie inside the match, and in a simple pattern there is one for each "(".
//!   A `pm` phrase occurs in the value, ignoring case, or is empty. A `detectSQLi`
//!   fingerprint is 1 to 5 bytes. `detectXSS` captures the whole value.
//! - No match when `may_match` says no, and no match shorter than `shortest`.
//! - Only `detectSQLi` may report an incomplete result, for more than 256 bytes with more
//!   than 14 of "." and "`". It must for 4000 bytes or more of only "DIV.".
//! - The verdict is the one `expected` works out in a simple way: for all operators but `pm`,
//!   `detectSQLi` and `detectXSS`, and for `rx` only when the pattern is plain text. The two
//!   detectors must find one well-known attack each.
//! - Two `rx` patterns with a "^" that nothing has to follow give the match of `caret`.
//! - Comparison operators agree with `Comparison`.
//! - A negated rule fires exactly when the plain operator does not match. The exception is
//!   `ipMatch` with a NUL byte within the first 46 bytes: the plain verdict is that of the
//!   bytes before it, and a negated rule always fires.
//! - With flag 2, `rx` agrees with a key pattern, which is `@rx` with `(?i)` in front. Both
//!   refuse the same arguments, except that the extra `(?i)` may add nesting.
//! - Phrase operators give the same verdict and phrase with the prefilter off, or with flag 1
//!   for a negated rule.
//! - With flag 2, a phrase file with 128 more phrases gives the same verdict and phrase, unless
//!   the value holds every byte from 0x80 to 0xff.

#![no_main]

use std::net::IpAddr;
use std::ops::Range;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use waf_engine::operators::{
    Captured, Captures, Comparison, CompileError, Facts, KeyPattern, Operator, Options, Outcome,
};

const NAMES: [&str; 20] = [
    "rx",
    "pm",
    "pmFromFile",
    "ipMatch",
    "validateByteRange",
    "validateUrlEncoding",
    "validateUtf8Encoding",
    "detectSQLi",
    "detectXSS",
    "unconditionalMatch",
    "beginsWith",
    "contains",
    "endsWith",
    "streq",
    "within",
    "eq",
    "ge",
    "gt",
    "lt",
    "le",
];

/// Longer arguments of the phrase operators are cut here: building a DFA for more takes
/// most of the run. `without_dfa` covers the long lists.
const PHRASES: usize = 512;

/// Leaves captures behind, so that each call below starts with some.
static BEFORE: LazyLock<Operator> =
    LazyLock::new(|| Operator::compile("rx", b"(a)(b)", &[], Options::default()).expect("rx"));

fn compile(name: &str, argument: &[u8], options: Options) -> Result<Operator, CompileError> {
    if name == "pmFromFile" {
        Operator::compile(name, b"list", &[("list", argument)], options)
    } else {
        Operator::compile(name, argument, &[], options)
    }
}

/// One call, with captures and without.
fn call(operator: &Operator, value: &[u8]) -> (Outcome, Captures) {
    let mut captures = Captures::new();
    BEFORE.call(b"ab", Some(&mut captures));
    let outcome = operator.call(value, Some(&mut captures));
    assert!(operator.call(value, None) == outcome, "without captures");
    assert!(
        outcome.matched || captures.is_empty(),
        "captures of no match"
    );
    (outcome, captures)
}

/// Every capture lies in the value or is text, and `get` gives what `part` names.
fn parts(captures: &Captures, value: &[u8]) {
    for number in 0..captures.len() {
        let expected = match captures.part(number) {
            Some(Captured::Value(range)) => {
                Some(value.get(range).expect("a capture outside the value"))
            }
            Some(Captured::Text(text)) => Some(text),
            None => None,
        };
        assert!(captures.get(value, number) == expected, "get and part");
    }
    assert!(captures.part(captures.len()).is_none());
}

/// What each operator captures when it matches.
fn captured(name: &str, argument: &[u8], value: &[u8], captures: &Captures) {
    match name {
        "rx" if !argument.is_empty() => {
            let Some(Captured::Value(whole)) = captures.part(0) else {
                panic!("rx without TX.0 in the value");
            };
            // Without these, each "(" starts a group. One in "(a){0}" is left out.
            if !argument.iter().any(|b| b"\\[?{".contains(b)) {
                let groups = argument.iter().filter(|&&b| b == b'(').count();
                assert!(captures.len() == groups + 1, "the number of groups");
            }
            for number in 1..captures.len() {
                match captures.part(number) {
                    Some(Captured::Value(group)) => assert!(
                        whole.start <= group.start && group.end <= whole.end,
                        "a group outside the match"
                    ),
                    Some(Captured::Text(_)) => panic!("rx captured text"),
                    None => {}
                }
            }
        }
        "pm" | "pmFromFile" => {
            let Some(Captured::Text(phrase)) = captures.part(0) else {
                panic!("pm without its phrase");
            };
            assert!(captures.len() == 1);
            assert!(
                phrase.is_empty()
                    || value
                        .windows(phrase.len())
                        .any(|here| here.eq_ignore_ascii_case(phrase)),
                "the phrase is not in the value"
            );
        }
        "detectSQLi" => {
            let Some(Captured::Text(fingerprint)) = captures.part(0) else {
                panic!("detectSQLi without a fingerprint");
            };
            assert!(captures.len() == 1 && (1..=5).contains(&fingerprint.len()));
        }
        "detectXSS" => {
            assert!(captures.len() == 1);
            assert!(captures.part(0) == Some(Captured::Value(0..value.len())));
        }
        _ => assert!(captures.is_empty(), "{name} captured"),
    }
}

fn is_space(byte: u8) -> bool {
    b" \t\n\x0b\x0c\r".contains(&byte)
}

/// The number a text starts with, cut to the range of an `i64`.
fn number(text: &[u8]) -> i128 {
    let start = text.iter().take_while(|&&b| is_space(b)).count();
    let (sign, digits) = match &text[start..] {
        [b'-', digits @ ..] => (-1, digits),
        [b'+', digits @ ..] => (1, digits),
        digits => (1, digits),
    };
    let size = digits
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0, |n: i128, b| (n * 10 + i128::from(b - b'0')).min(1 << 64));
    (sign * size).clamp(i64::MIN.into(), i64::MAX.into())
}

/// The number as `@eq` reads it: 0 when it does not fit in an `i32`.
fn int(text: &[u8]) -> i32 {
    i32::try_from(number(text)).unwrap_or(0)
}

fn address(text: &[u8]) -> Option<IpAddr> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// Whether the address before the first NUL byte is in a network of the list. A network
/// of zero bits does not compile, so no shift below is too far.
fn in_networks(list: &[u8], value: &[u8]) -> bool {
    let Some(value) = value.split(|&b| b == 0).next().and_then(address) else {
        return false;
    };
    list.split(|&b| b == b'\n')
        .filter_map(|line| line.split(|&b| b == b'#').next())
        .flat_map(|line| line.split(|&b| b == b','))
        .any(|item| {
            let mut parts = item.split(|&b| b == b'/');
            let network = parts.next().and_then(address);
            let bits = parts
                .next()
                .and_then(|bits| std::str::from_utf8(bits).ok()?.parse::<u32>().ok());
            match (network, value) {
                (Some(IpAddr::V4(a)), IpAddr::V4(b)) => {
                    (u32::from(a) ^ u32::from(b)) >> (32 - bits.unwrap_or(32)) == 0
                }
                (Some(IpAddr::V6(a)), IpAddr::V6(b)) => {
                    (u128::from(a) ^ u128::from(b)) >> (128 - bits.unwrap_or(128)) == 0
                }
                _ => false,
            }
        })
}

/// Whether a list as "9,10,32-126" has this byte.
fn in_byte_range(list: &[u8], byte: u8) -> bool {
    list.split(|&b| b == b',').any(|item| {
        let mut ends = item.splitn(2, |&b| b == b'-').map(number);
        let first = ends.next().unwrap_or(0);
        (first..=ends.next().unwrap_or(first)).contains(&byte.into())
    })
}

/// Whether the value is UTF-8, where the numbers above U+10FFFF after F4 are good too.
fn is_utf8(mut value: &[u8]) -> bool {
    loop {
        value = match value {
            [] => return true,
            [0..=0x7f, rest @ ..]
            | [0xc2..=0xdf, 0x80..=0xbf, rest @ ..]
            | [0xe0, 0xa0..=0xbf, 0x80..=0xbf, rest @ ..]
            | [0xed, 0x80..=0x9f, 0x80..=0xbf, rest @ ..]
            | [
                0xe1..=0xec | 0xee | 0xef,
                0x80..=0xbf,
                0x80..=0xbf,
                rest @ ..,
            ]
            | [0xf0, 0x90..=0xbf, 0x80..=0xbf, 0x80..=0xbf, rest @ ..]
            | [
                0xf1..=0xf4,
                0x80..=0xbf,
                0x80..=0xbf,
                0x80..=0xbf,
                rest @ ..,
            ] => rest,
            _ => return false,
        }
    }
}

/// The verdict that an argument which compiles must give, for the operators where that
/// is simple. It uses nothing of the engine.
fn expected(name: &str, argument: &[u8], value: &[u8]) -> Option<bool> {
    let inside = |part: &[u8], whole: &[u8]| {
        part.is_empty() || whole.windows(part.len()).any(|here| here == part)
    };
    Some(match name {
        "rx" if argument
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b' ') =>
        {
            inside(argument, value)
        }
        "pmFromFile" => argument
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty() && line.iter().find(|&&b| !is_space(b)) != Some(&b'#'))
            .any(|phrase| {
                value
                    .windows(phrase.len())
                    .any(|here| here.eq_ignore_ascii_case(phrase))
            }),
        "ipMatch" => in_networks(argument, value),
        "validateByteRange" => value.iter().any(|&b| !in_byte_range(argument, b)),
        "validateUrlEncoding" => (0..value.len()).any(|at| {
            value[at] == b'%'
                && !value
                    .get(at + 1..at + 3)
                    .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        }),
        "validateUtf8Encoding" => !is_utf8(value),
        "unconditionalMatch" => true,
        "detectSQLi" if value == b"1' OR '1'='1" => true,
        "detectXSS" if value == b"<script>alert(1)</script>" => true,
        "beginsWith" => value.get(..argument.len()) == Some(argument),
        "contains" => inside(argument, value),
        "endsWith" => value
            .len()
            .checked_sub(argument.len())
            .is_some_and(|at| value[at..] == *argument),
        "streq" => value == argument,
        "within" => inside(value, argument),
        "eq" => int(value) == int(argument),
        "ge" => number(value) >= number(argument),
        "gt" => number(value) > number(argument),
        "lt" => number(value) < number(argument),
        "le" => number(value) <= number(argument),
        _ => return None,
    })
}

/// The match of two patterns where "^" can stand at the end of the value: it does not
/// match there after a newline. `None` for other patterns.
fn caret(argument: &[u8], value: &[u8]) -> Option<Option<Range<usize>>> {
    let starts = |at: usize| at == 0 || at < value.len() && value[at - 1] == b'\n';
    let ends = |at: usize| value.get(at).is_none_or(|&b| b == b'\n');
    match argument {
        b"x|^" => Some(Some(0..usize::from(value.starts_with(b"x")))),
        b"(?:^|a)$" => Some((0..=value.len()).find_map(|at| {
            if starts(at) && ends(at) {
                Some(at..at)
            } else {
                (value.get(at) == Some(&b'a') && ends(at + 1)).then_some(at..at + 1)
            }
        })),
        _ => None,
    }
}

/// A negated rule fires when the operator, compiled for it, does not match.
fn negated(name: &str, argument: &[u8], value: &[u8], operator: &Operator, plain: Outcome) {
    let options = Options {
        negated: true,
        ..Options::default()
    };
    let other = compile(name, argument, options).expect("compiles unless negated");
    let (outcome, captures) = call(&other, value);
    parts(&captures, value);
    // No address is longer than 45 bytes, so a later NUL byte changes nothing.
    let nul = value.iter().take(46).position(|&b| b == 0);
    match nul {
        Some(at) if name == "ipMatch" => {
            assert!(!outcome.matched, "a negated rule must fire on a NUL byte");
            assert!(plain == operator.call(&value[..at], None), "before the NUL");
        }
        _ => assert!(!outcome.matched != plain.matched, "negation"),
    }
}

/// A key pattern is `@rx` without regard to case.
fn key_pattern(argument: &[u8], value: &[u8]) {
    let any_case = [b"(?i)", argument].concat();
    let key = KeyPattern::compile(argument);
    match (key, compile("rx", &any_case, Options::default())) {
        (Ok(key), Ok(rx)) => {
            assert!(key.is_match(value) == rx.call(value, None).matched, "keys")
        }
        (Err(_), Err(_)) => {}
        // "(?i)" in front is one level of nesting more.
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => {
            assert!(error.to_string().contains("nest"), "only one refused")
        }
    }
}

/// A phrase file gets a DFA up to 16 KiB of phrases. With more than 100 further phrases
/// that pass this, the search is what aho-corasick picks. Those phrases are made of a
/// byte that the value does not have, so they never match.
fn without_dfa(argument: &[u8], value: &[u8], outcome: Outcome, captures: &Captures) {
    let Some(absent) = (0x80..=0xff_u8).find(|byte| !value.contains(byte)) else {
        return;
    };
    let mut file = argument.to_vec();
    for number in 0..128_u8 {
        file.push(b'\n');
        file.extend_from_slice(&[absent; 127]);
        file.extend_from_slice(&[b'0' + number / 16, b'a' + number % 16]);
    }
    let long = compile("pmFromFile", &file, Options::default()).expect("a longer list");
    let (other, found) = call(&long, value);
    assert!(other == outcome, "DFA: verdict");
    assert!(found.get(value, 0) == captures.get(value, 0), "DFA: phrase");
}

fuzz_target!(|data: &[u8]| {
    let [operator, flags, low, high, rest @ ..] = data else {
        return;
    };
    let name = NAMES[usize::from(*operator) % NAMES.len()];
    let phrases = name == "pm" || name == "pmFromFile";
    let length = usize::from(u16::from_le_bytes([*low, *high])).min(rest.len());
    let (argument, value) = rest.split_at(length);
    let argument = if phrases {
        &argument[..argument.len().min(PHRASES)]
    } else {
        argument
    };
    if name == "rx" && flags & 2 != 0 {
        key_pattern(argument, value);
    }
    let Ok(operator) = compile(name, argument, Options::default()) else {
        return;
    };

    let (outcome, captures) = call(&operator, value);
    let may_match = operator.may_match(&Facts::of(value));
    assert!(
        may_match || !outcome.matched,
        "a match after `may_match` said no"
    );
    assert!(may_match || operator.has_needs());
    assert!(
        !outcome.matched || value.len() >= operator.shortest(),
        "a match shorter than `shortest`"
    );
    let separators = || value.iter().filter(|&&b| b == b'.' || b == b'`').count();
    assert!(
        !outcome.incomplete || name == "detectSQLi" && value.len() > 256 && separators() > 14,
        "incomplete"
    );
    // Each "DIV" is a keyword, after which the rest is read again.
    let again =
        name == "detectSQLi" && value.len() >= 4000 && value.chunks(4).all(|word| word == b"DIV.");
    assert!(outcome.incomplete || !again, "incomplete is lost");
    parts(&captures, value);
    if name == "rx"
        && let Some(found) = caret(argument, value)
    {
        assert!(
            outcome.matched == found.is_some() && captures.part(0) == found.map(Captured::Value),
            "the match of a ^"
        );
    }
    if outcome.matched {
        captured(name, argument, value, &captures);
    }
    if let Some(comparison) = Comparison::from_name(name) {
        assert!(
            outcome.matched == comparison.matches(argument, value),
            "compare"
        );
    }
    if let Some(expected) = expected(name, argument, value) {
        assert!(outcome.matched == expected, "the verdict");
    }
    if phrases {
        // Neither changes anything here. One at a time, so that no fault hides another.
        let negated = flags & 1 != 0;
        let options = Options {
            prefilter: negated,
            negated,
        };
        let same = compile(name, argument, options).expect("compiles with other options");
        let (other, found) = call(&same, value);
        assert!(other == outcome, "prefilter or negation: verdict");
        assert!(
            found.get(value, 0) == captures.get(value, 0),
            "prefilter or negation: phrase"
        );
    } else if flags & 1 != 0 {
        negated(name, argument, value, &operator, outcome);
    }
    if name == "pmFromFile" && flags & 2 != 0 {
        without_dfa(argument, value, outcome, &captures);
    }
});
