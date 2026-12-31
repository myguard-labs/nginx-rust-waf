// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `@detectSQLi` and `@detectXSS`, with the libinjection port, and the limit on the
//! work that `@detectSQLi` does for one value.
//!
//! The SQL tokenizer reads a word up to the next delimiter. If the text before a "."
//! or "`" in it is a keyword, it goes back and only takes the keyword, so
//! "DIV.DIV.DIV." is read again for every "DIV". That is the only part of the library
//! that takes more than linear time; the XSS part has none.

use libinjectionrs::{SqliFlags, SqliState, XssDetector};
use memchr::memchr2_iter;

/// The work allowed for a value: this many bytes read again, and `PER_BYTE` more for
/// each byte of the value. The time so stays linear, and the bytes read again take
/// about as long as the slowest text without any.
const ALWAYS: usize = 16 << 10;
const PER_BYTE: usize = 16;
/// The text before a "." or "`" is also looked up. That is this much cheaper per byte
/// than reading it again.
const LOOKUP: usize = 8;

/// Values up to this length fit, whatever is in them: at most half of the bytes can
/// be a separator after a keyword, and each reads the rest again.
const SHORT: usize = 256;
/// Values with no more separators than this fit, whatever their length.
const FEW: usize = 14;

/// Ends a word of the SQL tokenizer.
const DELIMITER: [bool; 256] = {
    let mut table = [false; 256];
    let bytes = b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0\0";
    let mut i = 0;
    while i < bytes.len() {
        table[bytes[i] as usize] = true;
        i += 1;
    }
    table
};

const fn is_separator(byte: u8) -> bool {
    matches!(byte, b'.' | b'`')
}

const fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The bytes that may be read again for a value of `len` bytes.
const fn allowed(len: usize) -> usize {
    ALWAYS.saturating_add(PER_BYTE.saturating_mul(len))
}

/// What of the value can be inspected: all of it, or the longest start that ends
/// before a separator and does not take too much work.
fn affordable(value: &[u8]) -> &[u8] {
    if value.len() <= SHORT || memchr2_iter(b'.', b'`', value).nth(FEW).is_none() {
        value
    } else {
        longest_start(value)
    }
}

/// The same without the shortcuts for most values.
fn longest_start(value: &[u8]) -> &[u8] {
    let mut left = allowed(value.len());
    // Of the word so far: its start, and how often it may be read from there on.
    let (mut start, mut readers) = (0, 0);
    // The last separator. Work is only spent after one.
    let mut end = 0;
    for (at, &byte) in value.iter().enumerate() {
        if DELIMITER[usize::from(byte)] {
            (start, readers) = (at + 1, 0);
            continue;
        }
        let mut work = readers;
        if is_separator(byte) {
            end = at;
            work += (at - start) / LOOKUP;
            // Every keyword ends in one of these.
            let before = value[start..at].last();
            readers += usize::from(before.is_some_and(|&b| is_word(b)));
        }
        let Some(rest) = left.checked_sub(work) else {
            return &value[..end];
        };
        left = rest;
    }
    value
}

/// The result of `@detectSQLi`.
pub struct Sqli {
    /// The kinds of the first tokens, when they are those of an injection.
    pub fingerprint: Option<Fingerprint>,
    /// Only the start of the value was inspected.
    pub incomplete: bool,
}

/// Up to eight bytes, filled up with zeros.
pub struct Fingerprint([u8; 8]);

impl Fingerprint {
    pub fn as_bytes(&self) -> &[u8] {
        let len = self.0.iter().position(|&b| b == 0);
        &self.0[..len.unwrap_or(self.0.len())]
    }
}

pub fn sqli(value: &[u8]) -> Sqli {
    let start = affordable(value);
    let mut state = SqliState::new(start, SqliFlags::FLAG_NONE);
    let matched = state.detect();
    Sqli {
        fingerprint: matched.then_some(Fingerprint(state.fingerprint)),
        incomplete: start.len() < value.len(),
    }
}

pub fn xss(value: &[u8]) -> bool {
    XssDetector::new().detect(value).is_injection()
}

#[cfg(test)]
mod tests {
    use super::*;
    use libinjectionrs::sqli::{SqliTokenizer, sqli_data};

    /// The work for the whole value, written down without any cleverness.
    fn work(value: &[u8]) -> usize {
        let run_work = |run: &[u8]| -> usize {
            let separators = (0..run.len()).filter(|&i| is_separator(run[i]));
            separators
                .map(|i| {
                    let again = i > 0 && is_word(run[i - 1]);
                    i / LOOKUP + if again { run.len() - i - 1 } else { 0 }
                })
                .sum()
        };
        let runs = value.split(|&b| DELIMITER[usize::from(b)]);
        runs.map(run_work).sum()
    }

    fn budget(value: &[u8]) -> usize {
        ALWAYS + PER_BYTE * value.len()
    }

    /// The parts in an order without a pattern.
    fn mix(parts: &[&[u8]], len: usize) -> Vec<u8> {
        let mut state = 1_usize;
        let mut value = Vec::new();
        while value.len() < len {
            // Wraps in 32 bits, and gives the same numbers as without wrapping.
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
            value.extend_from_slice(parts[(state >> 16) % parts.len()]);
        }
        value.truncate(len);
        value
    }

    #[test]
    fn the_budget_does_not_overflow() {
        assert_eq!(allowed(1000), 32_384);
        assert_eq!(allowed(usize::MAX), usize::MAX);
    }

    #[test]
    fn the_longest_start_within_the_budget() {
        let mixes: [&[&[u8]]; 6] = [
            &[b"DIV."],
            &[b"a."],
            &[b"a", b"."],
            &[b"."],
            &[b"DIV.", b"IN`", b".", b"x", b"\xc3\xa9."],
            &[b"DIV.DIV.DIV.DIV.DIV.DIV.DIV.DIV.DIV.", b"DIV.", b" "],
        ];
        let (mut cut, mut whole) = (0, 0);
        for parts in mixes {
            for len in [1, 256, 257, 300, 400, 600, 1000, 3000] {
                let value = mix(parts, len);
                let start = affordable(&value);
                assert!(work(start) <= budget(&value));
                if start.len() == value.len() {
                    whole += 1;
                    continue;
                }
                cut += 1;
                assert!(is_separator(value[start.len()]));
                // With the text up to the next separator it is too much.
                let after = start.len() + 1;
                let more = value[after..].iter().position(|&b| is_separator(b));
                let next = more.map_or(value.len(), |more| after + more + 1);
                assert!(work(&value[..next]) > budget(&value));
            }
        }
        assert!(cut >= 12 && whole >= 12, "{cut} {whole}");
        for unit in [b"DIV.", b"DIV`"] {
            assert!(affordable(&unit.repeat(1000)).len() < 4000);
        }
    }

    #[test]
    fn the_shortcuts_skip_only_values_that_fit() {
        for unit in [&b"a."[..], b"a`", b"DIV.", b"a..", b"."] {
            let short = mix(&[unit], SHORT);
            assert_eq!(longest_start(&short).len(), short.len());
        }
        for len in [SHORT + 1, 5000, 200_000] {
            // Early separators are the most to read again, late ones to look up.
            for late in [false, true] {
                let mut value = vec![b'a'; len];
                for i in 0..FEW {
                    let at = 2 * i + 1;
                    value[if late { len - at } else { at }] = b'.';
                }
                assert_eq!(longest_start(&value).len(), len);
            }
        }
    }

    /// The facts about the library that the cost rests on.
    #[test]
    fn words_end_where_the_library_ends_them() {
        for byte in (0..=255_u8).filter(|&b| !is_separator(b)) {
            let value = [b'k', byte, b'k'];
            let token = SqliTokenizer::new(&value, SqliFlags::FLAG_NONE).next_token();
            let ends = token.expect("a token").len == 1;
            assert_eq!(ends, DELIMITER[usize::from(byte)], "{byte}");
        }
        for word in sqli_data::SQL_KEYWORDS.iter().map(|k| k.word) {
            let bytes = word.as_bytes();
            assert!(
                bytes.iter().any(|&b| DELIMITER[usize::from(b)])
                    || bytes.last().is_some_and(|&b| is_word(b)),
                "{word}"
            );
        }
    }
}
