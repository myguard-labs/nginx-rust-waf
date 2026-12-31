// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! A check that rules out most operators for a value without looking at the value
//! again. It only ever answers "no" or "maybe".

use regex_syntax::hir::{Class, Hir, HirKind};

/// Bits of the first word, and two of the second.
const DIGITS: u64 = 0x03ff << b'0';
const WORD: u64 = 0x07ff_fffe << 32 | 1 << (b'_' - 64);
const NOT_WORD: u64 = 1 << (b'A' - 64);

/// A set of bytes, where upper and lower case letters are the same. The bits of the
/// upper case letters are free; the one of "A" says "a byte other than a letter, a
/// digit or _", and only the facts of a value and the needs that ask for it set it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteSet([u64; 4]);

impl ByteSet {
    pub fn of(bytes: &[u8]) -> Self {
        let mut words = [0; 4];
        for &byte in bytes {
            words[usize::from(byte >> 6)] |= 1 << (byte & 63);
        }
        // A to Z are bits 1 to 26 of the second word, a to z are 32 higher.
        let upper = words[1] & 0x07ff_fffe;
        words[1] = (words[1] & !0x07ff_fffe) | upper << 32;
        Self(words)
    }

    fn with_not_word(mut self) -> Self {
        self.0[1] |= NOT_WORD;
        self
    }

    /// Whether it has a byte other than a letter, a digit or "_".
    fn has_not_word(&self) -> bool {
        self.0[0] & !DIGITS | self.0[1] & !WORD | self.0[2] | self.0[3] != 0
    }

    fn len(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }

    fn union(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] | other.0[i]))
    }

    fn common(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] & other.0[i]))
    }

    #[inline]
    fn contains_all(&self, other: &Self) -> bool {
        (0..4).fold(0, |missing, i| missing | other.0[i] & !self.0[i]) == 0
    }
}

/// What [`Operator::may_match`](super::Operator::may_match) has to know of a value.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    len: usize,
    bytes: ByteSet,
}

impl Facts {
    pub fn of(value: &[u8]) -> Self {
        let bytes = ByteSet::of(value);
        Self {
            len: value.len(),
            bytes: if bytes.has_not_word() {
                bytes.with_not_word()
            } else {
                bytes
            },
        }
    }
}

/// More sets than this are merged into fewer that ask less.
const MAX_SETS: usize = 16;

/// What every match needs: a shortest length, and all bytes of at least one of the
/// sets. No sets is no such demand.
#[derive(Clone, Debug, Default)]
pub struct Needs {
    shortest: usize,
    any_of: Vec<ByteSet>,
}

impl Needs {
    /// What a match of this pattern needs.
    pub fn of(hir: &Hir) -> Self {
        Self {
            shortest: hir.properties().minimum_len().unwrap_or(0),
            any_of: sets(hir),
        }
    }

    /// What a value that holds one of the phrases needs.
    pub fn of_phrases(phrases: &[Box<[u8]>]) -> Self {
        Self {
            shortest: phrases.iter().map(|p| p.len()).min().unwrap_or(0),
            any_of: fewer(phrases.iter().map(|p| ByteSet::of(p)).collect()),
        }
    }

    /// What a value needs for `@detectSQLi`. Letters, digits and "_" alone are at most
    /// some numbers and then one word, which the library never reports.
    pub fn of_sqli() -> Self {
        Self {
            any_of: vec![ByteSet::default().with_not_word()],
            ..Self::default()
        }
    }

    /// What a value needs for `@detectXSS`: a tag or the value of an attribute.
    pub fn of_xss() -> Self {
        Self {
            any_of: vec![ByteSet::of(b"<"), ByteSet::of(b"=")],
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.shortest == 0 && self.any_of.is_empty()
    }

    #[inline]
    pub fn may_match(&self, facts: &Facts) -> bool {
        facts.len >= self.shortest
            && (self.any_of.is_empty()
                || self.any_of.iter().any(|set| facts.bytes.contains_all(set)))
    }
}

/// The sets for a pattern. The nesting of a pattern is limited by its parser.
fn sets(hir: &Hir) -> Vec<ByteSet> {
    match hir.kind() {
        HirKind::Literal(literal) => vec![ByteSet::of(&literal.0)],
        HirKind::Class(Class::Bytes(class)) => {
            let bytes = class.ranges().iter().flat_map(|r| r.start()..=r.end());
            let mut found: Vec<ByteSet> = Vec::new();
            for byte in bytes {
                let set = ByteSet::of(&[byte]);
                if !found.contains(&set) {
                    if found.len() == MAX_SETS {
                        return Vec::new();
                    }
                    found.push(set);
                }
            }
            found
        }
        HirKind::Capture(group) => sets(&group.sub),
        HirKind::Repetition(repeat) if repeat.min > 0 => sets(&repeat.sub),
        HirKind::Alternation(parts) => {
            let mut all = Vec::new();
            for part in parts {
                let one = sets(part);
                if one.is_empty() {
                    return one;
                }
                all.extend(one);
            }
            fewer(all)
        }
        HirKind::Concat(parts) => parts.iter().map(sets).fold(Vec::new(), both),
        _ => Vec::new(),
    }
}

/// The demands of two parts that must both match: together if that stays small,
/// else the one that asks the most.
fn both(a: Vec<ByteSet>, b: Vec<ByteSet>) -> Vec<ByteSet> {
    if a.is_empty() || b.is_empty() {
        return if a.is_empty() { b } else { a };
    }
    if a.len() * b.len() <= MAX_SETS {
        let all = a.iter().flat_map(|a| b.iter().map(|b| a.union(*b)));
        return fewer(all.collect());
    }
    let asks = |sets: &[ByteSet]| (sets.iter().map(ByteSet::len).min(), usize::MAX - sets.len());
    if asks(&a) >= asks(&b) { a } else { b }
}

/// At most `MAX_SETS` sets that ask no more than these.
fn fewer(mut sets: Vec<ByteSet>) -> Vec<ByteSet> {
    sets.sort_unstable_by_key(ByteSet::len);
    let mut kept: Vec<ByteSet> = Vec::new();
    for set in sets {
        // A value with all bytes of `set` has those of a smaller one in it too.
        if kept.iter().any(|smaller| set.contains_all(smaller)) {
            continue;
        }
        if kept.len() < MAX_SETS {
            kept.push(set);
            continue;
        }
        if let Some(nearest) = kept.iter_mut().max_by_key(|kept| kept.common(set).len()) {
            *nearest = nearest.common(set);
        }
    }
    if kept.iter().any(|set| set.len() == 0) {
        kept.clear();
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_holds_the_bytes_in_one_case() {
        for byte in 0..=255 {
            let set = ByteSet::of(&[byte]);
            assert_eq!(set.len(), 1);
            for other in 0..=255 {
                assert_eq!(
                    set.contains_all(&ByteSet::of(&[other])),
                    byte.eq_ignore_ascii_case(&other),
                    "{byte} {other}"
                );
            }
        }
        assert!(ByteSet::of(b"xSelecT").contains_all(&ByteSet::of(b"TELECS")));
        assert!(!ByteSet::of(b"selec").contains_all(&ByteSet::of(b"select")));
    }

    #[test]
    fn sqli_needs_more_than_a_word() {
        let needs = Needs::of_sqli();
        for byte in 0..=255_u8 {
            let word = byte.is_ascii_alphanumeric() || byte == b'_';
            assert_eq!(needs.may_match(&Facts::of(&[b'a', byte])), !word, "{byte}");
        }
        assert!(!needs.may_match(&Facts::of(b"")));
    }

    #[test]
    fn needs_answer_no_or_maybe() {
        let needs = Needs {
            shortest: 2,
            any_of: vec![ByteSet::of(b"ab"), ByteSet::of(b"c")],
        };
        for (value, maybe) in [
            ("ba", true),
            ("xc", true),
            ("ax", false),
            ("c", false),
            ("", false),
        ] {
            assert_eq!(
                needs.may_match(&Facts::of(value.as_bytes())),
                maybe,
                "{value}"
            );
        }
        assert!(Needs::default().may_match(&Facts::of(b"")));
    }
}
