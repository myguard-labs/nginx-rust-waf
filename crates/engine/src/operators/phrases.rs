// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `@pm` and `@pmFromFile`: a search for many phrases at once, in any case.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use memchr::memchr;

use super::facts::Needs;
use super::{Captures, CompileError, refuse};
use crate::operators::compare::is_space;

/// A list with at most this many bytes of phrases gets a DFA, which scans faster than
/// what the crate picks for more than a few phrases. A DFA takes much more memory and
/// time to build, so longer lists are left to the crate.
const DFA_MAX_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub struct Phrases {
    search: AhoCorasick,
    /// The phrases as listed: that is what a rule with "capture" gets.
    listed: Vec<Box<[u8]>>,
}

impl Phrases {
    /// Phrases separated by white space. "|41 42|" is bytes in hex.
    pub fn from_argument(argument: &[u8], prefilter: bool) -> Result<Self, CompileError> {
        let decoded = decode(argument);
        let phrases = decoded
            .as_deref()
            .unwrap_or(argument)
            .split(|&b| is_space(b))
            .filter(|phrase| !phrase.is_empty());
        Self::new(phrases, prefilter)
    }

    /// The lines of the files that the argument names, separated by spaces.
    pub fn from_files(
        argument: &[u8],
        data: &[(&str, &[u8])],
        prefilter: bool,
    ) -> Result<Self, CompileError> {
        let mut phrases = Vec::new();
        for name in argument.split(|&b| b == b' ').filter(|n| !n.is_empty()) {
            let Some((_, content)) = data.iter().find(|(known, _)| known.as_bytes() == name) else {
                return refuse(format!("no data file \"{}\"", name.escape_ascii()));
            };
            phrases.extend(
                content
                    .split(|&b| b == b'\n')
                    .filter(|line| !is_comment(line)),
            );
        }
        Self::new(phrases.into_iter(), prefilter)
    }

    fn new<'a>(
        phrases: impl Iterator<Item = &'a [u8]>,
        prefilter: bool,
    ) -> Result<Self, CompileError> {
        let listed: Vec<Box<[u8]>> = phrases.map(Into::into).collect();
        let bytes: usize = listed.iter().map(|phrase| phrase.len()).sum();
        // "Standard" reports the match that ends first, and of those the longest, as
        // 3.0.19 does.
        let search = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .prefilter(prefilter)
            .kind((bytes <= DFA_MAX_BYTES).then_some(AhoCorasickKind::DFA))
            .build(&listed)
            .or_else(|error| refuse(format!("too many phrases: {error}")))?;
        Ok(Self { search, listed })
    }

    /// The length of the shortest phrase, 0 without phrases.
    pub fn shortest(&self) -> usize {
        self.listed
            .iter()
            .map(|phrase| phrase.len())
            .min()
            .unwrap_or(0)
    }

    pub fn needs(&self) -> Needs {
        Needs::of_phrases(&self.listed)
    }

    pub fn matches(&self, value: &[u8], captures: Option<&mut Captures>) -> bool {
        let Some(captures) = captures else {
            return self.search.is_match(value);
        };
        let Some(found) = self.search.find(value) else {
            return false;
        };
        let phrase = &self.listed[found.pattern().as_usize()];
        // 3.0.19 handles the phrase as a C string here.
        captures.push_text(&phrase[..memchr(0, phrase).unwrap_or(phrase.len())]);
        true
    }
}

/// An empty line, or one where "#" is the first thing that is not white space.
fn is_comment(line: &[u8]) -> bool {
    match memchr(b'#', line) {
        Some(at) => line[..at].iter().all(|&b| is_space(b)),
        None => line.is_empty(),
    }
}

/// Removes quotes around the argument and decodes "|hex|" and "\" before one of
/// `:;\"`. `None` when something is not right: 3.0.19 then takes the text as it is.
fn decode(argument: &[u8]) -> Option<Vec<u8>> {
    let start = argument.iter().position(|b| !matches!(b, b' ' | b'\t'))?;
    let text = match &argument[start..] {
        [b'"', inner @ .., b'"'] => inner,
        text => text,
    };
    let mut out = Vec::with_capacity(text.len());
    let (mut hex, mut escaped) = (false, false);
    let mut high = None;
    for &byte in text {
        if byte == b'|' {
            hex = !hex;
        } else if !escaped && byte == b'\\' {
            escaped = true;
        } else if hex {
            let digit = char::from(byte).to_digit(16)? as u8;
            match high.take() {
                Some(high) => out.push(high << 4 | digit),
                None => high = Some(digit),
            }
        } else if escaped {
            if !matches!(byte, b':' | b';' | b'\\' | b'"') {
                return None;
            }
            out.push(byte);
            escaped = false;
        } else {
            out.push(byte);
        }
    }
    (!text.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(phrases: &Phrases, value: &[u8]) -> Option<Vec<u8>> {
        let mut captures = Captures::new();
        let matched = phrases.matches(value, Some(&mut captures));
        assert_eq!(matched, phrases.matches(value, None));
        matched.then(|| captures.get(value, 0).expect("TX.0").to_vec())
    }

    #[test]
    fn arguments_are_decoded_as_in_3_0_19() {
        for (argument, decoded) in [
            (&b"a b"[..], Some(&b"a b"[..])),
            (b" \t\"a b\"", Some(b"a b")),
            (b"a|42 43|", None),
            (b"a|4243|d", Some(b"aBCd")),
            (b"a|4|", Some(b"a")),
            (b"a\\:b\\;", Some(b"a:b;")),
            (b"a\\b", None),
            (b"a|4g|", None),
            (b"\"\"", None),
            (b"  ", None),
        ] {
            assert_eq!(
                decode(argument).as_deref(),
                decoded,
                "{}",
                argument.escape_ascii()
            );
        }
    }

    #[test]
    fn overlapping_phrases_are_all_found() {
        let phrases = Phrases::from_argument(b"etc/passwd app/etc/env.php", true).expect("phrases");
        let value = b"/?file=APP/etc/env.php";
        assert_eq!(
            found(&phrases, value).as_deref(),
            Some(&b"app/etc/env.php"[..])
        );
        // The one that ends first, then the longest, as first listed.
        let phrases = Phrases::from_argument(b"abcd BC bc abc", true).expect("phrases");
        assert_eq!(found(&phrases, b"xabcd").as_deref(), Some(&b"abc"[..]));
        assert_eq!(found(&phrases, b"xbcd").as_deref(), Some(&b"BC"[..]));
    }

    /// What the search has to find, by looking at every end in turn: the phrase that
    /// ends first, then the longest, then the first listed.
    fn naive(listed: &[Vec<u8>], value: &[u8]) -> Option<Vec<u8>> {
        (1..=value.len()).find_map(|end| {
            let here = listed.iter().filter(|phrase| {
                phrase.len() <= end && value[end - phrase.len()..end].eq_ignore_ascii_case(phrase)
            });
            // `max_by_key` takes the last of equals.
            let found = here.rev().max_by_key(|phrase| phrase.len())?;
            // The capture stops at a NUL byte.
            let length = memchr(0, found).unwrap_or(found.len());
            Some(found[..length].to_vec())
        })
    }

    #[test]
    fn lists_below_and_above_the_dfa_limit_match_alike() {
        // Few letters, so that phrases overlap; NUL and high bytes among them. 0xC9
        // and 0xE9 are not the two cases of one letter here.
        const LETTERS: &[u8] = b"aAbBcd.\0\xc9\xe9\xff";
        let mut state = 1_u64;
        let mut random = move |below: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) as usize % below
        };
        let mut word =
            |length: usize| -> Vec<u8> { (0..length).map(|_| LETTERS[random(11)]).collect() };
        for (total, kind) in [
            (DFA_MAX_BYTES, AhoCorasickKind::DFA),
            (DFA_MAX_BYTES + 1, AhoCorasickKind::ContiguousNFA),
        ] {
            let mut listed: Vec<Vec<u8>> = [&b"abcd"[..], b"BC", b"bc", b"abc", b"\0\xff"]
                .map(<[u8]>::to_vec)
                .into();
            let mut bytes: usize = listed.iter().map(Vec::len).sum();
            while total - bytes > 24 {
                let phrase = word(5 + bytes % 8);
                bytes += phrase.len();
                listed.push(phrase);
            }
            listed.push(word(total - bytes));
            let file = listed.join(&b'\n');
            let mut values: Vec<Vec<u8>> =
                [&b""[..], b"\0", b"\xff", b"xabcdx", b"xBCd", b"\0\xff"]
                    .map(<[u8]>::to_vec)
                    .into();
            for at in 0..600 {
                let mut value = word(at % 41);
                // Every third value has a listed phrase in it, in other letter case.
                if at % 3 == 0 {
                    let phrase = &listed[at * 7 % listed.len()];
                    value.extend(phrase.iter().map(|b| match at % 2 {
                        0 => b.to_ascii_uppercase(),
                        _ => b.to_ascii_lowercase(),
                    }));
                    value.extend(word(at % 5));
                }
                values.push(value);
            }
            for prefilter in [false, true] {
                let phrases =
                    Phrases::from_files(b"list", &[("list", &file)], prefilter).expect("phrases");
                assert_eq!(phrases.listed.iter().map(|p| p.len()).sum::<usize>(), total);
                assert_eq!(phrases.search.kind(), kind, "{total} bytes");
                let mut misses = 0;
                for value in &values {
                    let expected = naive(&listed, value);
                    misses += usize::from(expected.is_none());
                    assert_eq!(
                        found(&phrases, value),
                        expected,
                        "{total} bytes: {}",
                        value.escape_ascii()
                    );
                }
                assert!((100..values.len() - 100).contains(&misses), "{misses}");
            }
        }
    }

    #[test]
    fn files_are_lines() {
        let data: [(&str, &[u8]); 2] = [("a", b"# x\n\n  #y\none two\r\n"), ("b", b"three#")];
        let phrases = Phrases::from_files(b"a  b", &data, true).expect("phrases");
        assert_eq!(
            found(&phrases, b"one two\r").as_deref(),
            Some(&b"one two\r"[..])
        );
        assert_eq!(found(&phrases, b"three#").as_deref(), Some(&b"three#"[..]));
        assert_eq!(found(&phrases, b"one two # x three"), None);
        assert!(Phrases::from_files(b"a c", &data, true).is_err());
        let none = Phrases::from_files(b"", &data, true).expect("no phrases");
        assert_eq!(found(&none, b"one"), None);
    }
}
