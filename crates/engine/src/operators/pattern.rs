// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `@rx`: a regular expression on bytes, in time that grows with the length of the
//! value. "." matches a newline, and "^" and "$" match at every line.
//!
//! One capture differs from PCRE2: for a repeated group that can also match nothing,
//! as in "(a*)+" on "a", PCRE2 keeps the empty last round and the regex crate the
//! one before it. The verdict is the same.

use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::hir::{Hir, HirKind, Look};

use super::facts::Needs;
use super::syntax::{self, Translated};
use super::{Captures, CompileError, refuse};

/// The most memory a compiled pattern may take. The largest of CRS needs less than
/// a quarter.
const MAX_COMPILED: usize = 4 << 20;
/// The most memory the matcher may use, per pattern and thread, to go faster.
const MAX_CACHE: usize = 2 << 20;

#[derive(Debug)]
pub struct Pattern {
    /// `None` for an empty argument, which matches everything.
    regex: Option<Regex>,
    needs: Needs,
    last_line: LastLine,
    rewrites: usize,
    shortest: usize,
}

/// PCRE2 has no "^" after a newline that ends the value, the regex crate has. That
/// matters for a pattern where nothing has to follow the "^".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastLine {
    Same,
    /// An empty match at the end, after a newline, is one only if this says so.
    Empty(bool),
}

impl Pattern {
    pub fn compile(argument: &[u8]) -> Result<Self, CompileError> {
        Self::build(argument, false)
    }

    /// `key`: the pattern selects keys. It then ignores the case, and nothing asks
    /// for the facts it needs.
    fn build(argument: &[u8], key: bool) -> Result<Self, CompileError> {
        if argument.is_empty() {
            return Ok(Self {
                regex: None,
                needs: Needs::default(),
                last_line: LastLine::Same,
                rewrites: 0,
                shortest: 0,
            });
        }
        let Translated { text, rewrites } = syntax::translate(argument)?;
        let hir = match syntax::parser(key).parse(&text) {
            Ok(hir) => hir,
            Err(regex_syntax::Error::Parse(error)) => return invalid(error.kind()),
            Err(regex_syntax::Error::Translate(error)) => return invalid(error.kind()),
            Err(error) => return invalid(&error),
        };
        let last_line = last_line(&hir)?;
        let regex = RegexBuilder::new(&text)
            .unicode(false)
            .case_insensitive(key)
            .multi_line(true)
            .dot_matches_new_line(true)
            .size_limit(MAX_COMPILED)
            .dfa_size_limit(MAX_CACHE)
            .build()
            .or_else(|error| invalid(&error))?;
        Ok(Self {
            regex: Some(regex),
            needs: if key {
                Needs::default()
            } else {
                Needs::of(&hir)
            },
            last_line,
            rewrites,
            // `None` is a pattern that never matches.
            shortest: hir.properties().minimum_len().unwrap_or(0),
        })
    }

    pub fn needs(&self) -> &Needs {
        &self.needs
    }

    pub fn rewrites(&self) -> usize {
        self.rewrites
    }

    /// The fewest bytes a value that matches has.
    pub fn shortest(&self) -> usize {
        self.shortest
    }

    pub fn matches(&self, value: &[u8], captures: Option<&mut Captures>) -> bool {
        let Some(regex) = &self.regex else {
            return true;
        };
        let mut captures = captures;
        if let Some(captures) = captures.as_deref_mut()
            && regex.captures_len() == 1
        {
            let found = regex.find(value).filter(|found| match self.last_line {
                LastLine::Empty(false) if value.last() == Some(&b'\n') => {
                    found.start() < value.len()
                }
                _ => true,
            });
            if let Some(found) = found {
                captures.push(Some(found.range()));
                return true;
            }
            return false;
        }
        let matched = match self.last_line {
            LastLine::Empty(good) if value.last() == Some(&b'\n') => regex
                .find(value)
                .is_some_and(|found| good || found.start() < value.len()),
            _ => regex.is_match(value),
        };
        if let Some(captures) = captures.filter(|_| matched) {
            store(regex, value, captures);
        }
        matched
    }
}

/// A regular expression that selects the keys of a collection, as in
/// "REQUEST_HEADERS:/^x-/": the patterns of `@rx`, in any case.
#[derive(Debug)]
pub struct KeyPattern(Pattern);

impl KeyPattern {
    /// `pattern` is what stands between the slashes. An empty one selects every key.
    pub fn compile(pattern: &[u8]) -> Result<Self, CompileError> {
        Pattern::build(pattern, true).map(Self)
    }

    /// Whether the pattern selects `key`.
    pub fn is_match(&self, key: &[u8]) -> bool {
        self.0.matches(key, None)
    }
}

fn invalid<T>(error: &dyn std::fmt::Display) -> Result<T, CompileError> {
    refuse(format!("pattern: {error}"))
}

fn store(regex: &Regex, value: &[u8], captures: &mut Captures) {
    let mut found = regex.capture_locations();
    if regex.captures_read(&mut found, value).is_some() {
        for number in 0..found.len() {
            captures.push(found.get(number).map(|(start, end)| start..end));
        }
    }
}

/// Finds out what a "^" after the last newline does to this pattern.
fn last_line(hir: &Hir) -> Result<LastLine, CompileError> {
    let mut found = Carets::default();
    found.look(hir, false, true);
    if !found.at_start && !found.later {
        return Ok(LastLine::Same);
    }
    // The match is empty in both when it does not need the "^". The groups can differ.
    let good = empty_at_end(hir, false);
    if found.later || (good && hir.properties().explicit_captures_len() > 0) {
        return refuse(
            "pattern: a \"^\" that nothing has to follow means something else after the last newline",
        );
    }
    Ok(LastLine::Empty(good))
}

/// Where the pattern has a "^" that can match at the end of a value.
#[derive(Default)]
struct Carets {
    at_start: bool,
    /// The match can have bytes before the "^".
    later: bool,
}

impl Carets {
    /// `after`: the match can have bytes before `hir`. `last`: it can end after `hir`
    /// without more bytes. The nesting of a pattern is limited by its parser.
    fn look(&mut self, hir: &Hir, after: bool, last: bool) {
        match hir.kind() {
            HirKind::Look(Look::StartLF) if last => {
                self.at_start |= !after;
                self.later |= after;
            }
            HirKind::Capture(group) => self.look(&group.sub, after, last),
            HirKind::Repetition(repeat) => {
                let again = repeat.max != Some(1) && has_bytes(&repeat.sub);
                self.look(&repeat.sub, after || again, last);
            }
            HirKind::Alternation(parts) => {
                for part in parts {
                    self.look(part, after, last);
                }
            }
            HirKind::Concat(parts) => {
                // From here to the end, all parts can be empty.
                let empty_from = parts
                    .iter()
                    .rposition(|part| !empty_at_end(part, true))
                    .unwrap_or(0);
                let mut after = after;
                for (number, part) in parts.iter().enumerate() {
                    let last = last && (number >= empty_from);
                    self.look(part, after, last);
                    after |= has_bytes(part);
                }
            }
            _ => {}
        }
    }
}

fn has_bytes(hir: &Hir) -> bool {
    hir.properties().maximum_len() != Some(0)
}

/// Whether `hir` can match nothing at the end of a value that ends in a newline.
/// `caret`: "^" matches there.
fn empty_at_end(hir: &Hir, caret: bool) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Literal(_) | HirKind::Class(_) => false,
        HirKind::Look(look) => match look {
            Look::StartLF => caret,
            Look::EndLF | Look::End | Look::WordAsciiNegate => true,
            // "\A", and "\b" as there is no word on either side.
            _ => false,
        },
        HirKind::Repetition(repeat) => repeat.min == 0 || empty_at_end(&repeat.sub, caret),
        HirKind::Capture(group) => empty_at_end(&group.sub, caret),
        HirKind::Concat(parts) => parts.iter().all(|part| empty_at_end(part, caret)),
        HirKind::Alternation(parts) => parts.iter().any(|part| empty_at_end(part, caret)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_zero_span_and_terminal_newline() {
        for (pattern, value, expected) in [
            (&b"a+"[..], &b"baaa a"[..], Some(&b"aaa"[..])),
            (b"a+", b"bbb", None),
            (b"^$", b"x\n", None),
            (b"^", b"", Some(&b""[..])),
            (b"^|$", b"x\n", Some(&b""[..])),
        ] {
            let pattern = Pattern::compile(pattern).unwrap();
            let mut captures = Captures::new();
            assert_eq!(
                pattern.matches(value, Some(&mut captures)),
                expected.is_some()
            );
            assert_eq!(captures.get(value, 0), expected);
        }
        let empty = Pattern::compile(b"").unwrap();
        let mut captures = Captures::new();
        assert!(empty.matches(b"", Some(&mut captures)));
        assert!(captures.is_empty());
    }

    #[test]
    fn a_pattern_that_takes_too_much_memory_is_refused() {
        assert!(Pattern::compile(b"(?:[ab]{100}){100}").is_ok());
        let error = Pattern::compile(b"(?:[ab]{1000}){200}").expect_err("too large");
        assert!(error.to_string().contains("size limit"), "{error}");
    }
}
