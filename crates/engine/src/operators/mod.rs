// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The operators of a rule ("@rx", "@pm", ...), with the results of libmodsecurity
//! 3.0.19. An operator is compiled once, when the rules load, and then called with
//! the bytes of each value. No call can fail.
//!
//! Negation ("!@rx") and macros ("%{tx.x}") in an argument belong to the caller. For
//! an argument that is only known during the request there is [`Comparison`].

mod address;
mod compare;
mod encoding;
mod facts;
mod injection;
mod pattern;
mod phrases;
mod syntax;

pub use compare::{Comparison, leading_int};
pub use facts::Facts;
pub use pattern::KeyPattern;

use std::fmt;
use std::ops::Range;

use address::Addresses;
use compare::Fixed;
use encoding::ByteRange;
use facts::Needs;
use pattern::Pattern;
use phrases::Phrases;

/// How to compile an operator.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Skip the full match when a cheaper check says it cannot succeed. The results
    /// are the same without it.
    pub prefilter: bool,
    /// The rule negates the operator. Only `@ipMatch` needs to know: it answers "no
    /// match" to an address with a NUL byte in it when that makes the rule fire.
    pub negated: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            prefilter: true,
            negated: false,
        }
    }
}

/// Why an operator could not be compiled. The rule that has it cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    /// There is no operator with this name.
    Unknown,
    /// The operator cannot work with this argument or data.
    Refused(String),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("unknown operator"),
            Self::Refused(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for CompileError {}

fn refuse<T>(reason: impl Into<String>) -> Result<T, CompileError> {
    Err(CompileError::Refused(reason.into()))
}

/// The result of one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub matched: bool,
    /// Only the start of the value was inspected, because the whole would take too
    /// long. Never lose this: "no match" then says nothing about the rest. Only
    /// `@detectSQLi` sets it, for a value that repeats "." or "`" very often without a
    /// space or other delimiter.
    pub incomplete: bool,
}

impl Outcome {
    const fn complete(matched: bool) -> Self {
        Self {
            matched,
            incomplete: false,
        }
    }
}

/// One capture, as [`Captures::part`] gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Captured<'a> {
    /// These bytes of the value of the call.
    Value(Range<usize>),
    /// Text that is not in the value.
    Text(&'a [u8]),
}

/// What a rule with "capture" stores in TX.0, TX.1 and so on. Keep one and pass it
/// to every call: it reuses its memory. Parts of the value are kept as positions, so
/// nothing of the value is copied.
#[derive(Debug, Default)]
pub struct Captures {
    parts: Vec<Option<Part>>,
    /// Text that is not in the value, such as a fingerprint.
    text: Vec<u8>,
}

#[derive(Clone, Debug)]
enum Part {
    Value(Range<usize>),
    Text,
}

impl Captures {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many captures there are. Some of them may not be set: `(a)|(b)` on "a"
    /// gives three, the last one without a value.
    pub fn len(&self) -> usize {
        self.parts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Capture `number`, if it was set. `value` is the value of the call.
    pub fn get<'a>(&'a self, value: &'a [u8], number: usize) -> Option<&'a [u8]> {
        match self.part(number)? {
            Captured::Value(range) => value.get(range),
            Captured::Text(text) => Some(text),
        }
    }

    /// Capture `number`, if it was set, as it is kept: without the value.
    pub fn part(&self, number: usize) -> Option<Captured<'_>> {
        Some(match self.parts.get(number)?.as_ref()? {
            Part::Value(range) => Captured::Value(range.clone()),
            Part::Text => Captured::Text(&self.text),
        })
    }

    fn clear(&mut self) {
        self.parts.clear();
        self.text.clear();
    }

    /// The next capture, as its place in the value. `None` if it was not set.
    fn push(&mut self, range: Option<Range<usize>>) {
        self.parts.push(range.map(Part::Value));
    }

    /// The next capture, as text that is not in the value.
    fn push_text(&mut self, text: &[u8]) {
        self.text.extend_from_slice(text);
        self.parts.push(Some(Part::Text));
    }
}

impl Kind {
    /// What [`Operator::shortest`] gives.
    fn shortest(&self) -> usize {
        match self {
            Self::Always => 0,
            Self::Compare(fixed) => fixed.shortest(),
            Self::Pattern(pattern) => pattern.shortest(),
            Self::Phrases(phrases) => phrases.shortest(),
            Self::Addresses(addresses) => addresses.shortest(),
            Self::ByteRange(_)
            | Self::UrlEncoding
            | Self::Utf8Encoding
            | Self::Sqli
            | Self::Xss => 1,
        }
    }
}

/// A compiled operator. It can be shared between threads.
#[derive(Debug)]
pub struct Operator {
    kind: Kind,
    needs: Needs,
    shortest: usize,
}

#[derive(Debug)]
enum Kind {
    Always,
    Compare(Fixed),
    Pattern(Box<Pattern>),
    Phrases(Phrases),
    Addresses(Addresses),
    ByteRange(ByteRange),
    UrlEncoding,
    Utf8Encoding,
    Sqli,
    Xss,
}

impl Operator {
    /// Compiles operator `name`, without "@". `data` has the files that `argument`
    /// can name, as (name, content).
    pub fn compile(
        name: &str,
        argument: &[u8],
        data: &[(&str, &[u8])],
        options: Options,
    ) -> Result<Self, CompileError> {
        let kind = if let Some(comparison) = Comparison::from_name(name) {
            Kind::Compare(Fixed::new(comparison, argument))
        } else {
            match name.to_ascii_lowercase().as_str() {
                "unconditionalmatch" => Kind::Always,
                "rx" => Kind::Pattern(Box::new(Pattern::compile(argument)?)),
                "pm" => Kind::Phrases(Phrases::from_argument(argument, options.prefilter)?),
                "pmfromfile" | "pmf" => {
                    Kind::Phrases(Phrases::from_files(argument, data, options.prefilter)?)
                }
                "ipmatch" => Kind::Addresses(Addresses::parse(argument, options.negated)?),
                "validatebyterange" => Kind::ByteRange(ByteRange::parse(argument)?),
                "validateurlencoding" => Kind::UrlEncoding,
                "validateutf8encoding" => Kind::Utf8Encoding,
                "detectsqli" => Kind::Sqli,
                "detectxss" => Kind::Xss,
                _ => return Err(CompileError::Unknown),
            }
        };
        let needs = match &kind {
            _ if !options.prefilter => Needs::default(),
            Kind::Pattern(pattern) => pattern.needs().clone(),
            Kind::Phrases(phrases) => phrases.needs(),
            Kind::Sqli => Needs::of_sqli(),
            Kind::Xss => Needs::of_xss(),
            _ => Needs::default(),
        };
        Ok(Self {
            shortest: kind.shortest(),
            kind,
            needs,
        })
    }

    /// Whether a value with these facts can match. `false` is certain; `true` means
    /// that only [`Operator::call`] can tell. Work out the facts of a value once and
    /// ask every operator, before calling any.
    #[inline]
    pub fn may_match(&self, facts: &Facts) -> bool {
        self.needs.may_match(facts)
    }

    /// Whether [`Operator::may_match`] can ever answer `false`.
    pub fn has_needs(&self) -> bool {
        !self.needs.is_empty()
    }

    /// A value with fewer bytes never matches; 0 when nothing is known. A negated
    /// rule fires on such a value: that is the caller's business. A call that is not
    /// made leaves the captures as they were.
    #[inline]
    pub fn shortest(&self) -> usize {
        self.shortest
    }

    /// Places where the pattern of `@rx` was changed to mean the same to our regex
    /// library as to PCRE.
    pub fn rewrites(&self) -> usize {
        match &self.kind {
            Kind::Pattern(pattern) => pattern.rewrites(),
            _ => 0,
        }
    }

    /// Matches one value. With `captures` it stores what a rule with "capture" gets,
    /// and nothing after no match; without, some operators are faster.
    pub fn call(&self, value: &[u8], captures: Option<&mut Captures>) -> Outcome {
        let mut captures = captures;
        if let Some(captures) = captures.as_deref_mut() {
            captures.clear();
        }
        Outcome::complete(match &self.kind {
            Kind::Sqli => {
                let found = injection::sqli(value);
                if let (Some(captures), Some(fingerprint)) = (captures, &found.fingerprint) {
                    captures.push_text(fingerprint.as_bytes());
                }
                return Outcome {
                    matched: found.fingerprint.is_some(),
                    incomplete: found.incomplete,
                };
            }
            Kind::Xss => {
                let matched = injection::xss(value);
                if let (Some(captures), true) = (captures, matched) {
                    captures.push(Some(0..value.len()));
                }
                matched
            }
            Kind::Always => true,
            Kind::Compare(fixed) => fixed.matches(value),
            Kind::Pattern(pattern) => pattern.matches(value, captures),
            Kind::Phrases(phrases) => phrases.matches(value, captures),
            Kind::Addresses(addresses) => addresses.contain(value),
            Kind::ByteRange(range) => range.has_other(value),
            Kind::UrlEncoding => encoding::bad_url_encoding(value),
            Kind::Utf8Encoding => encoding::bad_utf8(value),
        })
    }
}
