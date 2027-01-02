// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Turns a pattern as PCRE2 reads it in libmodsecurity 3.0.19 (bytes, "dot matches
//! newline", "multi-line") into one that means the same to the regex crate.
//!
//! Only what is known here gets through. The regex crate reads several things in
//! another way without an error, such as "a++", "\<" or "[a&&b]", so anything else
//! is refused.

use std::fmt::Write;

use regex_syntax::hir::{Class, Hir, HirKind};
use regex_syntax::{Parser, ParserBuilder};

use super::{CompileError, refuse};

/// PCRE2 has the same limit.
const MAX_REPEAT: u32 = 65_535;

pub struct Translated {
    pub text: String,
    /// Places where the text is not that of the argument.
    pub rewrites: usize,
}

/// The parser with the settings of `@rx`.
pub fn parser(ignore_case: bool) -> Parser {
    ParserBuilder::new()
        .utf8(false)
        .unicode(false)
        .case_insensitive(ignore_case)
        .multi_line(true)
        .dot_matches_new_line(true)
        .build()
}

pub fn translate(pattern: &[u8]) -> Result<Translated, CompileError> {
    let mut scanner = Scanner {
        pattern,
        at: 0,
        out: String::with_capacity(pattern.len()),
        rewrites: 0,
        before: Before::Nothing,
        parser: parser(false),
    };
    scanner.run()?;
    Ok(Translated {
        text: scanner.out,
        rewrites: scanner.rewrites,
    })
}

/// What a repeat count at this place would repeat.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Before {
    Nothing,
    Item,
    /// PCRE2 refuses to repeat "^" or "\b", and to repeat twice.
    Fixed,
}

struct Set([bool; 256]);

impl Set {
    fn of(test: impl Fn(u8) -> bool) -> Self {
        Self(std::array::from_fn(|byte| test(byte as u8)))
    }

    fn add(&mut self, other: &Self) {
        for (own, other) in self.0.iter_mut().zip(&other.0) {
            *own |= other;
        }
    }

    /// The set in the syntax of the regex crate.
    fn write(&self, negated: bool, out: &mut String) {
        out.push_str(if negated { "[^" } else { "[" });
        let mut byte = 0;
        while byte < 256 {
            if !self.0[byte] {
                byte += 1;
                continue;
            }
            let last = (byte..256)
                .take_while(|&b| self.0[b])
                .last()
                .unwrap_or(byte);
            // Writing to a string cannot fail.
            let _ = write!(out, "\\x{byte:02X}-\\x{last:02X}");
            byte = last + 1;
        }
        out.push(']');
    }

    /// Whether the regex crate matches exactly one byte of this set for `hir`.
    fn is(&self, negated: bool, hir: &Hir) -> bool {
        let mut own = [false; 256];
        match hir.kind() {
            HirKind::Literal(literal) => match *literal.0 {
                [byte] => own[usize::from(byte)] = true,
                _ => return false,
            },
            HirKind::Class(Class::Bytes(class)) => {
                for range in class.ranges() {
                    own[usize::from(range.start())..=usize::from(range.end())].fill(true);
                }
            }
            _ => return false,
        }
        own.iter().zip(&self.0).all(|(a, b)| *a == (*b != negated))
    }
}

enum Escape {
    Byte(u8),
    Set(Box<Set>),
    Look,
}

struct Scanner<'a> {
    pattern: &'a [u8],
    at: usize,
    out: String,
    rewrites: usize,
    before: Before,
    parser: Parser,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn refuse<T>(&self, start: usize, why: &str) -> Result<T, CompileError> {
        let end = self.at.max(start + 1).min(self.pattern.len());
        let text = self.pattern[start.min(end)..end].escape_ascii();
        refuse(format!("pattern: \"{text}\" at byte {start}: {why}"))
    }

    fn run(&mut self) -> Result<(), CompileError> {
        while let Some(byte) = self.next() {
            let start = self.at - 1;
            match byte {
                // It ends the pattern for 3.0.19.
                0 => return self.refuse(start, "a NUL byte"),
                b'\\' => match self.escape(start)? {
                    Escape::Byte(byte) => self.item(start, &Set::of(|b| b == byte), false),
                    Escape::Set(set) => self.item(start, &set, false),
                    Escape::Look => {
                        self.copy(start);
                        self.before = Before::Fixed;
                    }
                },
                b'[' => self.class(start)?,
                b'(' => self.group(start)?,
                b'*' | b'+' | b'?' => self.repeat(start, None)?,
                b'{' => self.brace(start)?,
                b'^' | b'$' => {
                    self.copy(start);
                    self.before = Before::Fixed;
                }
                b'|' => {
                    self.copy(start);
                    self.before = Before::Nothing;
                }
                0x80.. => self.item(start, &Set::of(|b| b == byte), false),
                _ => {
                    self.copy(start);
                    self.before = Before::Item;
                }
            }
        }
        Ok(())
    }

    /// Takes over what was read since `start`, which is ASCII.
    fn copy(&mut self, start: usize) {
        let read = &self.pattern[start..self.at];
        self.out.extend(read.iter().copied().map(char::from));
    }

    /// Something that matches one byte: as it is when the regex crate reads it the
    /// same, else as a set.
    fn item(&mut self, start: usize, set: &Set, negated: bool) {
        self.before = Before::Item;
        let read = std::str::from_utf8(&self.pattern[start..self.at]).ok();
        // "~~" in a class is a set operator to the crate. With case ignored it can
        // remove letters even when the class is equal with case.
        let read = read.filter(|text| !(text.starts_with('[') && text.contains("~~")));
        let hir = read.and_then(|text| self.parser.parse(text).ok());
        if hir.is_none() {
            // A parser cannot be used again after an error: it can panic.
            self.parser = parser(false);
        }
        if hir.is_some_and(|hir| set.is(negated, &hir)) {
            self.copy(start);
        } else {
            set.write(negated, &mut self.out);
            self.rewrites += 1;
        }
    }

    /// The rest of an escape, after "\".
    fn escape(&mut self, start: usize) -> Result<Escape, CompileError> {
        let Some(byte) = self.next() else {
            return self.refuse(start, "nothing after it");
        };
        Ok(match byte {
            0 => return self.refuse(start, "a NUL byte"),
            b'a' => Escape::Byte(0x07),
            b'e' => Escape::Byte(0x1b),
            b'f' => Escape::Byte(0x0c),
            b'n' => Escape::Byte(b'\n'),
            b'r' => Escape::Byte(b'\r'),
            b't' => Escape::Byte(b'\t'),
            b'x' => Escape::Byte(self.hex(start)?),
            b'A' | b'z' | b'b' | b'B' => Escape::Look,
            b'd' | b'D' | b'h' | b'H' | b's' | b'S' | b'v' | b'V' | b'w' | b'W' => {
                let test: fn(u8) -> bool = match byte.to_ascii_lowercase() {
                    b'd' => |b| b.is_ascii_digit(),
                    b'h' => |b| matches!(b, b'\t' | b' ' | 0xa0),
                    b's' => |b| matches!(b, b'\t'..=b'\r' | b' '),
                    b'v' => |b| matches!(b, b'\n'..=b'\r' | 0x85),
                    _ => |b| b.is_ascii_alphanumeric() || b == b'_',
                };
                let negated = byte.is_ascii_uppercase();
                Escape::Set(Box::new(Set::of(|b| test(b) != negated)))
            }
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                return self.refuse(start, "this escape is not supported");
            }
            _ => Escape::Byte(byte),
        })
    }

    /// "HH" or "{H...}", after "\x".
    fn hex(&mut self, start: usize) -> Result<u8, CompileError> {
        let braces = self.eat(b'{');
        let mut value: u32 = 0;
        let mut digits = 0;
        while let Some(digit) = self.peek().and_then(|b| char::from(b).to_digit(16)) {
            if !braces && digits == 2 {
                break;
            }
            self.at += 1;
            digits += 1;
            value = value.saturating_mul(16).saturating_add(digit);
        }
        let complete = if braces {
            digits > 0 && self.eat(b'}')
        } else {
            digits == 2
        };
        if !complete {
            return self.refuse(start, "not a byte in hex");
        }
        match u8::try_from(value) {
            Ok(value) => Ok(value),
            Err(_) => self.refuse(start, "above \\x{ff}, but patterns match bytes"),
        }
    }

    /// The rest of a class, after "[".
    fn class(&mut self, start: usize) -> Result<(), CompileError> {
        const RANGE: &str = "not a range of bytes";
        if self.is_named() {
            return self.refuse(start, "a class name outside a class");
        }
        let negated = self.eat(b'^');
        let mut set = Set([false; 256]);
        // The byte that a "-" would make a range of.
        let mut low: Option<u8> = None;
        let mut first = true;
        loop {
            let from = self.at;
            let Some(byte) = self.next() else {
                return self.refuse(start, "no \"]\"");
            };
            if byte == b']' && !first {
                break;
            }
            first = false;
            if byte == b'-'
                && self.peek() != Some(b']')
                && let Some(low) = low.take()
            {
                let at = self.at;
                let high = match self.next() {
                    None => return self.refuse(start, "no \"]\""),
                    Some(b'\\') => match self.escape_in_class(at)? {
                        Escape::Byte(byte) => byte,
                        _ => return self.refuse(from, RANGE),
                    },
                    Some(b'[') if self.is_named() => return self.refuse(from, RANGE),
                    Some(0) => return self.refuse(at, "a NUL byte"),
                    Some(byte) => byte,
                };
                if high < low {
                    return self.refuse(from, "a range that ends before it starts");
                }
                set.0[usize::from(low)..=usize::from(high)].fill(true);
                continue;
            }
            let named = match byte {
                0 => return self.refuse(from, "a NUL byte"),
                b'\\' => match self.escape_in_class(from)? {
                    Escape::Byte(byte) => Err(byte),
                    Escape::Set(set) => Ok(*set),
                    Escape::Look => return self.refuse(from, "not a byte"),
                },
                b'[' if self.is_named() => Ok(self.named(from)?),
                byte => Err(byte),
            };
            match named {
                Err(byte) => {
                    set.0[usize::from(byte)] = true;
                    low = Some(byte);
                }
                Ok(other) => {
                    set.add(&other);
                    low = None;
                    // PCRE2 refuses "[\d-z]", but not "[\d-]".
                    let rest = &self.pattern[self.at..];
                    if rest.first() == Some(&b'-') && rest.get(1) != Some(&b']') {
                        return self.refuse(from, "a \"-\" after a set of bytes");
                    }
                }
            }
        }
        self.item(start, &set, negated);
        Ok(())
    }

    /// In a class "\b" is a backspace.
    fn escape_in_class(&mut self, start: usize) -> Result<Escape, CompileError> {
        if self.eat(b'b') {
            return Ok(Escape::Byte(0x08));
        }
        self.escape(start)
    }

    /// Whether a "[" in a class starts "[:name:]", "[.x.]" or "[=x=]", as PCRE2
    /// decides it.
    fn is_named(&self) -> bool {
        let Some(mark @ (b':' | b'.' | b'=')) = self.peek() else {
            return false;
        };
        let mut rest = &self.pattern[self.at + 1..];
        loop {
            rest = match *rest {
                [b'\\', b']' | b'\\', ..] => &rest[2..],
                [b']', ..] | [] | [_] => return false,
                [b'[', next, ..] if next == mark => return false,
                [byte, b']', ..] if byte == mark => return true,
                _ => &rest[1..],
            }
        }
    }

    /// The rest of "[:name:]", after "[".
    fn named(&mut self, start: usize) -> Result<Set, CompileError> {
        let rest = &self.pattern[self.at..];
        // `is_named` found the end.
        let end = rest.iter().position(|&b| b == b']').unwrap_or(rest.len());
        self.at += end + 1;
        let name = rest[..end]
            .strip_prefix(b":")
            .and_then(|name| name.strip_suffix(b":"))
            .unwrap_or_default();
        let (name, negated) = match name.strip_prefix(b"^") {
            Some(name) => (name, true),
            None => (name, false),
        };
        let test: fn(u8) -> bool = match name {
            b"alnum" => |b| b.is_ascii_alphanumeric(),
            b"alpha" => |b| b.is_ascii_alphabetic(),
            b"ascii" => |b| b.is_ascii(),
            b"blank" => |b| matches!(b, b' ' | b'\t'),
            b"cntrl" => |b| b.is_ascii_control(),
            b"digit" => |b| b.is_ascii_digit(),
            b"graph" => |b| b.is_ascii_graphic(),
            // With "(?i)" these two negated mean something else to PCRE2.
            b"lower" if !negated => |b| b.is_ascii_lowercase(),
            b"upper" if !negated => |b| b.is_ascii_uppercase(),
            b"print" => |b| matches!(b, b' '..=b'~'),
            b"punct" => |b| b.is_ascii_punctuation(),
            b"space" => |b| matches!(b, b'\t'..=b'\r' | b' '),
            b"word" => |b| b.is_ascii_alphanumeric() || b == b'_',
            b"xdigit" => |b| b.is_ascii_hexdigit(),
            _ => return self.refuse(start, "this class name is not supported"),
        };
        Ok(Set::of(|b| test(b) != negated))
    }

    /// The start of a group, after "(".
    fn group(&mut self, start: usize) -> Result<(), CompileError> {
        self.before = Before::Nothing;
        if !self.eat(b'?') || self.eat(b':') {
            self.copy(start);
            return Ok(());
        }
        let p = self.eat(b'P');
        if self.eat(b'<') {
            let from = self.at;
            while self
                .peek()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                self.at += 1;
            }
            let name = &self.pattern[from..self.at];
            let good = name.first().is_some_and(|b| !b.is_ascii_digit()) && name.len() <= 32;
            if good && self.eat(b'>') {
                self.copy(start);
                return Ok(());
            }
        } else if !p {
            let mut off = false;
            let from = self.at;
            while let Some(flag) = self.peek() {
                match flag {
                    // "(?-m)" gives "$" a meaning that the regex crate does not have.
                    b'i' | b's' | b'U' => {}
                    b'm' if !off => {}
                    b'-' if !off => off = true,
                    b':' | b')' if self.at > from => {
                        self.at += 1;
                        self.copy(start);
                        return Ok(());
                    }
                    _ => break,
                }
                self.at += 1;
            }
        }
        self.at = (self.at + 1).min(self.pattern.len());
        self.refuse(start, "this kind of group is not supported")
    }

    /// A repeat count; its text is `count` or else what was read since `start`.
    fn repeat(&mut self, start: usize, count: Option<&str>) -> Result<(), CompileError> {
        if self.before != Before::Item {
            return self.refuse(start, "nothing to repeat");
        }
        self.before = Before::Fixed;
        match count {
            Some(count) => self.out.push_str(count),
            None => self.copy(start),
        }
        if self.eat(b'?') {
            self.out.push('?');
        } else if self.eat(b'+') {
            return self.refuse(start, "a repeat that never gives back is not supported");
        }
        Ok(())
    }

    /// "{": a repeat count, or else just that byte.
    fn brace(&mut self, start: usize) -> Result<(), CompileError> {
        let rest = &self.pattern[self.at..];
        // Only what a count can hold is read. Looking for the next "}" instead would
        // read the rest of the pattern again at every "{".
        let in_count = |b: &u8| b.is_ascii_digit() || *b == b',' || b.is_ascii_whitespace();
        let end = rest.iter().position(|b| !in_count(b)).unwrap_or(rest.len());
        let inner = &rest[..end];
        let counts = (rest.get(end) == Some(&b'}')).then(|| {
            let mut parts = inner.splitn(2, |&b| b == b',').map(<[u8]>::trim_ascii);
            (parts.next().unwrap_or_default(), parts.next())
        });
        let is_number = |text: &[u8]| text.iter().all(u8::is_ascii_digit);
        let (low, high) = match counts {
            Some((low, high))
                if is_number(low)
                    && high.is_none_or(is_number)
                    && !(low.is_empty() && high.is_none_or(<[u8]>::is_empty)) =>
            {
                (low, high)
            }
            _ => {
                self.out.push_str("\\{");
                self.rewrites += 1;
                self.before = Before::Item;
                return Ok(());
            }
        };
        self.at += inner.len() + 1;
        if inner.iter().any(u8::is_ascii_whitespace) {
            return self.refuse(start, "a blank in a repeat count");
        }
        let too_high = |text: &[u8]| {
            let value = std::str::from_utf8(text).ok().and_then(|t| t.parse().ok());
            !text.is_empty() && value.is_none_or(|value: u32| value > MAX_REPEAT)
        };
        if too_high(low) || high.is_some_and(too_high) {
            return self.refuse(start, "a repeat count above 65535");
        }
        if low.is_empty() {
            self.rewrites += 1;
            let text = format!("{{0{}}}", inner.escape_ascii());
            return self.repeat(start, Some(&text));
        }
        self.repeat(start, None)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn text(pattern: &str) -> Result<(String, usize), CompileError> {
        translate(pattern.as_bytes()).map(|t| (t.text, t.rewrites))
    }

    #[test]
    fn what_both_read_the_same_is_kept() {
        for pattern in [
            "",
            r"^(?i)a.b|c$",
            r"(?i:a)(?:b)(c)(?P<d>e)(?<f>g)(?s-i:h)(?-s).",
            r"a*b+?c??d{2}e{2,}?f{2,3}",
            r"[^a-z\d\s_.-][[:alpha:]\w-][-a][\x41\n\]]",
            r"\x41\xff\d\D\s\S\w\W\b\B\A\z\n\r\t\f\a\.\/\-\_\x20\ ",
            "a b#c\n]}",
        ] {
            assert_eq!(text(pattern), Ok((pattern.to_owned(), 0)));
        }
    }

    #[test]
    fn what_the_regex_crate_reads_differently_is_rewritten() {
        for (pattern, rewritten, count) in [
            (r"\x{bc}+", r"[\xBC-\xBC]+", 1),
            (r"[\x{bc}a]", r"[\x61-\x61\xBC-\xBC]", 1),
            (r"[^\x{bc}]", r"[^\xBC-\xBC]", 1),
            (r"[a&&\x{bc}][b]", r"[\x26-\x26\x61-\x61\xBC-\xBC][b]", 1),
            (r"\v", r"[\x0A-\x0D\x85-\x85]", 1),
            (r"\h\e", r"[\x09-\x09\x20-\x20\xA0-\xA0][\x1B-\x1B]", 2),
            (r"\<\>", r"[\x3C-\x3C][\x3E-\x3E]", 2),
            (r"\b{a", r"\b\{a", 1),
            (r"{a{,b}{,}", r"\{a\{,b}\{,}", 3),
            (r"a{,3}?", r"a{0,3}?", 1),
            (r"[[a&&b]", r"[\x26-\x26\x5B-\x5B\x61-\x62]", 1),
            (r"[+--]", r"[\x2B-\x2D]", 1),
            (r"[]-a]", r"[\x5D-\x61]", 1),
            (r"[\b]", r"[\x08-\x08]", 1),
            (r"[a~~A~]", r"[\x41-\x41\x61-\x61\x7E-\x7E]", 1),
            (r"[^a~~A~]", r"[^\x41-\x41\x61-\x61\x7E-\x7E]", 1),
        ] {
            assert_eq!(
                text(pattern),
                Ok((rewritten.to_owned(), count)),
                "{pattern}"
            );
        }
        let bytes = translate(b"\xc3\xa9*").expect("bytes");
        assert_eq!(bytes.text, r"[\xC3-\xC3][\xA9-\xA9]*");
    }

    #[test]
    fn what_has_no_equal_is_refused() {
        for pattern in [
            // Read by the regex crate without an error, but differently.
            "a++",
            "a*+",
            "a?+",
            "a{2}+",
            "a**",
            "a{2}{3}",
            "(?R)a",
            "(?u)a",
            "(?x)a b",
            "(?-m)a$",
            "(?i-m:a$)",
            r"[[:^upper:]]",
            // Not known to it, or not to PCRE2.
            "*a",
            "(*UTF)a",
            "(|+)",
            "^*",
            r"\b+",
            "(?i)*",
            "(?=a)",
            "(?!a)",
            "(?<=a)",
            "(?<!a)",
            "(?>a)",
            "(?|a)",
            "(?#a)",
            "(?1)",
            "(?P>a)",
            "(?P=a)",
            "(?)",
            "(?",
            "(?i",
            "(?<1a>b)",
            r"(a)\1",
            r"\0",
            r"\Qa\E",
            r"\R",
            r"\K",
            r"\G",
            r"\Z",
            r"\pL",
            r"\N",
            r"\cA",
            r"\",
            r"\x",
            r"\x4",
            r"\x{}",
            r"\x{4",
            r"\x{100}",
            r"\x{fffffffffff}",
            "a\0",
            "\\\0",
            "[\0]",
            "[a",
            "[",
            "[]",
            "[a-",
            r"[\",
            "[z-a]",
            r"[\d-z]",
            r"[a-\d]",
            "[[:alpha:]-z]",
            "[a-[:alpha:]]",
            "[[:nope:]]",
            "[[.a.]]",
            "[[=a=]]",
            "[:alpha:]",
            "[.a.]",
            r"[\B]",
            r"[\R]",
            "[a-\0]",
            "a{2, 3}",
            "a{65536}",
            "a{99999999999}",
            "a{1,65536}",
        ] {
            let error = match text(pattern) {
                Err(CompileError::Refused(reason)) => reason,
                other => panic!("{}: {other:?}", pattern.escape_debug()),
            };
            assert!(error.starts_with("pattern: \""), "{error}");
        }
        let possessive = text("a++").expect_err("refused").to_string();
        assert!(possessive.contains("never gives back"), "{possessive}");
    }

    #[test]
    fn named_ascii_classes_match_ascii_byte_boundaries() {
        use regex::bytes::Regex;

        for (name, yes, no) in [
            ("ascii", &[0x00, 0x7f][..], &[0x80, 0xff][..]),
            ("blank", &b" \t"[..], &[0x00, b'\n', 0x80][..]),
            ("cntrl", &[0x00, 0x1f, 0x7f][..], &[b' ', 0x80][..]),
            ("digit", &b"09"[..], &[b'/', b':', 0x80][..]),
            ("graph", &b"!~"[..], &[0x00, b' ', 0x7f, 0x80][..]),
            ("upper", &b"AZ"[..], &[b'@', b'[', b'a', 0x80][..]),
            ("print", &b" ~"[..], &[0x1f, 0x7f, 0x80][..]),
            ("punct", &b"!~"[..], &[b' ', b'0', b'A', b'a', 0x80][..]),
        ] {
            let pattern = format!("[[:{name}:]]");
            let translated = text(&pattern).expect("class translates").0;
            let regex = Regex::new(&translated).expect("translated class compiles");
            for &byte in yes {
                assert!(regex.is_match(&[byte]), "{name} should include {byte:#04x}");
            }
            for &byte in no {
                assert!(
                    !regex.is_match(&[byte]),
                    "{name} should exclude {byte:#04x}"
                );
            }
        }
    }

    /// A "{" that starts no repeat count is not searched for its "}" to the end.
    #[test]
    fn many_braces_take_linear_time() {
        // The fastest of a few runs, as the host can be busy.
        let time = |pattern: &str| {
            let run = || {
                let start = Instant::now();
                assert!(translate(pattern.as_bytes()).is_ok());
                start.elapsed()
            };
            (0..4).fold(run(), |best, _| best.min(run()))
        };
        for unit in ["{", "{1,", "{ "] {
            let small = time(&unit.repeat(4096));
            let large = time(&unit.repeat(65_536));
            // 16 times the input: about 16 times the time, 256 times if quadratic.
            assert!(large < small * 64, "{unit:?}: {small:?}, {large:?}");
        }
    }

    /// Every class of up to four of these parts is refused, kept or rewritten, and what
    /// comes out can be parsed. Whether it is the right set is for the vectors.
    #[test]
    fn every_short_class_comes_out_as_a_pattern() {
        const PARTS: [&str; 12] = [
            "a",
            "c",
            "]",
            "[",
            "^",
            "-",
            "&",
            "~",
            r"\d",
            ":",
            "[:alpha:]",
            r"\x{bc}",
        ];
        let mut parser = parser(false);
        let (mut kept, mut rewritten) = (0, 0);
        for length in 1..=4_u32 {
            for number in 0..PARTS.len().pow(length) {
                let mut class = String::from("[");
                let mut rest = number;
                for _ in 0..length {
                    class.push_str(PARTS[rest % PARTS.len()]);
                    rest /= PARTS.len();
                }
                class.push(']');
                let Ok(done) = translate(class.as_bytes()) else {
                    continue;
                };
                parser
                    .parse(&done.text)
                    .unwrap_or_else(|e| panic!("{class}: {e}"));
                if done.rewrites == 0 {
                    assert_eq!(done.text, class);
                    kept += 1;
                } else {
                    rewritten += 1;
                }
            }
        }
        assert!(kept > 1000 && rewritten > 1000, "{kept} {rewritten}");
    }
}
