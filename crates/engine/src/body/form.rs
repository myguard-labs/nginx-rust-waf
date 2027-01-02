// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! application/x-www-form-urlencoded: `name=value` pairs joined by `&`.

use memchr::{memchr, memchr2};

use super::{Bytes, Error, Flag, Sink};

/// Reports every pair, also empty ones. `+` and `%XX` are decoded, a `%` without two
/// hex digits stays as it is. The pairs after the first `arguments` are left out, with
/// a flag and an error.
pub fn parse<'b>(body: &'b [u8], arguments: usize, sink: &mut impl Sink<'b>) -> Result<(), Error> {
    parse_form(body, arguments, sink)
}

/// A form produces pairs, bad-escape notices and argument-limit notices.
pub(crate) trait FormSink<'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>);
    fn bad_escape(&mut self);
    fn arguments_limit(&mut self);
}

impl<'b, S: Sink<'b>> FormSink<'b> for S {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        Sink::argument(self, name, value);
    }

    fn bad_escape(&mut self) {
        self.flag(Flag::UrlEncoded);
    }

    fn arguments_limit(&mut self) {
        self.flag(Flag::ArgumentsLimit);
    }
}

pub(crate) fn parse_form<'b>(
    body: &'b [u8],
    arguments: usize,
    sink: &mut impl FormSink<'b>,
) -> Result<(), Error> {
    // Decoded text of one pair; never longer than the pair.
    let mut built = Vec::new();
    let mut bad = false;
    let mut left = arguments;
    let mut rest = body;
    // No pair after a last `&`.
    while !rest.is_empty() {
        let pair = Pair::first(rest);
        if left == 0 {
            // The whole body counts for this flag, as in 3.0.19.
            while !bad && !rest.is_empty() {
                let pair = Pair::first(rest);
                bad = has_bad_escape(pair.value);
                rest = pair.next;
            }
            report(bad, sink);
            sink.arguments_limit();
            return Err(Error::ArgumentsLimit);
        }
        left -= 1;
        rest = pair.next;

        built.clear();
        // 3.0.19 does not count a bad escape in a name.
        if let Some(at) = pair.name_escape {
            decode(pair.name, at, &mut built);
        }
        let middle = built.len();
        if let Some(at) = pair.value_escape {
            bad |= decode(pair.value, at, &mut built);
        }
        let (name, value) = built.split_at(middle);
        sink.argument(
            match pair.name_escape {
                Some(_) => Bytes::Built(name),
                None => Bytes::Body(pair.name),
            },
            match pair.value_escape {
                Some(_) => Bytes::Built(value),
                None => Bytes::Body(pair.value),
            },
        );
    }
    report(bad, sink);
    Ok(())
}

fn report<'b>(bad: bool, sink: &mut impl FormSink<'b>) {
    if bad {
        sink.bad_escape();
    }
}

struct Pair<'b> {
    name: &'b [u8],
    value: &'b [u8],
    /// Where the first `%` or `+` of the name is.
    name_escape: Option<usize>,
    /// The same for the value.
    value_escape: Option<usize>,
    /// What comes after the `&`.
    next: &'b [u8],
}

impl<'b> Pair<'b> {
    /// Splits off the first pair. Most pairs are short: one loop over the first bytes
    /// is faster than four searches, and the searches are faster for the rest.
    fn first(rest: &'b [u8]) -> Self {
        const NEAR: usize = 32;
        let head = &rest[..rest.len().min(NEAR)];
        let mut equals = None;
        let (mut name_escape, mut value_escape) = (None, None);
        let mut end = head.len();
        for (at, byte) in head.iter().enumerate() {
            match byte {
                b'&' => {
                    end = at;
                    break;
                }
                b'=' if equals.is_none() => equals = Some(at),
                b'%' | b'+' if equals.is_none() => name_escape = name_escape.or(Some(at)),
                b'%' | b'+' => value_escape = value_escape.or(Some(at)),
                _ => {}
            }
        }
        if end == head.len() {
            let far = end;
            end = find(rest, far, rest.len(), |b| memchr(b'&', b)).unwrap_or(rest.len());
            equals = equals.or_else(|| find(rest, far, end, |b| memchr(b'=', b)));
            let middle = equals.unwrap_or(end);
            let escape = |from, to| find(rest, from, to, |b| memchr2(b'%', b'+', b));
            name_escape = name_escape.or_else(|| escape(far, middle));
            value_escape = value_escape.or_else(|| escape(far.max(middle + 1), end));
        }
        let (pair, next) = cut(rest, end);
        let (name, value) = cut(pair, equals.unwrap_or(end));
        Pair {
            name,
            value,
            name_escape,
            value_escape: value_escape.map(|at| at - name.len() - 1),
            next,
        }
    }
}

/// Searches `from..to`; finds nothing when `to` is before `from`.
fn find(
    bytes: &[u8],
    from: usize,
    to: usize,
    search: impl Fn(&[u8]) -> Option<usize>,
) -> Option<usize> {
    Some(from + search(bytes.get(from..to)?)?)
}

/// The bytes before and after the separator at `at`. After the end it is the empty
/// slice at the end of `bytes`, so that it still has a place in the body.
fn cut(bytes: &[u8], at: usize) -> (&[u8], &[u8]) {
    (&bytes[..at], &bytes[bytes.len().min(at + 1)..])
}

/// Appends the decoded text to `out`; `first` is where its first escape is. Returns
/// whether an escape was bad.
fn decode(raw: &[u8], first: usize, out: &mut Vec<u8>) -> bool {
    // Decoded in place: the text only gets shorter.
    let start = out.len();
    out.extend_from_slice(raw);
    let to = &mut out[start..];
    let (mut at, mut len) = (first, first);
    let mut bad = false;
    while let Some(&byte) = raw.get(at) {
        at += 1;
        to[len] = match byte {
            b'+' => b' ',
            b'%' => match escape(&raw[at..]) {
                Some(byte) => {
                    at += 2;
                    byte
                }
                None => {
                    bad = true;
                    b'%'
                }
            },
            _ => byte,
        };
        len += 1;
    }
    out.truncate(start + len);
    bad
}

/// The value of each hex digit, `NO_DIGIT` for other bytes.
const DIGITS: [u8; 256] = {
    let mut table = [NO_DIGIT; 256];
    let mut value = 0;
    while value < 16 {
        let digit = b"0123456789abcdef"[value as usize];
        table[digit as usize] = value;
        table[digit.to_ascii_uppercase() as usize] = value;
        value += 1;
    }
    table
};
const NO_DIGIT: u8 = 0xff;

/// The byte that the two hex digits at the start of `digits` stand for.
pub(super) fn escape(digits: &[u8]) -> Option<u8> {
    let &[high, low, ..] = digits else {
        return None;
    };
    let (high, low) = (DIGITS[usize::from(high)], DIGITS[usize::from(low)]);
    (high | low != NO_DIGIT).then_some(high << 4 | low)
}

fn has_bad_escape(mut raw: &[u8]) -> bool {
    while let Some(at) = memchr(b'%', raw) {
        raw = &raw[at + 1..];
        if escape(raw).is_none() {
            return true;
        }
        raw = &raw[2..];
    }
    false
}
