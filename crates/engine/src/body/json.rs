// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! application/json: every string, number, `true`, `false` and `null` is an argument.
//!
//! The name is `json` and the way to the value: `{"a":[{"b":1}]}` gives
//! `json.a.array_0.b`. An empty key is `empty-key`, `null` is an empty value, numbers
//! are given as they are written.
//!
//! Known gap, the same as in 3.0.19: an empty object or array gives no argument, so
//! its key is not reported. No rule sees the key of `{"<script>":{}}`.
//!
//! Own scanner: the maintained pull parsers refuse a string that is not valid UTF-8,
//! and with it the rest of the body, where 3.0.19 and many backends read on.

use memchr::memchr2;

use super::{Bytes, Error, Flag, Limits, Sink, form};

const CUT_OFF: Error = Error::Json("the text ends too early");
const BAD_VALUE: Error = Error::Json("a value was expected");
const BAD_STRING: Error = Error::Json("bad character or escape in a string");

/// Reports the arguments up to the first error. An empty body is no error.
pub fn parse<'b>(body: &'b [u8], limits: &Limits, sink: &mut impl Sink<'b>) -> Result<(), Error> {
    if body.is_empty() {
        return Ok(());
    }
    let mut parser = Parser {
        body,
        at: 0,
        sink,
        depth: limits.depth,
        arguments: limits.arguments,
        built: limits.built,
        name: b"json".to_vec(),
        value: Vec::new(),
        open: Vec::new(),
        keys: Vec::new(),
        duplicate: false,
        text: Text::default(),
        reported: Text::default(),
    };
    parser.document()
}

struct Parser<'b, 's, S> {
    body: &'b [u8],
    /// What was read of `body`.
    at: usize,
    sink: &'s mut S,
    depth: usize,
    /// How many arguments are left.
    arguments: usize,
    /// How many built bytes are left.
    built: usize,
    /// The name of the value being read. It grows and shrinks with `open`, so a key
    /// is copied once however many values are below it.
    name: Vec<u8>,
    /// The last value with an escape, decoded.
    value: Vec<u8>,
    open: Vec<Open>,
    /// Hashes of the keys of all open objects, until there is a duplicate.
    keys: Vec<u64>,
    duplicate: bool,
    text: Text,
    reported: Text,
}

/// An object or array that is not closed yet.
struct Open {
    /// The length of the name up to where the key or the index comes.
    name: usize,
    kind: Kind,
}

enum Kind {
    /// Where its keys start in `keys`.
    Object { keys: usize },
    /// The index of the element being read.
    Array { index: usize },
}

/// What backends read in different ways.
#[derive(Clone, Copy, Default)]
struct Text {
    nul: bool,
    /// Not Unicode: half of a surrogate pair, or bytes that are not valid UTF-8.
    invalid: bool,
}

impl<'b, S: Sink<'b>> Parser<'b, '_, S> {
    fn document(&mut self) -> Result<(), Error> {
        loop {
            // Here a value starts.
            match self.next().ok_or(CUT_OFF)? {
                b'{' => {
                    let keys = self.keys.len();
                    self.enter(b".", Kind::Object { keys })?;
                    if self.peek() != Some(b'}') {
                        self.key()?;
                        continue;
                    }
                }
                b'[' => {
                    self.enter(b".array_", Kind::Array { index: 0 })?;
                    if self.peek() != Some(b']') {
                        self.name.push(b'0');
                        continue;
                    }
                }
                first => self.scalar(first)?,
            }
            // Here a value has ended, or an empty object or array is about to.
            if !self.close()? {
                return match self.peek() {
                    None => Ok(()),
                    Some(_) => Err(Error::Json("text after the end")),
                };
            }
        }
    }

    /// Goes to the next value and closes what ends before it. False at the end of the
    /// outermost value.
    fn close(&mut self) -> Result<bool, Error> {
        while let Some(open) = self.open.last_mut() {
            // Not `next`: `open` is borrowed.
            let byte = next(self.body, &mut self.at).ok_or(CUT_OFF)?;
            match (byte, &mut open.kind) {
                (b',', Kind::Array { index }) => {
                    *index += 1;
                    self.name.truncate(open.name);
                    push_decimal(&mut self.name, *index);
                    return Ok(true);
                }
                (b',', Kind::Object { .. }) => {
                    self.key()?;
                    return Ok(true);
                }
                (b']', Kind::Array { .. }) => {
                    self.open.pop();
                }
                (b'}', Kind::Object { keys }) => {
                    let keys = *keys;
                    self.open.pop();
                    self.check_keys(keys);
                }
                _ => return Err(Error::Json("a comma or the end was expected")),
            }
        }
        Ok(false)
    }

    /// The next byte that is not white space.
    fn next(&mut self) -> Option<u8> {
        next(self.body, &mut self.at)
    }

    fn peek(&mut self) -> Option<u8> {
        let byte = self.next()?;
        self.at -= 1;
        Some(byte)
    }

    fn enter(&mut self, name: &[u8], kind: Kind) -> Result<(), Error> {
        if self.open.len() >= self.depth {
            self.sink.flag(Flag::DepthLimit);
            return Err(Error::Json("the depth limit is exceeded"));
        }
        self.name.extend_from_slice(name);
        let name = self.name.len();
        self.open.push(Open { name, kind });
        Ok(())
    }

    /// Reads a key and its colon.
    fn key(&mut self) -> Result<(), Error> {
        if self.next().ok_or(CUT_OFF)? != b'"' {
            return Err(Error::Json("a key was expected"));
        }
        let start = self.open.last().map_or(0, |open| open.name);
        self.name.truncate(start);
        if let Some(raw) = string(self.body, &mut self.at, &mut self.name, &mut self.text)? {
            self.name.extend_from_slice(raw);
        }
        self.report_text();
        if !self.duplicate {
            self.keys.push(hash(&self.name[start..]));
        }
        if self.name.len() == start {
            self.name.extend_from_slice(b"empty-key");
        }
        match self.next().ok_or(CUT_OFF)? {
            b':' => Ok(()),
            _ => Err(Error::Json("a colon was expected")),
        }
    }

    /// Looks for a duplicate in the keys from `start`, the object that was closed.
    fn check_keys(&mut self, start: usize) {
        if self.duplicate {
            return;
        }
        let keys = &mut self.keys[start..];
        keys.sort_unstable();
        // Other keys with the same hash would only set the flag without need.
        if keys.windows(2).any(|pair| pair[0] == pair[1]) {
            self.duplicate = true;
            self.sink.flag(Flag::JsonDuplicateKey);
        }
        self.keys.truncate(start);
    }

    /// Reads a value that is not an object or array; `first` is its first byte.
    fn scalar(&mut self, first: u8) -> Result<(), Error> {
        let body = self.body;
        let start = self.at - 1;
        let mut word = |word: &[u8]| {
            let found = body[start..].starts_with(word);
            self.at = start + word.len();
            found.then_some(word.len()).ok_or(BAD_VALUE)
        };
        let len = match first {
            b'"' => {
                self.value.clear();
                let raw = string(body, &mut self.at, &mut self.value, &mut self.text)?;
                self.report_text();
                return self.argument(raw);
            }
            b't' => word(b"true")?,
            b'f' => word(b"false")?,
            b'n' => {
                word(b"null")?;
                0
            }
            _ => {
                let len = number(&body[start..]).ok_or(BAD_VALUE)?;
                self.at = start + len;
                len
            }
        };
        self.argument(Some(&body[start..start + len]))
    }

    /// Reports the value `raw`, or the one in `value`.
    fn argument(&mut self, raw: Option<&'b [u8]>) -> Result<(), Error> {
        if self.arguments == 0 {
            self.sink.flag(Flag::ArgumentsLimit);
            return Err(Error::ArgumentsLimit);
        }
        let value = raw.map_or(Bytes::Built(&self.value), Bytes::Body);
        let built = self.name.len() + raw.map_or(self.value.len(), |_| 0);
        if built > self.built {
            self.sink.flag(Flag::BuiltLimit);
            return Err(Error::BuiltLimit);
        }
        self.arguments -= 1;
        self.built -= built;
        self.sink.argument(Bytes::Built(&self.name), value);
        Ok(())
    }

    /// Sets the flags for the text read so far.
    fn report_text(&mut self) {
        if self.text.nul && !self.reported.nul {
            self.sink.flag(Flag::JsonNul);
        }
        if self.text.invalid && !self.reported.invalid {
            self.sink.flag(Flag::JsonInvalidText);
        }
        self.reported = self.text;
    }
}

/// Takes the next byte that is not white space. As in 3.0.19 that is also a vertical
/// tab and a form feed, which other parsers refuse.
fn next(body: &[u8], at: &mut usize) -> Option<u8> {
    loop {
        let &byte = body.get(*at)?;
        *at += 1;
        if !matches!(byte, b' ' | b'\t'..=b'\r') {
            return Some(byte);
        }
    }
}

/// The length of the number at the start of `text`.
fn number(text: &[u8]) -> Option<usize> {
    let digits = |from: usize| {
        let rest = text.get(from..).unwrap_or_default();
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    };
    let some_digits = |from| Some(digits(from)).filter(|&n| n > 0);
    let mut at = usize::from(text.first() == Some(&b'-'));
    // A zero ends the number: "01" is 0 and an error after it.
    at += match text.get(at)? {
        b'0' => 1,
        _ => some_digits(at)?,
    };
    if text.get(at) == Some(&b'.') {
        at += 1;
        at += some_digits(at)?;
    }
    if matches!(text.get(at), Some(b'e' | b'E')) {
        at += 1;
        at += usize::from(matches!(text.get(at), Some(b'+' | b'-')));
        at += some_digits(at)?;
    }
    Some(at)
}

/// Reads a string from after its first quote to after its last one. Without an escape
/// it is returned as it is, else its decoded text is added to `out`.
fn string<'b>(
    body: &'b [u8],
    at: &mut usize,
    out: &mut Vec<u8>,
    text: &mut Text,
) -> Result<Option<&'b [u8]>, Error> {
    let mut rest = &body[*at..];
    let mut escaped = false;
    loop {
        let (len, class) = plain(rest);
        let (part, tail) = rest.split_at(len);
        let (&end, tail) = tail.split_first().ok_or(CUT_OFF)?;
        if class != 0 {
            if class & CONTROL != 0 {
                return Err(BAD_STRING);
            }
            text.invalid |= !check_utf8(part)?;
        }
        if end == b'"' {
            *at = body.len() - tail.len();
            if !escaped {
                return Ok(Some(part));
            }
            out.extend_from_slice(part);
            return Ok(None);
        }
        escaped = true;
        out.extend_from_slice(part);
        rest = escape(tail, out, text)?;
    }
}

const CONTROL: u8 = 1;

/// The number of bytes before the next quote or backslash, all of them when there is
/// none, and what is in them: `CONTROL`, or the top bit for bytes over 0x7f.
fn plain(text: &[u8]) -> (usize, u8) {
    let class = |seen, &byte: &u8| seen | (byte & 0x80) | u8::from(byte < 0x20);
    // Most strings are short: a search costs more than looking at every byte.
    const NEAR: usize = 16;
    let (near, far) = text.split_at(text.len().min(NEAR));
    let mut seen = 0;
    for (at, byte) in near.iter().enumerate() {
        if matches!(byte, b'"' | b'\\') {
            return (at, seen);
        }
        seen = class(seen, byte);
    }
    let len = memchr2(b'"', b'\\', far).unwrap_or(far.len());
    (near.len() + len, far[..len].iter().fold(seen, class))
}

/// Whether the text is valid UTF-8. An error when a character is cut off or a byte is
/// none; overlong forms and surrogates are only invalid, as in 3.0.19.
fn check_utf8(text: &[u8]) -> Result<bool, Error> {
    let Err(error) = std::str::from_utf8(text) else {
        return Ok(true);
    };
    let mut rest = text[error.valid_up_to()..].iter();
    while let Some(byte) = rest.next() {
        let more = match byte {
            0..0x80 => 0,
            0xc0..0xe0 => 1,
            0xe0..0xf0 => 2,
            0xf0..0xf8 => 3,
            _ => return Err(BAD_STRING),
        };
        for _ in 0..more {
            if !matches!(rest.next(), Some(0x80..0xc0)) {
                return Err(BAD_STRING);
            }
        }
    }
    Ok(false)
}

/// Decodes the escape after a backslash and returns what comes after it.
fn escape<'b>(tail: &'b [u8], out: &mut Vec<u8>, text: &mut Text) -> Result<&'b [u8], Error> {
    let (first, rest) = tail.split_first().ok_or(CUT_OFF)?;
    out.push(match first {
        b'"' | b'\\' | b'/' => *first,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'u' => return unicode(rest, out, text),
        _ => return Err(BAD_STRING),
    });
    Ok(rest)
}

/// Decodes the digits of a `\u` escape, and the second escape of a surrogate pair.
fn unicode<'b>(digits: &'b [u8], out: &mut Vec<u8>, text: &mut Text) -> Result<&'b [u8], Error> {
    let unit = code_unit(digits).ok_or(BAD_STRING)?;
    let mut rest = &digits[4..];
    let mut code = u32::from(unit);
    if matches!(unit, 0xd800..0xdc00) {
        let low = rest.strip_prefix(b"\\u").and_then(code_unit);
        let Some(low @ 0xdc00..0xe000) = low else {
            // 3.0.19 also takes the next escape in when it is not the other half, and
            // so hides that character. It is read on its own here.
            text.invalid = true;
            out.push(b'?');
            return Ok(rest);
        };
        rest = &rest[6..];
        code = 0x1_0000 + ((code - 0xd800) << 10) + (u32::from(low) - 0xdc00);
    }
    match char::from_u32(code) {
        Some(char) => {
            text.nul |= char == '\0';
            out.extend_from_slice(char.encode_utf8(&mut [0; 4]).as_bytes());
        }
        None => {
            // The second half without the first: written like any other character.
            text.invalid = true;
            let [high, low] = unit.to_be_bytes();
            out.extend_from_slice(&[
                0xe0 | high >> 4,
                0x80 | (high & 0x0f) << 2 | low >> 6,
                0x80 | low & 0x3f,
            ]);
        }
    }
    Ok(rest)
}

/// The value of the four hex digits at the start.
fn code_unit(digits: &[u8]) -> Option<u16> {
    let high = form::escape(digits)?;
    let low = form::escape(&digits[2..])?;
    Some(u16::from_be_bytes([high, low]))
}

fn push_decimal(out: &mut Vec<u8>, mut number: usize) {
    let mut digits = [0; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// Two equal keys have the same hash. That others do too only needs to be rare.
fn hash(key: &[u8]) -> u64 {
    const FACTOR: u64 = 0x9e37_79b9_7f4a_7c15;
    let mix = |hash: u64, word: u64| {
        let mixed = (hash ^ word).wrapping_mul(FACTOR);
        mixed ^ mixed >> 32
    };
    let (words, tail) = key.as_chunks::<8>();
    let mut hash = mix(0, key.len() as u64);
    for word in words {
        hash = mix(hash, u64::from_le_bytes(*word));
    }
    let mut last = [0; 8];
    last[..tail.len()].copy_from_slice(tail);
    mix(hash, u64::from_le_bytes(last))
}
