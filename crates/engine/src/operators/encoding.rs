// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The operators that match a value with bytes it should not have.

use memchr::memchr;

use super::{CompileError, refuse};
use crate::operators::compare::is_space;

/// `@validateByteRange`: the bytes a value can have.
#[derive(Debug)]
pub struct ByteRange {
    allowed: [bool; 256],
}

impl ByteRange {
    /// Reads "9,10,32-126".
    pub fn parse(argument: &[u8]) -> Result<Self, CompileError> {
        let mut allowed = [false; 256];
        for item in argument.split(|&b| b == b',') {
            let (first, last) = match memchr(b'-', item) {
                Some(dash) => (byte(&item[..dash])?, byte(&item[dash + 1..])?),
                None => {
                    let only = byte(item)?;
                    (only, only)
                }
            };
            if first > last {
                return refuse(format!("byte range {first}-{last} is empty"));
            }
            allowed[usize::from(first)..=usize::from(last)].fill(true);
        }
        Ok(Self { allowed })
    }

    /// Whether the value has a byte outside the range.
    pub fn has_other(&self, value: &[u8]) -> bool {
        value.iter().any(|&b| !self.allowed[usize::from(b)])
    }
}

/// A number from 0 to 255. As in 3.0.19 white space can come first, and what follows
/// the digits is ignored.
fn byte(text: &[u8]) -> Result<u8, CompileError> {
    let bad = || CompileError::Refused(format!("\"{}\" is not a byte", text.escape_ascii()));
    let start = text.iter().position(|&b| !is_space(b)).ok_or_else(bad)?;
    let text = &text[start..];
    let text = text.strip_prefix(b"+").unwrap_or(text);
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&text[..digits])
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(bad)
}

/// `@validateUrlEncoding`: whether a "%" does not start two hex digits.
pub fn bad_url_encoding(value: &[u8]) -> bool {
    let mut rest = value;
    while let Some(at) = memchr(b'%', rest) {
        match &rest[at + 1..] {
            [high, low, after @ ..] if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
                rest = after;
            }
            _ => return true,
        }
    }
    false
}

/// `@validateUtf8Encoding`: whether the value is not UTF-8. 3.0.19 accepts the
/// numbers that a first byte F4 can give above U+10FFFF, and so does this.
pub fn bad_utf8(value: &[u8]) -> bool {
    let mut rest = value;
    while let Err(error) = std::str::from_utf8(rest) {
        match &rest[error.valid_up_to()..] {
            [0xf4, 0x90..=0xbf, 0x80..=0xbf, 0x80..=0xbf, after @ ..] => rest = after,
            _ => return true,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_ranges_are_read_as_in_3_0_19() {
        for bad in [
            "",
            "a",
            "256",
            "-5",
            "5-",
            "5-4",
            "1,,2",
            "1,",
            "0-256",
            "99999999999",
        ] {
            assert!(ByteRange::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let range = ByteRange::parse(b" 9x, 32-+126").expect("range");
        assert!(!range.has_other(b"\t ~"));
        for other in [b"\x08", b"\x0a", b"\x1f", b"\x7f", b"\xff"] {
            assert!(range.has_other(other), "{other:?}");
        }
        assert!(!range.has_other(b""));
    }

    #[test]
    fn numbers_above_unicode_are_accepted_after_f4_only() {
        assert!(!bad_utf8(
            b"a\xf4\x8f\xbf\xbf\xf4\x90\x80\x80\xf4\xbf\xbf\xbfb"
        ));
        assert!(bad_utf8(b"\xf4\x90\x80"));
        assert!(bad_utf8(b"\xf4\x90\x80\x80\xff"));
        assert!(bad_utf8(b"\xf5\x80\x80\x80"));
        assert!(bad_utf8(b"\xed\xa0\x80"));
    }
}
