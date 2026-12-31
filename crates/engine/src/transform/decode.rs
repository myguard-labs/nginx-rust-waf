// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Escapes: `%HH`, `%uHHHH`, and the backslash forms of JavaScript, CSS and C.

use super::UnicodeMap;
use super::scan::{Piece, replace};
use memchr::{memchr, memchr2};

/// 0xff for a byte that is not a hex digit.
const HEX: [u8; 256] = {
    let mut table = [0xff; 256];
    let mut i = 0;
    while i < 10 {
        table[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 6 {
        table[b'a' as usize + i] = 10 + i as u8;
        table[b'A' as usize + i] = 10 + i as u8;
        i += 1;
    }
    table
};

fn hex2(digits: &[u8]) -> Option<u8> {
    let &[a, b, ..] = digits else { return None };
    let (a, b) = (HEX[a as usize], HEX[b as usize]);
    // Only 0xff has a high bit.
    (a | b < 0x80).then_some(a << 4 | b)
}

fn hex4(digits: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([hex2(digits)?, hex2(digits.get(2..)?)?]))
}

/// The low byte. Full-width ASCII, U+FF01 to U+FF5E, becomes plain ASCII.
fn narrow(code: u16) -> u8 {
    match code {
        0xff01..=0xff5e => code as u8 + 0x20,
        _ => code as u8,
    }
}

fn piece(byte: u8, len: usize) -> Option<Piece> {
    Some(Piece {
        byte: Some(byte),
        len,
    })
}

pub fn url_uni(input: &[u8], out: &mut Vec<u8>, map: Option<&UnicodeMap>) -> bool {
    replace(
        input,
        out,
        0,
        |b| (b == b'%') | (b == b'+'),
        |rest| memchr2(b'%', b'+', rest),
        |s| {
            if s[0] == b'+' {
                return piece(b' ', 1);
            }
            if let Some(byte) = hex2(&s[1..]) {
                return piece(byte, 3);
            }
            match s.get(1)? {
                b'u' | b'U' => {
                    let code = hex4(&s[2..])?;
                    let mapped = map.and_then(|map| map.get(code));
                    piece(mapped.unwrap_or_else(|| narrow(code)), 6)
                }
                _ => None,
            }
        },
    )
}

#[inline(always)]
fn replace_backslash(
    input: &[u8],
    out: &mut Vec<u8>,
    piece: impl Fn(&[u8]) -> Option<Piece>,
) -> bool {
    replace(
        input,
        out,
        0,
        |b| b == b'\\',
        |rest| memchr(b'\\', rest),
        piece,
    )
}

/// The byte for a letter after a backslash; any other byte is itself.
fn control(byte: u8) -> u8 {
    match byte {
        b'a' => 0x07,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        _ => byte,
    }
}

/// One to three octal digits, and how many.
fn octal(s: &[u8]) -> (u16, usize) {
    let digits = s.iter().take(3).take_while(|b| matches!(b, b'0'..=b'7'));
    digits.fold((0, 0), |(value, n), b| {
        (value * 8 + u16::from(b - b'0'), n + 1)
    })
}

pub fn js(input: &[u8], out: &mut Vec<u8>) -> bool {
    replace_backslash(input, out, |s| {
        // A lone backslash at the end stays.
        let next = *s.get(1)?;
        match next {
            b'u' if let Some(code) = hex4(&s[2..]) => piece(narrow(code), 6),
            b'x' if let Some(byte) = hex2(&s[2..]) => piece(byte, 4),
            b'0'..=b'7' => match octal(&s[1..]) {
                // Too large for a byte: the third digit is not part of it.
                (value, 3) if value > 0xff => piece((value / 8) as u8, 3),
                (value, n) => piece(value as u8, 1 + n),
            },
            _ => piece(control(next), 2),
        }
    })
}

pub fn escape_seq(input: &[u8], out: &mut Vec<u8>) -> bool {
    replace_backslash(input, out, |s| {
        // A lone backslash at the end stays.
        let next = *s.get(1)?;
        match next {
            b'x' | b'X' if let Some(byte) = hex2(&s[2..]) => piece(byte, 4),
            b'0'..=b'7' => {
                let (value, n) = octal(&s[1..]);
                piece(value as u8, 1 + n)
            }
            _ => piece(control(next), 2),
        }
    })
}

pub fn css(input: &[u8], out: &mut Vec<u8>) -> bool {
    replace_backslash(input, out, |s| {
        let digits = s[1..]
            .iter()
            .take(6)
            .take_while(|&&b| HEX[b as usize] < 16)
            .count();
        if digits == 0 {
            // A backslash at the end, or one before a newline, disappears with it.
            return match s.get(1) {
                None => Some(Piece { byte: None, len: 1 }),
                Some(b'\r' | b'\n' | 0x0c) => Some(Piece {
                    byte: None,
                    len: 1 + newline(&s[1..]),
                }),
                Some(&byte) => piece(byte, 2),
            };
        }
        let code = s[1..=digits]
            .iter()
            .fold(0u32, |code, &b| code << 4 | u32::from(HEX[b as usize]));
        let byte = u16::try_from(code).map_or(code as u8, narrow);
        // One white space character ends the escape and belongs to it.
        piece(byte, 1 + digits + newline(&s[1 + digits..]))
    })
}

/// The length of the white space at the start, at most one character. CR LF is one.
fn newline(s: &[u8]) -> usize {
    match s {
        [b'\r', b'\n', ..] => 2,
        [b' ' | b'\t'..=b'\r', ..] => 1,
        _ => 0,
    }
}
