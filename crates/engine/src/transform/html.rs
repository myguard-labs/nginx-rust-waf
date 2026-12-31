// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `t:htmlEntityDecode`.

use super::scan::{Piece, replace};
use memchr::memchr;

/// The longest name in `named`.
const LONGEST: usize = 16;

pub fn decode(input: &[u8], out: &mut Vec<u8>) -> bool {
    replace(
        input,
        out,
        0,
        |b| b == b'&',
        |rest| memchr(b'&', rest),
        |s| {
            let (byte, len) = match s.get(1)? {
                b'#' => number(s)?,
                _ => name(&s[1..])?,
            };
            // The semicolon may be missing.
            let len = len + usize::from(s.get(len) == Some(&b';'));
            Some(Piece {
                byte: Some(byte),
                len,
            })
        },
    )
}

/// The low byte of the number in `&#...` or `&#x...`, and the length up to its last digit.
fn number(s: &[u8]) -> Option<(u8, usize)> {
    let (radix, start) = match s.get(2)? {
        b'x' | b'X' => (16, 3),
        _ => (10, 2),
    };
    let mut value = 0i64;
    let mut len = start;
    while let Some(digit) = s.get(len).and_then(|&b| char::from(b).to_digit(radix)) {
        value = value
            .saturating_mul(i64::from(radix))
            .saturating_add(i64::from(digit));
        len += 1;
    }
    (len > start).then_some((value as u8, len))
}

/// The byte for the name at the start of `s`, and the length with the ampersand.
fn name(s: &[u8]) -> Option<(u8, usize)> {
    let mut lower = [0; LONGEST + 1];
    let mut len = 0;
    for (slot, b) in lower.iter_mut().zip(s) {
        if !b.is_ascii_alphanumeric() {
            break;
        }
        *slot = b.to_ascii_lowercase();
        len += 1;
    }
    let lower = &lower[..len];
    // One byte too many was read, so a longer word does not match here.
    if let Some(byte) = named(lower) {
        return Some((byte, 1 + len));
    }
    // HTML knows these without a semicolon too, so they end where the name ends.
    let (byte, len) = match lower {
        [b'g', b't', ..] => (b'>', 2),
        [b'l', b't', ..] => (b'<', 2),
        [b'a', b'm', b'p', ..] => (b'&', 3),
        [b's', b'h', b'y', ..] => (0xad, 3),
        [b'q', b'u', b'o', b't', ..] => (b'"', 4),
        [b'n', b'b', b's', b'p', ..] => (0xa0, 4),
        _ => return None,
    };
    Some((byte, 1 + len))
}

/// The entities of the HTML standard that stand for one ASCII character, a no-break space
/// or a soft hyphen, in lower case.
fn named(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"amp" => b'&',
        b"apos" => b'\'',
        b"ast" | b"midast" => b'*',
        b"bsol" => b'\\',
        b"colon" => b':',
        b"comma" => b',',
        b"commat" => b'@',
        b"diacriticalgrave" | b"grave" => b'`',
        b"dollar" => b'$',
        b"equals" => b'=',
        b"excl" => b'!',
        b"gt" => b'>',
        b"hat" => b'^',
        b"lbrace" | b"lcub" => b'{',
        b"lbrack" | b"lsqb" => b'[',
        b"lowbar" | b"underbar" => b'_',
        b"lpar" => b'(',
        b"lt" => b'<',
        b"nbsp" | b"nonbreakingspace" => 0xa0,
        b"newline" => b'\n',
        b"num" => b'#',
        b"percnt" => b'%',
        b"period" => b'.',
        b"plus" => b'+',
        b"quest" => b'?',
        b"quot" => b'"',
        b"rbrace" | b"rcub" => b'}',
        b"rbrack" | b"rsqb" => b']',
        b"rpar" => b')',
        b"semi" => b';',
        b"shy" => 0xad,
        b"sol" => b'/',
        b"tab" => b'\t',
        b"verbar" | b"vert" | b"verticalline" => b'|',
        _ => return None,
    })
}
