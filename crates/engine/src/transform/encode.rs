// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Transformations that write something else than a part of their input.

use super::scan::{find, find_class};
use sha1::{Digest, Sha1};

const DIGITS: &[u8; 16] = b"0123456789abcdef";

pub fn hex(input: &[u8], out: &mut Vec<u8>) -> bool {
    // Arithmetic instead of a table, so that the compiler can use vectors.
    let digit = |n: u8| n + if n < 10 { b'0' } else { b'a' - 10 };
    out.resize(input.len() * 2, 0);
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (pair, b) in pairs.iter_mut().zip(input) {
        *pair = [digit(b >> 4), digit(b & 15)];
    }
    !input.is_empty()
}

pub fn length(input: &[u8], out: &mut Vec<u8>) -> bool {
    let mut left = input.len();
    out.clear();
    loop {
        out.push(b'0' + (left % 10) as u8);
        left /= 10;
        if left == 0 {
            break;
        }
    }
    out.reverse();
    out != input
}

pub fn sha1(input: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    out.extend_from_slice(&Sha1::digest(input));
    out != input
}

/// Writes each UTF-8 character that is not ASCII as `%uHHHH`, with five or six digits if it
/// needs them. Too long forms and surrogates count as characters.
///
/// Dropped: a NUL that is not the last byte, and a lead byte 0xC0 to 0xF4 without all its
/// continuation bytes. Copied: every other byte that starts no character, and a lead byte
/// 0xF4 of a character above U+10FFFF.
pub fn utf8_to_unicode(input: &[u8], out: &mut Vec<u8>) -> bool {
    let hit = |b: u8| (b == 0) | (b >= 0x80);
    let mut at = 0;
    // Everything before this is in `out`.
    let mut done = 0;
    while let Some(start) = find(input, at, hit, |rest| find_class(rest, hit)) {
        at = start + 1;
        let (follow, bits) = match input[start] {
            0 if at < input.len() => (0, 0),
            lead @ 0xc0..=0xdf => (1, lead & 0x1f),
            lead @ 0xe0..=0xef => (2, lead & 0x0f),
            lead @ 0xf0..=0xf4 => (3, lead & 0x07),
            _ => continue,
        };
        let code = input.get(at..at + follow).and_then(|tail| {
            tail.iter().try_fold(u32::from(bits), |code, b| {
                (b & 0xc0 == 0x80).then_some(code << 6 | u32::from(b & 0x3f))
            })
        });
        if code.is_some_and(|code| code > 0x10ffff) {
            continue;
        }
        if done == 0 {
            out.clear();
            out.reserve(input.len() * 2);
        }
        out.extend_from_slice(&input[done..start]);
        if let Some(code) = code
            && follow > 0
        {
            write_code(code, out);
            at += follow;
        }
        done = at;
    }
    if done == 0 {
        return false;
    }
    out.extend_from_slice(&input[done..]);
    true
}

fn write_code(code: u32, out: &mut Vec<u8>) {
    let digit = |shift: u32| DIGITS[(code >> shift & 15) as usize];
    out.extend_from_slice(b"%u");
    if code > 0xfffff {
        out.push(digit(20));
    }
    if code > 0xffff {
        out.push(digit(16));
    }
    out.extend_from_slice(&[digit(12), digit(8), digit(4), digit(0)]);
}
