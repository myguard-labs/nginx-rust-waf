// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! White space, comments, NUL bytes and case.

use super::scan::{
    Block, Piece, after, find_class, find_pair, find_two, hits, remove, replace, rewrite,
};
use memchr::memchr;

/// White space in the C locale.
fn is_space(b: u8) -> bool {
    (b == b' ') | is_control_space(b)
}

fn is_control_space(b: u8) -> bool {
    b.wrapping_sub(b'\t') < 5
}

pub fn lowercase(input: &[u8], out: &mut Vec<u8>) -> bool {
    let Some(first) = find_class(input, |b| b.is_ascii_uppercase()) else {
        return false;
    };
    let (same, rest) = input.split_at(first);
    out.clear();
    out.reserve(input.len());
    out.extend_from_slice(same);
    out.extend(rest.iter().map(u8::to_ascii_lowercase));
    true
}

pub fn remove_nulls(input: &[u8], out: &mut Vec<u8>) -> bool {
    let Some(first) = memchr(0, input) else {
        return false;
    };
    remove(input, out, first, |b| b == 0);
    true
}

/// Also removes 0xA0 and 0xC2, the bytes of a no-break space.
pub fn remove_whitespace(input: &[u8], out: &mut Vec<u8>) -> bool {
    let hit = |b| is_space(b) | (b == 0xa0) | (b == 0xc2);
    let Some(first) = find_class(input, hit) else {
        return false;
    };
    remove(input, out, first, hit);
    true
}

pub fn compress_whitespace(input: &[u8], out: &mut Vec<u8>) -> bool {
    // A single space is what is left of any white space. The first of two spaces stays.
    let hit = |block: &Block, space| {
        let spaces = hits(block, |b| b == b' ');
        hits(block, is_control_space) | (after(spaces, space) & spaces)
    };
    let change = |a, b| is_control_space(a) | ((a == b' ') & (b == b' '));
    let Some(first) = find_pair(input, change) else {
        return false;
    };
    rewrite(
        input,
        out,
        first,
        hit,
        |b| b,
        |out, len, space, b| {
            let is_space = is_space(b);
            out[len] = if is_space { b' ' } else { b };
            (len + usize::from(!(is_space & space)), is_space)
        },
    );
    true
}

/// What `t:cmdLine` does with a byte.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shell {
    Copy,
    Drop,
    Space,
    /// Drops the space before it.
    Join,
}

const SHELL: [Shell; 256] = {
    let mut table = [Shell::Copy; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = match i as u8 {
            b'"' | b'\'' | b'\\' | b'^' => Shell::Drop,
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => Shell::Space,
            b'/' | b'(' => Shell::Join,
            _ => Shell::Copy,
        };
        i += 1;
    }
    table
};

pub fn cmd_line(input: &[u8], out: &mut Vec<u8>) -> bool {
    let special = |b| {
        (b == b'"')
            | (b == b'\'')
            | (b == b'\\')
            | (b == b'^')
            | (b == b',')
            | (b == b';')
            | (b == b'\t')
            | (b == b'\r')
            | (b == b'\n')
    };
    // Bytes in front of which a space goes, or is not repeated.
    let join = |b| (b == b' ') | (b == b'/') | (b == b'(');
    let first = find_pair(input, |a, b| {
        special(a) | a.is_ascii_uppercase() | ((a == b' ') & join(b))
    });
    let Some(first) = first else {
        return false;
    };
    rewrite(
        input,
        out,
        first,
        |block, space| {
            let spaces = after(hits(block, |b| b == b' '), space);
            hits(block, special) | (spaces & hits(block, join))
        },
        |b| b.to_ascii_lowercase(),
        |out, len, space, b| {
            let kind = SHELL[b as usize];
            let len = len - usize::from(space & (kind == Shell::Join));
            let is_space = kind == Shell::Space;
            out[len] = if is_space {
                b' '
            } else {
                b.to_ascii_lowercase()
            };
            (
                len + usize::from((kind != Shell::Drop) & !(space & is_space)),
                is_space | (space & (kind == Shell::Drop)),
            )
        },
    );
    true
}

pub fn remove_comments_char(input: &[u8], out: &mut Vec<u8>) -> bool {
    let mark = |a, b| {
        (a == b'#')
            | ((a == b'/') & (b == b'*'))
            | ((a == b'*') & (b == b'/'))
            | ((a == b'-') & (b == b'-'))
    };
    let Some(first) = find_pair(input, mark) else {
        return false;
    };
    let hit = |b| (b == b'#') | (b == b'/') | (b == b'*') | (b == b'<') | (b == b'-');
    let far = |rest: &[u8]| find_class(rest, hit);
    // `<!--` starts two bytes before the mark in it.
    replace(input, out, first.saturating_sub(2), hit, far, comment_mark)
}

#[inline(always)]
fn comment_mark(s: &[u8]) -> Option<Piece> {
    let len = match s {
        [b'#', ..] => 1,
        [b'/', b'*', ..] | [b'*', b'/', ..] => 2,
        [b'<', b'!', b'-', b'-', ..] => 4,
        [b'-', b'-', b'>', ..] => 3,
        [b'-', b'-', ..] => 2,
        _ => return None,
    };
    Some(Piece { byte: None, len })
}

/// Each `/* ... */`, also one that does not end, becomes a space.
pub fn replace_comments(input: &[u8], out: &mut Vec<u8>) -> bool {
    let Some(first) = find_pair(input, |a, b| (a == b'/') & (b == b'*')) else {
        return false;
    };
    out.resize(input.len(), 0);
    let buf = out.as_mut_slice();
    buf[..first].copy_from_slice(&input[..first]);
    let mut len = first;
    // Starts with a comment, or is empty.
    let mut rest = &input[first..];
    while let Some(comment) = rest.get(2..) {
        buf[len] = b' ';
        len += 1;
        let Some(end) = find_two(comment, *b"*/") else {
            break;
        };
        let text = &comment[end + 2..];
        let same = find_two(text, *b"/*").unwrap_or(text.len());
        for (to, &b) in buf[len..].iter_mut().zip(&text[..same.min(4)]) {
            *to = b;
        }
        if same > 4 {
            buf[len + 4..len + same].copy_from_slice(&text[4..same]);
        }
        len += same;
        rest = &text[same..];
    }
    out.truncate(len);
    true
}
