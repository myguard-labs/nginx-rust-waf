// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `t:normalizePath` and `t:normalizePathWin`.

use super::scan::find_pair;
use memchr::{memchr, memchr2, memrchr};

/// An empty segment or one that starts with a dot. No other can go.
fn dirty(a: u8, b: u8) -> bool {
    (a == b'/') & ((b == b'/') | (b == b'.'))
}

pub fn normalize(input: &[u8], out: &mut Vec<u8>) -> bool {
    if input.first() != Some(&b'.') && find_pair(input, dirty).is_none() {
        return false;
    }
    rebuild(input, out, |b| b == b'/', |rest| memchr(b'/', rest))
}

pub fn normalize_win(input: &[u8], out: &mut Vec<u8>) -> bool {
    if input.first() != Some(&b'.') && find_pair(input, |a, b| (a == b'\\') | dirty(a, b)).is_none()
    {
        return false;
    }
    let separator = |b| b == b'/' || b == b'\\';
    rebuild(input, out, separator, |rest| memchr2(b'/', b'\\', rest))
}

/// Drops empty and `.` segments and resolves `..`, which cannot climb above the root. In a
/// relative path a `..` with nothing before it stays.
#[inline(always)]
fn rebuild(
    input: &[u8],
    out: &mut Vec<u8>,
    separator: impl Fn(u8) -> bool + Copy,
    next: impl Fn(&[u8]) -> Option<usize> + Copy,
) -> bool {
    out.clear();
    out.reserve(input.len());
    let absolute = input.first().is_some_and(|&b| separator(b));
    if absolute {
        out.push(b'/');
    }
    let root = out.len();
    // The end of the `..` segments that stay; nothing before it can be removed.
    let mut fixed = root;
    let mut start = 0;
    while start < input.len() {
        let rest = &input[start..];
        // A search costs more to start than a short segment takes.
        let near = &rest[..rest.len().min(16)];
        let end = near.iter().position(|&b| separator(b));
        let end = end
            .or_else(|| next(rest))
            .map_or(input.len(), |n| start + n);
        let segment = &input[start..end];
        start = end + 1;
        if segment.is_empty() || segment == b"." {
            continue;
        }
        let up = segment == b"..";
        if up && out.len() > fixed {
            let parent = memrchr(b'/', &out[fixed..]).map_or(fixed, |at| fixed + at);
            out.truncate(parent);
            continue;
        }
        if up && absolute {
            continue;
        }
        if out.len() > root {
            out.push(b'/');
        }
        out.extend_from_slice(segment);
        if up {
            fixed = out.len();
        }
    }
    if out.len() > root && input.last().is_some_and(|&b| separator(b)) {
        out.push(b'/');
    }
    out != input
}
