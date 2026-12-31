// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The parts of a request target.

use std::ops::Range;

use memchr::{memchr, memrchr2};

/// Where the parts are in the target.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Parts {
    /// Without the fragment and, for `http://host/path`, without what is before the path.
    pub origin: Range<usize>,
    /// The end of the path: the first `?`, or the end of `origin`.
    pub path_end: usize,
    /// The path that `http://host` stands for. The target does not have it.
    pub implied: Option<&'static [u8]>,
}

pub(super) fn split(target: &[u8], method: &[u8]) -> Parts {
    let end = memchr(b'#', target).unwrap_or(target.len());
    let target = &target[..end];
    let (start, authority) = prefix(target);
    let path_end = memchr(b'?', &target[start..]).map_or(end, |at| start + at);
    let implied = (authority && path_end == start).then_some(match method {
        b"OPTIONS" => &b"*"[..],
        _ => b"/",
    });
    Parts {
        origin: start..end,
        path_end,
        implied,
    }
}

/// The length of `scheme://authority`, or of `scheme:` before a `/`, a `?` or the end, and
/// whether there is an authority. 0 for all other targets, `host:443` too.
fn prefix(target: &[u8]) -> (usize, bool) {
    let is_scheme = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
    let scheme = target.iter().take_while(|b| is_scheme(b)).count();
    if !target.first().is_some_and(u8::is_ascii_alphabetic) {
        return (0, false);
    }
    let start = scheme + 1;
    match target.get(scheme..) {
        Some([b':', b'/', b'/', rest @ ..]) => {
            let end = rest.iter().position(|b| matches!(b, b'/' | b'?'));
            (end.map_or(target.len(), |at| start + 2 + at), true)
        }
        Some([b':'] | [b':', b'/' | b'?', ..]) => (start, false),
        _ => (0, false),
    }
}

/// What comes after the last `/` or `\`. Empty when there is none.
pub(super) fn basename(path: &[u8]) -> Range<usize> {
    let end = path.len();
    memrchr2(b'/', b'\\', path).map_or(end, |at| at + 1)..end
}

/// Appends `raw` with every `%XX` decoded. Other bytes stay, `+` too.
pub(super) fn decode(raw: &[u8], out: &mut Vec<u8>) {
    let mut rest = raw;
    while let Some(at) = memchr(b'%', rest) {
        out.extend_from_slice(&rest[..at]);
        rest = &rest[at..];
        let digit = |at: usize| char::from(*rest.get(at)?).to_digit(16);
        let (byte, used) = match digit(1).zip(digit(2)) {
            Some((high, low)) => ((high << 4 | low) as u8, 3),
            None => (b'%', 1),
        };
        out.push(byte);
        rest = &rest[used..];
    }
    out.extend_from_slice(rest);
}
