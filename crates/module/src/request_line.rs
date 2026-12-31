// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The first line of a request, as the client sent it.

/// The parts of a request line. They come from the line and not from nginx's own fields:
/// `error_page` changes the method, and the target of a proxy request loses its host there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestLine<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub protocol: &'a [u8],
}

impl<'a> RequestLine<'a> {
    /// Any bytes will do. A target with spaces, which nginx refuses, stays whole.
    pub fn new(line: &'a [u8]) -> Self {
        let line = line.trim_ascii();
        let (method, rest) = split(line, line.iter().position(|&b| b == b' '));
        let (target, protocol) = match rest.iter().rposition(|&b| b == b' ') {
            Some(at) if rest[at..].starts_with(b" HTTP/") => split(rest, Some(at)),
            // An HTTP/0.9 request has no protocol.
            _ => (rest, &b"HTTP/0.9"[..]),
        };
        Self {
            method,
            target,
            protocol,
        }
    }
}

/// What is before and after a space, without more spaces between them.
fn split(line: &[u8], space: Option<usize>) -> (&[u8], &[u8]) {
    let (before, after) = line.split_at(space.unwrap_or(line.len()));
    (before.trim_ascii_end(), after.trim_ascii_start())
}
