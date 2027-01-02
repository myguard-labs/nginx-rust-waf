// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The boundary in the Content-Type of a multipart body.

use super::{Flags, Malformed, TYPE, is_space};
use crate::body::{Flag, starts_with_ignore_case};

const KEY: &[u8] = b"boundary";
/// The longest Content-Type that is read.
const LONGEST: usize = 1024;

/// The boundary, without the quotes and without the "--" that a line starts with.
pub fn find<'h>(header: &'h [u8], flags: &mut Flags) -> Result<&'h [u8], Malformed> {
    // Blanks around it are not part of a header value (RFC 9110).
    let text = |b: &u8| !matches!(b, b' ' | b'\t');
    let start = header.iter().position(text).unwrap_or(header.len());
    let end = header.iter().rposition(text).map_or(start, |at| at + 1);
    let header = &header[start..end];
    if header.is_empty() {
        return Err("Content-Type header not available.");
    }
    if header.len() > LONGEST {
        return Err("Invalid boundary in C-T (length).");
    }
    if !starts_with_ignore_case(header, TYPE) {
        return Err("Invalid MIME type.");
    }
    let keys = keys(header);
    if keys > 1 {
        return Err("Multiple boundary parameters in C-T.");
    }
    let Some(key) = header.windows(KEY.len()).position(|w| w == KEY) else {
        // Allowed by the RFC, but backends disagree on it.
        return Err(if keys > 0 {
            "Invalid boundary in C-T (case sensitivity)."
        } else {
            "Boundary not found in C-T."
        });
    };

    // One semicolon and white space can be before the parameter, nothing else.
    let mut before = header[TYPE.len()..key].iter().filter(|b| !is_space(**b));
    match (before.next(), before.next()) {
        (None, _) => flags.set(Flag::MissingSemicolon),
        (Some(b';'), None) => {}
        _ => return Err("Invalid boundary in C-T (malformed)."),
    }
    let after = &header[key + KEY.len()..];
    let Some(equals) = after.iter().position(|&b| b == b'=') else {
        return Err("Invalid boundary in C-T (malformed).");
    };
    // As in 3.0.19 white space there is flagged, also when other text follows it.
    if after[..equals].first().is_some_and(|&b| is_space(b)) {
        flags.set(Flag::BoundaryWhitespace);
    }
    if !after[..equals].iter().all(|&b| is_space(b)) {
        return Err("Invalid boundary in C-T (parameter name).");
    }
    let value = &after[equals + 1..];
    if value.first().is_some_and(|&b| is_space(b)) {
        flags.set(Flag::BoundaryWhitespace);
    }

    let quoted = value.len() >= 2 && value.starts_with(b"\"") && value.ends_with(b"\"");
    let mut boundary = value;
    if quoted {
        boundary = &value[1..value.len() - 1];
        flags.set(Flag::BoundaryQuoted);
    } else if value.starts_with(b"\"") || value.ends_with(b"\"") {
        return Err("Invalid boundary in C-T (quote).");
    }
    // A second `boundary` before an `=` in the value was already counted
    // in the whole header above.
    // Some clients add a charset after it.
    if !allowed(boundary) {
        let end = boundary.iter().position(|&b| b == b';');
        boundary = &boundary[..end.unwrap_or(boundary.len())];
    }
    if !allowed(boundary) {
        return Err("Invalid boundary in C-T (characters).");
    }
    // Without quotes a backend may end the value at one of the other characters.
    let plain = |b: &u8| b.is_ascii_alphanumeric() || b"+_-.".contains(b);
    if !quoted && !boundary.iter().all(plain) {
        flags.set(Flag::InvalidQuoting);
    }
    if boundary.is_empty() {
        return Err("Invalid boundary in C-T (empty).");
    }
    Ok(boundary)
}

/// How often "boundary", in any case, has a `=` somewhere after it.
fn keys(text: &[u8]) -> usize {
    let Some(last) = text.iter().rposition(|&b| b == b'=') else {
        return 0;
    };
    text[..last]
        .windows(KEY.len())
        .filter(|w| w.eq_ignore_ascii_case(KEY))
        .count()
}

/// The characters of RFC 2046. A space can be anywhere but at the end.
fn allowed(boundary: &[u8]) -> bool {
    let bchar = |b: &u8| b.is_ascii_alphanumeric() || b" '()+_,-./:=?".contains(b);
    boundary.iter().all(bchar) && !boundary.ends_with(b" ")
}
