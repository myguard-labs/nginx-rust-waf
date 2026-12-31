// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The Content-Disposition of a part: its name and its file names.

use std::borrow::Cow;

use memchr::memchr2;

use super::{Flags, Malformed};
use crate::body::{Flag, form};

/// Borrowed from the header where the text there is the value.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Disposition<'h> {
    /// Can be empty, also when there was no name.
    pub name: Cow<'h, [u8]>,
    pub filename: Option<Cow<'h, [u8]>>,
    /// `filename*`, decoded.
    pub filename_star: Option<Cow<'h, [u8]>>,
    /// A blank is around the `=` of one of them. Simple backends do not find that
    /// parameter, so the part must be refused.
    pub blank: Option<Malformed>,
}

impl Disposition<'_> {
    pub fn into_owned(self) -> Disposition<'static> {
        let own = |text: Cow<'_, [u8]>| Cow::Owned(text.into_owned());
        Disposition {
            name: own(self.name),
            filename: self.filename.map(own),
            filename_star: self.filename_star.map(own),
            blank: self.blank,
        }
    }
}

const SEMICOLON: Malformed =
    "Invalid Content-Disposition header: expected ';' after parameter value.";
const DUPLICATE_FILENAME: Malformed =
    "Invalid Content-Disposition header: duplicate filename or filename* parameter.";

/// Refuses all that is not understood.
pub fn parse<'h>(header: &'h [u8], flags: &mut Flags) -> Result<Disposition<'h>, Malformed> {
    let mut found = Disposition::default();
    let Some(rest) = header.strip_prefix(b"form-data") else {
        return Err("Invalid Content-Disposition header: disposition type is not form-data.");
    };
    let mut rest = match skip_blanks(rest) {
        [] => return Ok(found),
        [b';', rest @ ..] => rest,
        _ => return Err("Invalid Content-Disposition header: expected ';' after form-data."),
    };
    let mut has_name = false;
    let (mut blank_at_filename, mut blank_at_name) = (false, false);
    while !rest.is_empty() {
        let (key, blank, text) = key(rest)?;
        match key {
            b"name" => blank_at_name |= blank,
            b"filename" | b"filename*" => blank_at_filename |= blank,
            _ => {}
        }
        let (value, quote, after) = match (key, text[0]) {
            (b"filename*", _) => {
                let (value, after) = extended(text, flags)?;
                (value, None, after)
            }
            (_, quote @ (b'"' | b'\'')) => {
                let (value, after) = quoted(text, key == b"name", flags)?;
                (value, Some(quote), after)
            }
            _ => {
                let end = text.iter().position(|&b| !is_token(b));
                let (value, after) = text.split_at(end.unwrap_or(text.len()));
                if matches!(key, b"name" | b"filename") && !value.iter().all(|&b| is_plain(b)) {
                    flags.set(Flag::InvalidQuoting);
                }
                (Cow::Borrowed(value), None, after)
            }
        };
        match key {
            b"name" => {
                // Some backends decode such a word and see another name.
                if quote.is_some() && has_encoded_word(&value) {
                    flags.set(Flag::InvalidQuoting);
                }
                if has_name {
                    flags.set(Flag::DuplicatePartHeader);
                    return Err("Invalid Content-Disposition header: duplicate name parameter.");
                }
                has_name = true;
                found.name = value;
            }
            b"filename" | b"filename*" => {
                let to = match key {
                    b"filename" => &mut found.filename,
                    _ => &mut found.filename_star,
                };
                if to.replace(value).is_some() {
                    flags.set(Flag::DuplicatePartHeader);
                    return Err(DUPLICATE_FILENAME);
                }
            }
            _ => return Err("Invalid Content-Disposition header: unknown parameter."),
        }
        if key != b"filename*" && !after.is_empty() && ends_badly(key, quote, after) {
            flags.set(Flag::InvalidQuoting);
        }
        rest = match skip_blanks(after) {
            [] => &[],
            [b';', rest @ ..] => rest,
            next => {
                let value = &text[..text.len() - next.len()];
                if value.last().is_some_and(|&b| is_quote(b)) || is_quote(next[0]) {
                    flags.set(Flag::InvalidQuoting);
                }
                return Err(SEMICOLON);
            }
        };
    }

    let filename = found.filename.as_deref().unwrap_or_default();
    if let Some(star) = found.filename_star.as_deref() {
        // Not allowed in form data. A backend that does not know it sees a field
        // when there is no filename, and another name when there is one.
        if star.is_empty() || filename.is_empty() || has_control(star) {
            flags.set(Flag::InvalidPart);
        }
        if found.filename.is_some() && star != filename {
            flags.set(Flag::FilenameMismatch);
        }
    }
    if has_control(filename) {
        flags.set(Flag::InvalidPart);
    }
    if blank_at_filename {
        found.blank = Some("Invalid Content-Disposition header (filename).");
    } else if blank_at_name {
        found.blank = Some("Invalid Content-Disposition header (name).");
    }
    Ok(found)
}

fn skip_blanks(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|b| !matches!(b, b' ' | b'\t'));
    &text[start.unwrap_or(text.len())..]
}

/// The next parameter name, whether a blank is around its `=`, and the text of the
/// value, which is not empty.
fn key(text: &[u8]) -> Result<(&[u8], bool, &[u8]), Malformed> {
    let text = skip_blanks(text);
    if text.is_empty() {
        return Err("Invalid Content-Disposition header: missing parameter after ';'.");
    }
    let Some(end) = text.iter().position(|b| matches!(b, b'=' | b' ' | b'\t')) else {
        return Err("Invalid Content-Disposition header: parameter has no value.");
    };
    let (key, after) = text.split_at(end);
    let value = match skip_blanks(after) {
        [] => return Err("Invalid Content-Disposition header: missing '=' after parameter name."),
        [b'=', value @ ..] => value,
        _ => return Err("Invalid Content-Disposition header: expected '=' after parameter name."),
    };
    let start = skip_blanks(value);
    if start.is_empty() {
        return Err("Invalid Content-Disposition header: parameter value is empty.");
    }
    let blank = after[0] != b'=' || start.len() != value.len();
    Ok((key, blank, start))
}

/// A value in quotes, and what comes after it. Single quotes are not a quote for
/// every backend, so they set a flag, and so does each backslash in a name.
fn quoted<'h>(
    text: &'h [u8],
    is_name: bool,
    flags: &mut Flags,
) -> Result<(Cow<'h, [u8]>, &'h [u8]), Malformed> {
    let quote = text[0];
    let text = &text[1..];
    if quote == b'\'' {
        flags.set(Flag::InvalidQuoting);
    }
    let mut unterminated = |message| {
        flags.set(Flag::InvalidQuoting);
        Err(message)
    };
    if text.is_empty() {
        return unterminated(
            "Invalid Content-Disposition header: end of header after opening quote.",
        );
    }
    let mut value = Cow::Borrowed(&[][..]);
    // What is before `from` is in `value`.
    let (mut from, mut at) = (0, 0);
    let mut backslash = false;
    let end = loop {
        match memchr2(quote, b'\\', &text[at..]) {
            None => {
                return unterminated(
                    "Invalid Content-Disposition header: closing quote not found.",
                );
            }
            Some(next) => at += next,
        }
        if text[at] == quote {
            break at;
        }
        backslash = true;
        match text.get(at + 1) {
            None => {
                return unterminated(
                    "Invalid Content-Disposition header: backslash at end of quoted value.",
                );
            }
            Some(&next) if next == quote || next == b'\\' => {
                value.to_mut().extend_from_slice(&text[from..at]);
                from = at + 1;
                at += 2;
            }
            // It stays: old browsers send a path.
            Some(_) => at += 1,
        }
    };
    if from == 0 {
        value = Cow::Borrowed(&text[..end]);
    } else {
        value.to_mut().extend_from_slice(&text[from..end]);
    }
    if backslash && is_name {
        flags.set(Flag::InvalidQuoting);
    }
    Ok((value, &text[end + 1..]))
}

/// The value of `filename*`: charset ' language ' text, with `%XX` in the text.
fn extended<'h>(text: &'h [u8], flags: &mut Flags) -> Result<(Cow<'h, [u8]>, &'h [u8]), Malformed> {
    let special = |set: &[u8], b: u8| b.is_ascii_alphanumeric() || set.contains(&b);
    let end = text.iter().position(|&b| !special(b"!#$%&+-^_`{}~", b));
    let (charset, after) = text.split_at(end.unwrap_or(text.len()));
    let after = match after {
        [b'\'', after @ ..] if !charset.is_empty() => after,
        _ => {
            if after.first() == Some(&b'"') {
                flags.set(Flag::InvalidQuoting);
            }
            return Err(
                "Invalid Content-Disposition header: filename*: missing or invalid charset.",
            );
        }
    };
    let end = after.iter().position(|&b| !special(b"-", b));
    let after = match after.split_at(end.unwrap_or(after.len())).1 {
        [b'\'', after @ ..] => after,
        _ => {
            flags.set(Flag::InvalidQuoting);
            return Err(
                "Invalid Content-Disposition header: filename*: invalid language or closing quote not found.",
            );
        }
    };

    let mut value = Cow::Borrowed(&[][..]);
    let (mut from, mut at) = (0, 0);
    while let Some(&byte) = after.get(at) {
        match byte {
            b';' => break,
            b'%' => {
                let Some(byte) = form::escape(&after[at + 1..]) else {
                    return Err(
                        "Invalid Content-Disposition header: filename*: invalid percent-encoding.",
                    );
                };
                let value = value.to_mut();
                value.extend_from_slice(&after[from..at]);
                value.push(byte);
                at += 3;
                from = at;
            }
            _ if special(b"!#$&+-.^_`~", byte) => at += 1,
            _ => {
                if is_quote(byte) {
                    flags.set(Flag::InvalidQuoting);
                }
                return Err("Invalid Content-Disposition header: filename*: invalid character.");
            }
        }
    }
    if from == 0 {
        value = Cow::Borrowed(&after[..at]);
    } else {
        value.to_mut().extend_from_slice(&after[from..at]);
    }

    // The value is not converted. Backends read 0x80 to 0x9f of iso-8859-1 as
    // different characters, and us-ascii has none from 0x80.
    let refused = if charset.eq_ignore_ascii_case(b"utf-8") {
        None
    } else if charset.eq_ignore_ascii_case(b"iso-8859-1") {
        Some(0x80..=0x9f)
    } else if charset.eq_ignore_ascii_case(b"us-ascii") {
        Some(0x80..=0xff)
    } else {
        flags.set(Flag::InvalidPart);
        None
    };
    if refused.is_some_and(|refused| value.iter().any(|b| refused.contains(b))) {
        flags.set(Flag::InvalidPart);
    }
    Ok((value, &after[at..]))
}

/// Whether backends can disagree on where a name or filename ends, from what comes
/// after its value.
fn ends_badly(key: &[u8], quote: Option<u8>, after: &[u8]) -> bool {
    let next = match skip_blanks(after) {
        [b';', next @ ..] => skip_blanks(next),
        next => next,
    };
    next.is_empty()
        || (key == b"name" && quote.is_none() && matches!(after[0], b' ' | b'\t'))
        || (key == b"filename" && !after.starts_with(b"; "))
}

fn is_quote(byte: u8) -> bool {
    matches!(byte, b'"' | b'\'')
}

/// What can be in a value without quotes.
fn is_token(byte: u8) -> bool {
    byte.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&byte)
}

/// The token characters that all backends keep in a value.
fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&+-.^_`|~".contains(&byte)
}

fn has_control(text: &[u8]) -> bool {
    text.iter().any(u8::is_ascii_control)
}

/// RFC 2047: `=?charset?B?text?=`, or Q for B. Charset and text can be empty.
fn has_encoded_word(text: &[u8]) -> bool {
    let Some(last_end) = text.windows(2).rposition(|w| w == b"?=") else {
        return false;
    };
    let mut at = 0;
    while let Some(start) = text[at..].windows(2).position(|w| w == b"=?") {
        let charset = at + start + 2;
        let Some(len) = text[charset..].iter().position(|&b| b == b'?') else {
            return false;
        };
        let mark = charset + len;
        if matches!(text[mark + 1..], [b'B' | b'b' | b'Q' | b'q', b'?', ..]) && last_end >= mark + 3
        {
            return true;
        }
        // The text between has no `?`, so no other word starts there.
        at = mark - 1;
    }
    false
}
