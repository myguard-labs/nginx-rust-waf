// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Splits a list of actions: `id:1,phase:2,msg:'text',setvar:'tx.a=1'`.

use memchr::memchr;

use super::error::{Syntax, show, syntax};
use super::lexer::{find_quote, is_word, skip_blanks};

/// One action as written. The value has no quotes around it, but its escapes are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawAction<'a> {
    pub name: &'a [u8],
    pub value: Option<&'a [u8]>,
    /// The list from this action on, for the line in an error.
    pub at: &'a [u8],
}

/// Goes over a list of actions.
pub(crate) struct Actions<'a> {
    rest: &'a [u8],
    done: bool,
}

/// Blanks between actions, newlines included.
fn skip_space(mut text: &[u8]) -> &[u8] {
    loop {
        text = skip_blanks(text);
        match text {
            [b'\r' | b'\n', rest @ ..] => text = rest,
            _ => return text,
        }
    }
}

impl<'a> Actions<'a> {
    pub fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            done: false,
        }
    }

    fn read(&mut self) -> Result<RawAction<'a>, Syntax<'a>> {
        let at = skip_space(self.rest);
        let len = at.iter().position(|&b| !is_word(b)).unwrap_or(at.len());
        let (name, rest) = at.split_at(len);
        if name.is_empty() {
            return syntax(at, "an action was expected here");
        }

        let (value, rest) = match rest {
            [b':', b'\'', inner @ ..] => {
                let Some(end) = find_quote(b'\'', inner) else {
                    return syntax(rest, format!("no closing quote for {}", show(name)));
                };
                (Some(&inner[..end]), &inner[end + 1..])
            }
            [b':', inner @ ..] => {
                let end = memchr(b',', inner).unwrap_or(inner.len());
                (Some(trim_end(&inner[..end])), &inner[end..])
            }
            _ => (None, rest),
        };

        match skip_space(rest) {
            [] => self.done = true,
            [b',', rest @ ..] => self.rest = rest,
            rest => return syntax(rest, format!("a comma was expected after {}", show(name))),
        }
        Ok(RawAction { name, value, at })
    }
}

impl<'a> Iterator for Actions<'a> {
    type Item = Result<RawAction<'a>, Syntax<'a>>;

    /// Ends after the first error.
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.read();
        self.done |= item.is_err();
        Some(item)
    }
}

/// Removes blanks, newlines and the backslashes before them from the end.
fn trim_end(mut text: &[u8]) -> &[u8] {
    loop {
        text = match text {
            [rest @ .., b'\\', b'\r', b'\n']
            | [rest @ .., b'\\', b'\n']
            | [rest @ .., b' ' | b'\t' | b'\r' | b'\n'] => rest,
            _ => return text,
        }
    }
}
