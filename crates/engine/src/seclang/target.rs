// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Splits a list of variables: `ARGS|!ARGS:foo|&TX:'bar'|REQUEST_HEADERS:/^x-/`, and the
//! `%{...}` macros in other texts.

use std::borrow::Cow;

use memchr::{memchr, memchr_iter, memmem, memrchr, memrchr_iter};

use super::error::{Syntax, show, syntax};
use super::lexer::{is_word, skip_blanks};
use super::support::{Name, Var};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawSelector<'a> {
    None,
    Key(&'a [u8]),
    /// Without the slashes.
    Regex(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sign {
    Include,
    /// `!`
    Exclude,
    /// `&`
    Count,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawTarget<'a> {
    pub name: &'a [u8],
    /// `None` when the name is unknown.
    pub var: Option<Var>,
    pub sign: Sign,
    pub selector: RawSelector<'a>,
}

pub(crate) struct Targets<'a> {
    rest: &'a [u8],
    done: bool,
    /// No regular expression ends in the text before the last `searched` bytes, so that a list
    /// with many slashes is searched once and not again for every name.
    searched: Option<usize>,
}

impl<'a> Targets<'a> {
    pub fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            done: false,
            searched: None,
        }
    }

    fn read(&mut self) -> Result<RawTarget<'a>, Syntax<'a>> {
        let start = skip_blanks(self.rest);
        let (sign, start) = match start {
            [b'!', rest @ ..] => (Sign::Exclude, rest),
            [b'&', rest @ ..] => (Sign::Count, rest),
            _ => (Sign::Include, start),
        };
        let (name, rest) = name(start)?;
        let var = Var::from_name(name);

        let (selector, rest) = match rest {
            [b':' | b'.', text @ ..] => {
                if var.is_some_and(|var| !var.has_keys()) {
                    return syntax(rest, format!("{} has no keys", show(name)));
                }
                self.selector(text, var == Some(Var::Xml))?
            }
            _ => (RawSelector::None, rest),
        };

        match skip_blanks(rest) {
            [] => self.done = true,
            [b'|' | b',', rest @ ..] => self.rest = rest,
            rest => {
                return syntax(rest, format!("unexpected text after {}", show(name)));
            }
        }
        Ok(RawTarget {
            name,
            var,
            sign,
            selector,
        })
    }

    /// The selector at the start of `text`, and the text after it.
    ///
    /// A regular expression ends at the last slash that has a comma or the end of the item
    /// after it: `/a/b/` is `a/b`. A selector that starts with a slash but does not end like
    /// that is a plain key.
    fn selector(
        &mut self,
        text: &'a [u8],
        xpath: bool,
    ) -> Result<(RawSelector<'a>, &'a [u8]), Syntax<'a>> {
        if let [b'\'', inner @ ..] = text {
            return quoted_selector(text, inner, xpath);
        }
        if text.first() == Some(&b'/') && !xpath && self.searched.is_none_or(|n| text.len() <= n) {
            let item = &text[..item_len(text, b'|')];
            self.searched = Some(text.len() - item.len());
            let is_end = |&at: &usize| matches!(item.get(at + 1), None | Some(b','));
            let end = memrchr_iter(b'/', item).find(is_end);
            // `//` is a key: there is no empty expression.
            if let Some(end) = end.filter(|&end| end > 1) {
                return Ok((RawSelector::Regex(&text[1..end]), &text[end + 1..]));
            }
        }
        let end = item_len(text, b',');
        if end == 0 {
            return syntax(text, "empty selector");
        }
        Ok((RawSelector::Key(&text[..end]), &text[end..]))
    }
}

/// The selector in single quotes at the start of `text`; `inner` is what follows the quote.
fn quoted_selector<'a>(
    text: &'a [u8],
    inner: &'a [u8],
    xpath: bool,
) -> Result<(RawSelector<'a>, &'a [u8]), Syntax<'a>> {
    let Some(end) = memchr(b'\'', inner) else {
        return syntax(text, "no closing quote for the selector");
    };
    let (key, rest) = (&inner[..end], &inner[end + 1..]);
    let selector = match key {
        [] | [b'/', b'/'] if !xpath => return syntax(text, "empty selector"),
        [b'/', regex @ .., b'/'] if !xpath => RawSelector::Regex(regex),
        [b'/', ..] if !xpath => return syntax(text, "no closing slash for the selector"),
        _ if key.contains(&b'|') => {
            return syntax(text, "a selector that is not a regular expression has a |");
        }
        _ => RawSelector::Key(key),
    };
    if key.iter().any(|&b| is_blank(b)) {
        return syntax(text, "a selector cannot have a blank");
    }
    Ok((selector, rest))
}

/// The name at the start of `text`, and the text after it.
fn name(text: &[u8]) -> Result<(&[u8], &[u8]), Syntax<'_>> {
    let len = text.iter().position(|&b| !is_word(b)).unwrap_or(text.len());
    if len == 0 {
        return syntax(text, "a variable was expected here");
    }
    Ok(text.split_at(len))
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Length of the text up to a `|`, a blank or the byte `or`.
fn item_len(text: &[u8], or: u8) -> usize {
    let is_end = |&b: &u8| b == b'|' || b == or || is_blank(b);
    let len = text.iter().position(is_end).unwrap_or(text.len());
    match &text[len..] {
        // The backslash belongs to the end of the line.
        [b'\n', ..] | [b'\r', b'\n', ..] if text[..len].ends_with(b"\\") => len - 1,
        _ => len,
    }
}

/// The one variable that a `ctl` removes. As in libmodsecurity all of the text after the
/// colon is the key, so slashes and quotes have no meaning here. `None` when the text after
/// the name can never fit a key; it must not turn into the whole collection.
pub(crate) fn ctl_target(text: &[u8]) -> Result<Option<RawTarget<'_>>, Syntax<'_>> {
    if matches!(text, [b'!' | b'&', ..]) {
        return syntax(text, "the variable to remove has a sign before it");
    }
    let (name, rest) = name(text)?;
    let is_end = |&b: &u8| matches!(b, b'|' | b',' | b'\\') || is_blank(b);
    if let Some(at) = rest.iter().position(is_end) {
        return syntax(&rest[at..], "only one variable can be removed at a time");
    }
    let var = Var::from_name(name);
    let selector = match rest {
        [] => RawSelector::None,
        [b':', key @ ..] if !key.is_empty() && var.is_none_or(Var::has_keys) => {
            RawSelector::Key(key)
        }
        _ => return Ok(None),
    };
    Ok(Some(RawTarget {
        name,
        var,
        sign: Sign::Include,
        selector,
    }))
}

impl<'a> Iterator for Targets<'a> {
    type Item = Result<RawTarget<'a>, Syntax<'a>>;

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

/// A piece of a text with macros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Piece<'a> {
    Literal(&'a [u8]),
    Macro {
        /// All of it, for messages.
        text: &'a [u8],
        var: Option<Var>,
        key: Option<&'a [u8]>,
    },
}

/// Splits a text at its macros. What does not look like a macro is literal text, such as
/// `%{2}` in a regular expression.
pub(crate) struct Pieces<'a> {
    rest: &'a [u8],
    /// Number of bytes after the last closing brace. There is no macro in them.
    tail: usize,
    /// A selector `/.../` that starts with this many bytes left, or more, has no end.
    no_regex: usize,
    next: Option<Piece<'a>>,
}

impl<'a> Pieces<'a> {
    pub fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            tail: text.len() - memrchr(b'}', text).unwrap_or(0),
            no_regex: usize::MAX,
            next: None,
        }
    }
}

/// The `}` behind a selector `/.../`, which libmodsecurity reads as a regular
/// expression. It can hold `}` and `/`, but no blank, `|` or quote. `no_regex` is that of
/// `Pieces`: without it, every macro would search the rest of the text again.
fn regex_selector(key: &[u8], no_regex: &mut usize) -> Option<usize> {
    let is_end = |b: &u8| b" |\t\"\r\n".contains(b);
    // The expression is not empty: `//` is a name.
    let [b'/', first, rest @ ..] = key else {
        return None;
    };
    if is_end(first) || rest.len() >= *no_regex {
        return None;
    }
    for (at, byte) in rest.iter().enumerate() {
        if is_end(byte) {
            *no_regex = rest.len() - at;
            return None;
        }
        if rest[at..].starts_with(b"/}") {
            return Some(at + 3);
        }
    }
    *no_regex = 0;
    None
}

/// What is left after a macro. libmodsecurity drops a `%` that comes right after one
/// and starts no macro itself.
fn after_macro(rest: &[u8]) -> &[u8] {
    match rest {
        [b'%', next @ ..] if next.first() != Some(&b'{') => next,
        _ => rest,
    }
}

/// The macro after `%{`, and its length without the closing brace.
fn read_macro<'a>(
    text: &'a [u8],
    inner: &'a [u8],
    no_regex: &mut usize,
) -> Option<(Piece<'a>, usize)> {
    let len = inner.iter().position(|&b| !is_word(b))?;
    let (name, rest) = inner.split_at(len);
    if !name.first()?.is_ascii_alphabetic() {
        return None;
    }
    let (var, key, end) = match rest {
        [b'}', ..] => (Var::from_name(name), None, len),
        // No variable: the macro is not supported.
        [b'.' | b':', key @ ..] if let Some(end) = regex_selector(key, no_regex) => {
            (None, None, len + 1 + end)
        }
        [b'.' | b':', key @ ..] => {
            let key = &key[..memchr(b'}', key)?];
            (Var::from_name(name), Some(key), len + 1 + key.len())
        }
        _ => return None,
    };
    let piece = Piece::Macro {
        text: &text[..end + 3],
        var,
        key,
    };
    Some((piece, end))
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(piece) = self.next.take() {
            return Some(piece);
        }
        'rest: loop {
            let text = self.rest;
            if text.is_empty() {
                return None;
            }
            let search = &text[..text.len().saturating_sub(self.tail)];
            for at in memmem::find_iter(search, b"%{") {
                let before = |byte| text[..at].iter().rev().take_while(|&&b| b == byte).count();
                // `\%{` is text, and so is `%%{`: the two `%` are a pair.
                if before(b'\\') % 2 == 1 || before(b'%') % 2 == 1 {
                    continue;
                }
                // `%{}` stands for nothing.
                if text.get(at + 2) == Some(&b'}') {
                    self.rest = after_macro(&text[at + 3..]);
                    if at == 0 {
                        continue 'rest;
                    }
                    return Some(Piece::Literal(&text[..at]));
                }
                if let Some((piece, len)) =
                    read_macro(&text[at..], &text[at + 2..], &mut self.no_regex)
                {
                    self.rest = after_macro(&text[at + len + 3..]);
                    if at == 0 {
                        return Some(piece);
                    }
                    self.next = Some(piece);
                    return Some(Piece::Literal(&text[..at]));
                }
            }
            self.rest = &[];
            return Some(Piece::Literal(text));
        }
    }
}

/// The text of `pieces` when there is no macro in it, in one piece.
pub(crate) fn literal_text(text: &[u8]) -> Option<Cow<'_, [u8]>> {
    let mut all = Cow::Borrowed(&b""[..]);
    for piece in Pieces::new(text) {
        match piece {
            Piece::Literal(part) if all.is_empty() => all = Cow::Borrowed(part),
            Piece::Literal(part) => all.to_mut().extend_from_slice(part),
            Piece::Macro { .. } => return None,
        }
    }
    Some(all)
}

/// Number of lines that end in `text`.
pub(crate) fn count_lines(text: &[u8]) -> u32 {
    u32::try_from(memchr_iter(b'\n', text).count()).unwrap_or(u32::MAX)
}
