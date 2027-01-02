// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Splits a rule file into directives. Nothing is copied: every argument is a slice of the
//! file, a backslash and newline inside quotes included.

use memchr::{memchr, memchr_iter, memchr2};

use super::error::{Syntax, show, syntax};
use super::rules::Mode;

/// A lexed directive, including file names that the reader must expand.
pub(crate) enum Item<'a> {
    Include(&'a [u8]),
    Directive(Directive<'a>),
}

/// A directive for the builder, with its arguments stripped of their surrounding quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Directive<'a> {
    Rule {
        targets: &'a [u8],
        operator: &'a [u8],
        actions: Option<&'a [u8]>,
    },
    Action(&'a [u8]),
    DefaultAction(&'a [u8]),
    Marker(&'a [u8]),
    ComponentSignature(&'a [u8]),
    /// The map file and the code page.
    UnicodeMapFile(&'a [u8], &'a [u8]),
    RuleEngine(Mode),
    /// Everything up to the end of the line: ids and ranges, each with or without quotes.
    RemoveById(&'a [u8]),
    RemoveByTag(&'a [u8]),
    RemoveByMsg(&'a [u8]),
    /// The first text says which rules: ids, a tag or a message.
    UpdateTargetById(&'a [u8], &'a [u8]),
    UpdateTargetByTag(&'a [u8], &'a [u8]),
    UpdateTargetByMsg(&'a [u8], &'a [u8]),
    /// A directive that we do not know, by name.
    Other(&'a [u8]),
    /// A directive inside a comment that goes on after a backslash.
    InComment(&'a [u8]),
}

/// Reads one file. `rest` is what is still to be read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Lexer<'a> {
    pub rest: &'a [u8],
}

/// Removes blanks and backslash-newline pairs from the start.
pub(crate) fn skip_blanks(mut text: &[u8]) -> &[u8] {
    loop {
        text = match text {
            [b' ' | b'\t', rest @ ..]
            | [b'\\', b'\n', rest @ ..]
            | [b'\\', b'\r', b'\n', rest @ ..] => rest,
            _ => return text,
        }
    }
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

pub(crate) fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Position of the first `quote` that has an even number of backslashes before it.
pub(crate) fn find_quote(quote: u8, text: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = memchr(quote, &text[from..]) {
        let at = from + at;
        let backslashes = text[from..at]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if backslashes % 2 == 0 {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

const NO_CLOSING_QUOTE: &str = "no closing quote";

/// The line, without its newline, ends in a backslash.
fn goes_on(line: &[u8]) -> bool {
    line.strip_suffix(b"\r").unwrap_or(line).ends_with(b"\\")
}

fn is_directive(name: &[u8]) -> bool {
    let sec = name.get(..3);
    sec.is_some_and(|sec| sec.eq_ignore_ascii_case(b"sec")) || name.eq_ignore_ascii_case(b"include")
}

impl<'a> Lexer<'a> {
    /// The next directive and its text from the start on, or `None` at the end of the file.
    pub fn next(&mut self) -> Result<Option<(&'a [u8], Item<'a>)>, Syntax<'a>> {
        loop {
            while let [byte, rest @ ..] = self.rest
                && is_blank(*byte)
            {
                self.rest = rest;
            }
            match self.rest {
                [] => return Ok(None),
                [b'#', ..] => {
                    if let Some(found) = self.comment() {
                        return Ok(Some((
                            found,
                            Item::Directive(Directive::InComment(word(found))),
                        )));
                    }
                }
                // Between two lines, for instance `\` on a line of its own.
                [b'\\', ..] if skip_blanks(self.rest).len() < self.rest.len() => {
                    self.rest = skip_blanks(self.rest);
                }
                start => return Ok(Some((start, self.directive()?))),
            }
        }
    }

    /// Reads a comment. A backslash at the end of the line makes the next line a comment
    /// too; returns that line when it looks like a directive.
    fn comment(&mut self) -> Option<&'a [u8]> {
        let mut found = None;
        loop {
            let end = memchr(b'\n', self.rest).unwrap_or(self.rest.len());
            let line = &self.rest[..end];
            self.rest = self.rest.get(end + 1..).unwrap_or_default();
            if !goes_on(line) {
                return found;
            }
            let blanks = self.rest.iter().take_while(|&&b| b == b' ' || b == b'\t');
            let next = &self.rest[blanks.count()..];
            let name = word(next);
            if found.is_none() && is_directive(name) {
                found = Some(next);
            }
        }
    }

    fn directive(&mut self) -> Result<Item<'a>, Syntax<'a>> {
        let start = self.rest;
        let name = word(start);
        self.rest = &start[name.len()..];
        let is = |other: &str| name.eq_ignore_ascii_case(other.as_bytes());
        let complete = matches!(self.rest, [] | [b' ' | b'\t' | b'\r' | b'\n' | b'\\', ..]);
        if name.is_empty() || !complete {
            return syntax(start, "a directive was expected here");
        }

        let item = if is("SecRule") {
            let targets = self.targets()?;
            let operator = self.argument("an operator")?;
            Item::Directive(Directive::Rule {
                targets,
                operator,
                actions: self.rule_actions()?,
            })
        } else if is("SecAction") {
            Item::Directive(Directive::Action(self.argument("a list of actions")?))
        } else if is("SecDefaultAction") {
            Item::Directive(Directive::DefaultAction(
                self.argument("a list of actions")?,
            ))
        } else if is("SecMarker") {
            Item::Directive(Directive::Marker(self.one_line("a name")?))
        } else if is("SecComponentSignature") {
            Item::Directive(Directive::ComponentSignature(self.argument("a signature")?))
        } else if is("SecUnicodeMapFile") {
            let file = self.one_line("a file name")?;
            Item::Directive(Directive::UnicodeMapFile(
                file,
                self.one_line("a code page")?,
            ))
        } else if is("SecRuleEngine") {
            Item::Directive(self.mode()?)
        } else if is("Include") {
            Item::Include(self.one_line("a file name")?)
        } else if is("SecRuleRemoveById") {
            Item::Directive(Directive::RemoveById(self.line()?))
        } else if is("SecRuleRemoveByTag") {
            Item::Directive(Directive::RemoveByTag(self.one_line("a tag")?))
        } else if is("SecRuleRemoveByMsg") {
            Item::Directive(Directive::RemoveByMsg(self.one_line("a message")?))
        } else if is("SecRuleUpdateTargetById") {
            Item::Directive(Directive::UpdateTargetById(
                self.one_line("a rule id")?,
                self.targets()?,
            ))
        } else if is("SecRuleUpdateTargetByTag") {
            Item::Directive(Directive::UpdateTargetByTag(
                self.one_line("a tag")?,
                self.targets()?,
            ))
        } else if is("SecRuleUpdateTargetByMsg") {
            Item::Directive(Directive::UpdateTargetByMsg(
                self.one_line("a message")?,
                self.targets()?,
            ))
        } else if is_directive(name) {
            self.line()?;
            Item::Directive(Directive::Other(name))
        } else {
            return syntax(start, format!("unknown directive {}", show(name)));
        };

        match skip_blanks(self.rest) {
            [] => self.rest = &[],
            [b'\n', rest @ ..] | [b'\r', b'\n', rest @ ..] => self.rest = rest,
            rest => return syntax(rest, "unexpected text after the directive"),
        }
        Ok(item)
    }

    /// `On`, `Off` or `DetectionOnly`. As in 3.0.19 without quotes, and a comment can follow.
    fn mode(&mut self) -> Result<Directive<'a>, Syntax<'a>> {
        let start = skip_blanks(self.rest);
        let line = self.line()?;
        let name = word(line);
        let after = skip_blanks(&line[name.len()..]);
        match (Mode::from_name(name), after) {
            (Some(mode), [] | [b'\r'] | [b'#', ..]) => Ok(Directive::RuleEngine(mode)),
            _ => syntax(
                start,
                "SecRuleEngine needs On, Off or DetectionOnly, without quotes",
            ),
        }
    }

    /// `"quoted"`, or everything up to the next blank.
    fn argument(&mut self, what: &str) -> Result<&'a [u8], Syntax<'a>> {
        let start = skip_blanks(self.rest);
        if let [b'"', inner @ ..] = start {
            return self.quoted(start, inner);
        }
        let end = start.iter().position(|&b| is_blank(b));
        self.bare(start, end.unwrap_or(start.len()), what)
    }

    /// An argument that cannot go on on the next line, where another directive can be.
    fn one_line(&mut self, what: &str) -> Result<&'a [u8], Syntax<'a>> {
        let start = skip_blanks(self.rest);
        let argument = self.argument(what)?;
        if memchr(b'\n', argument).is_some() {
            return syntax(start, NO_CLOSING_QUOTE);
        }
        Ok(argument)
    }

    fn quoted(&mut self, start: &'a [u8], inner: &'a [u8]) -> Result<&'a [u8], Syntax<'a>> {
        let Some(end) = find_quote(b'"', inner) else {
            return syntax(start, NO_CLOSING_QUOTE);
        };
        self.rest = &inner[end + 1..];
        if !matches!(
            self.rest,
            [] | [b' ' | b'\t' | b'\r' | b'\n' | b'\\' | b'"', ..]
        ) {
            return syntax(self.rest, "unexpected text after a closing quote");
        }
        Ok(&inner[..end])
    }

    fn bare(
        &mut self,
        start: &'a [u8],
        mut end: usize,
        what: &str,
    ) -> Result<&'a [u8], Syntax<'a>> {
        // The backslash that ends the line is not part of the argument.
        if start[..end].ends_with(b"\\") && matches!(start[end..], [b'\n', ..] | [b'\r', b'\n', ..])
        {
            end -= 1;
        }
        let argument = &start[..end];
        if argument.is_empty() {
            return syntax(start, format!("{what} was expected here"));
        }
        if let Some(at) = memchr(b'"', argument) {
            return syntax(&start[at..], "a quote in the middle of an argument");
        }
        self.rest = &start[end..];
        Ok(argument)
    }

    /// Without quotes around the list no selector can have blanks, not even in quotes or
    /// slashes. `XML:/* "@rx a/b"` would be ambiguous.
    fn targets(&mut self) -> Result<&'a [u8], Syntax<'a>> {
        let start = skip_blanks(self.rest);
        let list = self.argument("a list of variables")?;
        let mut ends = memchr_iter(b'\n', list);
        if ends.any(|end| !goes_on(&list[..end])) {
            return syntax(start, NO_CLOSING_QUOTE);
        }
        Ok(list)
    }

    /// The actions of a `SecRule`. They can start on the next line without a backslash.
    fn rule_actions(&mut self) -> Result<Option<&'a [u8]>, Syntax<'a>> {
        let mut next = skip_blanks(self.rest);
        let same_line = !matches!(next, [] | [b'\r' | b'\n', ..]);
        if !same_line {
            while let [byte, rest @ ..] = next
                && is_blank(*byte)
            {
                next = rest;
            }
            if next.first() != Some(&b'"') {
                return Ok(None);
            }
            self.rest = next;
        }
        self.argument("a list of actions").map(Some)
    }

    /// Everything up to the end of the line, which a backslash there joins with the next
    /// one. It never takes another directive along.
    fn line(&mut self) -> Result<&'a [u8], Syntax<'a>> {
        const SWALLOWED: &str = "a directive after a backslash at the end of a line";
        let start = skip_blanks(self.rest);
        let skipped = &self.rest[..self.rest.len() - start.len()];
        if memchr(b'\n', skipped).is_some() && is_directive(word(start)) {
            return syntax(start, SWALLOWED);
        }

        let mut end = start.len();
        let mut from = 0;
        let mut quote = None;
        while let Some(at) = memchr2(b'\n', b'"', &start[from..]) {
            let at = from + at;
            if start[at] == b'"' {
                quote = match quote {
                    None => Some(at),
                    // A quote with a backslash before it does not close.
                    Some(open) if find_quote(b'"', &start[from..=at]).is_none() => Some(open),
                    Some(_) => None,
                };
            } else if goes_on(&start[..at]) {
                let next = skip_blanks(&start[at + 1..]);
                if is_directive(word(next)) {
                    return syntax(next, SWALLOWED);
                }
            } else {
                end = at;
                break;
            }
            from = at + 1;
        }
        if let Some(open) = quote {
            return syntax(&start[open..], NO_CLOSING_QUOTE);
        }
        self.rest = &start[end..];
        Ok(&start[..end])
    }
}

fn word(text: &[u8]) -> &[u8] {
    let end = text.iter().position(|&b| !is_word(b)).unwrap_or(text.len());
    &text[..end]
}
