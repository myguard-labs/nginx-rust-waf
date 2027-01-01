// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Macros: `%{...}` in a text is replaced by the value of a variable. TX is read from
//! the store itself, everything else from the caller.

use std::ops::Range;

use super::Tx;
use crate::seclang::{Id, Part, RuleSet, Text, Var};

/// What the store needs from its caller.
pub trait Variables {
    /// The first value of a variable other than TX, `None` when it has none. `key` is
    /// in lower case and compares without case. Without a key it is the first value
    /// of the whole variable.
    fn first(&self, var: Var, key: Option<&[u8]>) -> Option<&[u8]>;

    /// Bytes that the caller keeps for the whole request, at places that it gave to
    /// [`Tx::capture`]. Empty when it keeps none.
    fn kept(&self, _place: Range<usize>) -> &[u8] {
        b""
    }
}

/// Keep the common case on the stack. Larger texts can be read again after charging.
pub(crate) const INLINE_PARTS: usize = 4;

pub(crate) enum Resolved<'a> {
    Inline {
        values: [&'a [u8]; INLINE_PARTS],
        len: usize,
    },
    Deferred(&'a [Part]),
}

/// Resolves one text against the current transaction state and charges its work.
pub(crate) trait MeteredVariables: Variables {
    fn resolve<'a>(
        &'a self,
        tx: &'a Tx,
        rules: &'a RuleSet,
        text: Id<Text>,
        copies: bool,
    ) -> Option<Resolved<'a>>;
}

impl<'a> Resolved<'a> {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => *len,
            Self::Deferred(parts) => parts.len(),
        }
    }

    pub(super) fn pieces(
        self,
        tx: &'a Tx,
        rules: &'a RuleSet,
        vars: &'a dyn Variables,
    ) -> impl Iterator<Item = &'a [u8]> {
        let (values, len, parts) = match self {
            Self::Inline { values, len } => (values, len, &[][..]),
            Self::Deferred(parts) => ([&[][..]; INLINE_PARTS], 0, parts),
        };
        values
            .into_iter()
            .take(len)
            .chain(parts.iter().map(move |&part| tx.part(rules, part, vars)))
    }
}

impl Tx {
    /// The text with its macros replaced. A variable that is missing gives nothing.
    /// A text of one piece is returned where it is; else it is built in `buffer`. A
    /// built text is cut at the limit of the store, which [`Tx::limit_hit`] tells.
    pub fn expand<'a>(
        &'a self,
        rules: &'a RuleSet,
        text: Id<Text>,
        vars: &'a dyn Variables,
        buffer: &'a mut Vec<u8>,
    ) -> &'a [u8] {
        self.expand_parts(rules, rules.texts.get(text), vars, buffer)
    }

    fn expand_parts<'a>(
        &'a self,
        rules: &'a RuleSet,
        parts: &[Part],
        vars: &'a dyn Variables,
        buffer: &'a mut Vec<u8>,
    ) -> &'a [u8] {
        match parts {
            [] => b"",
            &[part] => self.part(rules, part, vars),
            _ => {
                let pieces = parts.iter().map(|&part| self.part(rules, part, vars));
                self.copy_pieces(pieces, buffer);
                buffer
            }
        }
    }

    pub(crate) fn render<'a>(
        &'a self,
        rules: &'a RuleSet,
        resolved: Resolved<'a>,
        vars: &'a dyn Variables,
        buffer: &'a mut Vec<u8>,
    ) -> &'a [u8] {
        match resolved {
            Resolved::Deferred(parts) => self.expand_parts(rules, parts, vars, buffer),
            Resolved::Inline { values, len } => match values[..len] {
                [] => b"",
                [value] => value,
                _ => {
                    self.copy_pieces(values.into_iter().take(len), buffer);
                    buffer
                }
            },
        }
    }

    pub(super) fn copy_pieces<'a>(
        &self,
        pieces: impl Iterator<Item = &'a [u8]>,
        buffer: &mut Vec<u8>,
    ) -> bool {
        buffer.clear();
        let mut cut = false;
        for piece in pieces {
            let room = self.limit.saturating_sub(buffer.len());
            cut |= piece.len() > room;
            buffer.extend_from_slice(&piece[..piece.len().min(room)]);
        }
        if cut {
            self.over.set(true);
        }
        !cut
    }

    pub(crate) fn part<'a>(
        &'a self,
        rules: &'a RuleSet,
        part: Part,
        vars: &'a dyn Variables,
    ) -> &'a [u8] {
        match part {
            Part::Literal(text) => rules.strings.get(text),
            Part::Macro { var, key } => {
                let part_key = key;
                let key = key.map(|key| rules.keys.get(key));
                let value = match (var, key) {
                    (Var::Tx, Some(name)) => part_key
                        .and_then(|key| self.find_key(key, name))
                        .and_then(|at| self.read(&self.entries[at], vars)),
                    (Var::Tx, None) => self.iter(vars).next().map(|(_, value)| value),
                    _ => vars.first(var, key),
                };
                value.unwrap_or_default()
            }
        }
    }
}
