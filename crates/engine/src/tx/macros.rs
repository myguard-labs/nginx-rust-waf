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
        match rules.texts.get(text) {
            [] => b"",
            &[part] => self.part(rules, part, vars),
            _ => {
                self.expand_into(rules, text, vars, buffer);
                buffer
            }
        }
    }

    /// Like [`Tx::expand`], always into `buffer`, which is emptied first. False when
    /// the text was cut.
    pub(super) fn expand_into(
        &self,
        rules: &RuleSet,
        text: Id<Text>,
        vars: &dyn Variables,
        buffer: &mut Vec<u8>,
    ) -> bool {
        buffer.clear();
        let mut cut = false;
        for &part in rules.texts.get(text) {
            let piece = self.part(rules, part, vars);
            let room = self.limit.saturating_sub(buffer.len());
            cut |= piece.len() > room;
            buffer.extend_from_slice(&piece[..piece.len().min(room)]);
        }
        if cut {
            self.over.set(true);
        }
        !cut
    }

    pub(super) fn part<'a>(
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
