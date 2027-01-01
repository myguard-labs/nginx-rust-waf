// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The TX variables of one request: what `setvar` and "capture" write and what rules
//! and macros read. Behaviour follows libmodsecurity 3.0.19: names compare without
//! case, a number is read as `@eq` reads it, and a missing variable is empty.
//!
//! Two things are different. A sum that does not fit in an "int" stops at the largest
//! or smallest "int" (undefined there). And the store has a limit: a write that does
//! not fit is left out, the variable keeps what it had, and [`Tx::limit_hit`] says so.
//! Short values need no room of their own, so a score can still be added to then.

mod macros;

use std::cell::Cell;
use std::hash::{BuildHasher, Hasher};
use std::ops::Range;

use ahash::RandomState;
use hashbrown::HashTable;

pub use macros::Variables;
pub(crate) use macros::{INLINE_PARTS, MeteredVariables, Resolved};

use crate::operators::{Captured, Captures, leading_int};
use crate::seclang::{Assign, Id, Key, Number, RuleSet, Text, TxName};

/// The default limit of [`Tx::new`], in bytes.
pub const DEFAULT_LIMIT: usize = 1 << 20;

/// A value up to this length is kept in its entry. It holds every "int".
const INLINE: usize = 22;

#[derive(Clone, Copy, Debug)]
enum Value {
    Unset,
    Inline {
        len: u8,
        bytes: [u8; INLINE],
    },
    /// At the start of the room of the entry.
    Room {
        len: u32,
    },
    /// In the bytes that the caller keeps, see [`Variables::kept`].
    Kept {
        start: u32,
        end: u32,
    },
}

/// One name. It stays when the variable is unset, and so does its room.
#[derive(Clone, Copy, Debug)]
struct Entry {
    name: (u32, u32),
    room: (u32, u32),
    value: Value,
}

enum ResolvedName<'rules, 'tx> {
    Fixed(Id<Key>, &'rules [u8]),
    Dynamic(Resolved<'tx>),
}

enum Amount<'a> {
    Fixed(i32),
    Dynamic(Resolved<'a>),
}

/// The same operation before and after the assignment's bytes are rendered.
enum Update<Bytes, Number> {
    Unset,
    Set(Bytes),
    Change(Number, fn(i32, i32) -> i32),
}

impl<'a> Update<Resolved<'a>, Amount<'a>> {
    fn resolve(value: Assign, resolve: impl Fn(Id<Text>) -> Option<Resolved<'a>>) -> Option<Self> {
        Some(match value {
            Assign::Unset => Self::Unset,
            Assign::Set(text) => Self::Set(resolve(text)?),
            Assign::Add(number) | Assign::Subtract(number) => {
                let to = match value {
                    Assign::Add(_) => i32::saturating_add,
                    _ => i32::saturating_sub,
                };
                let amount = match number {
                    Number::Fixed(amount) => Amount::Fixed(amount),
                    Number::Dynamic(text) => Amount::Dynamic(resolve(text)?),
                };
                Self::Change(amount, to)
            }
        })
    }

    fn render<'b>(
        self,
        tx: &Tx,
        rules: &RuleSet,
        vars: &dyn Variables,
        buffer: &'b mut Vec<u8>,
    ) -> Option<Update<&'b [u8], i32>> {
        Some(match self {
            Self::Unset => Update::Unset,
            Self::Set(text) => {
                tx.copy_pieces(text.pieces(tx, rules, vars), buffer);
                Update::Set(buffer)
            }
            Self::Change(Amount::Fixed(amount), to) => Update::Change(amount, to),
            Self::Change(Amount::Dynamic(text), to) => {
                Update::Change(tx.amount(rules, text, vars, buffer)?, to)
            }
        })
    }
}

/// The TX variables of one request.
#[derive(Debug)]
pub struct Tx {
    entries: Vec<Entry>,
    /// Numbers of entries, by name without case.
    names: HashTable<u32>,
    hasher: RandomState,
    /// By key number of the rule set: the entry of that name plus one, or 0. It
    /// saves the hashing of the names that are written in the rules.
    keys: Vec<Cell<u32>>,
    /// Names and long values. It only grows.
    bytes: Vec<u8>,
    limit: usize,
    over: Cell<bool>,
    /// For a name and for a value while they are put together.
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Default for Tx {
    fn default() -> Self {
        Self::new(DEFAULT_LIMIT)
    }
}

fn span((start, len): (u32, u32)) -> Range<usize> {
    start as usize..start as usize + len as usize
}

fn hash(hasher: &RandomState, name: &[u8]) -> u64 {
    let mut state = hasher.build_hasher();
    let mut lower = [0; 32];
    for part in name.chunks(lower.len()) {
        let lower = &mut lower[..part.len()];
        lower.copy_from_slice(part);
        lower.make_ascii_lowercase();
        state.write(lower);
    }
    state.finish()
}

/// `number` in decimal, as a value.
fn decimal(number: i32) -> Value {
    let mut bytes = [0; INLINE];
    let mut rest = number.unsigned_abs();
    let mut at = INLINE;
    loop {
        at -= 1;
        bytes[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if number < 0 {
        at -= 1;
        bytes[at] = b'-';
    }
    bytes.copy_within(at.., 0);
    Value::Inline {
        len: (INLINE - at) as u8,
        bytes,
    }
}

impl Tx {
    /// A store that holds at most `limit` bytes of names, long values and an entry for
    /// each name. Not counted are four bytes for every key of the rule set, which no
    /// request can change, and the two buffers in which a name and a value are built,
    /// each at most `limit` bytes of text.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            entries: Vec::new(),
            names: HashTable::new(),
            hasher: RandomState::new(),
            keys: Vec::new(),
            bytes: Vec::new(),
            // Places in `bytes` have 32 bits.
            limit: limit.min(u32::MAX as usize),
            over: Cell::new(false),
            name: Vec::new(),
            value: Vec::new(),
        }
    }

    /// Whether something was left out or cut because of the limit.
    #[must_use]
    pub fn limit_hit(&self) -> bool {
        self.over.get()
    }

    /// The value of the variable `name`, if it is set.
    #[must_use]
    pub fn get<'a>(&'a self, name: &[u8], vars: &'a dyn Variables) -> Option<&'a [u8]> {
        let entry = &self.entries[self.find(name)?];
        self.read(entry, vars)
    }

    /// Names and values of all variables that are set, in the order in which the names
    /// were first stored. A name is as it was written when
    /// the variable was set the first time, or the first time after it was removed.
    pub fn iter<'a>(
        &'a self,
        vars: &'a dyn Variables,
    ) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        self.entries.iter().filter_map(move |entry| {
            let value = self.read(entry, vars)?;
            Some((&self.bytes[span(entry.name)], value))
        })
    }

    /// Stores `value` under `name`.
    pub fn set(&mut self, name: &[u8], value: &[u8]) {
        let fits = value.len() <= INLINE;
        let Some(at) = self.entry(name, if fits { 0 } else { value.len() }) else {
            return;
        };
        if fits {
            let mut bytes = [0; INLINE];
            bytes[..value.len()].copy_from_slice(value);
            self.entries[at].value = Value::Inline {
                len: value.len() as u8,
                bytes,
            };
            return;
        }
        let (mut start, room) = self.entries[at].room;
        if value.len() <= room as usize {
            let start = start as usize;
            self.bytes[start..start + value.len()].copy_from_slice(value);
        } else {
            if !self.has_room(value.len()) {
                return;
            }
            start = self.bytes.len() as u32;
            self.bytes.extend_from_slice(value);
            self.entries[at].room = (start, value.len() as u32);
        }
        self.entries[at].value = Value::Room {
            len: value.len() as u32,
        };
    }

    /// Adds `amount` to the number that `name` holds. A variable that is not set, or
    /// does not start with a number, counts as 0.
    pub fn add(&mut self, name: &[u8], amount: i32, vars: &dyn Variables) {
        self.change(None, name, amount, i32::saturating_add, vars);
    }

    /// Like [`Tx::add`].
    pub fn subtract(&mut self, name: &[u8], amount: i32, vars: &dyn Variables) {
        self.change(None, name, amount, i32::saturating_sub, vars);
    }

    pub fn unset(&mut self, name: &[u8]) {
        if let Some(at) = self.find(name) {
            self.entries[at].value = Value::Unset;
        }
    }

    /// Does one `setvar` of `rules`.
    pub fn set_var(&mut self, rules: &RuleSet, name: TxName, value: Assign, vars: &dyn Variables) {
        self.set_var_with(rules, name, value, vars, None);
    }

    pub(crate) fn set_var_metered(
        &mut self,
        rules: &RuleSet,
        name: TxName,
        value: Assign,
        vars: &dyn MeteredVariables,
    ) {
        self.set_var_with(rules, name, value, vars, Some(vars));
    }

    fn set_var_with(
        &mut self,
        rules: &RuleSet,
        name: TxName,
        value: Assign,
        vars: &dyn Variables,
        meter: Option<&dyn MeteredVariables>,
    ) {
        // Keep the buffers separate from the store that the resolved parts borrow.
        let mut name_buffer = std::mem::take(&mut self.name);
        let mut value_buffer = std::mem::take(&mut self.value);
        let mut apply = || {
            let resolve = |text| match meter {
                Some(meter) => meter.resolve(self, rules, text, true),
                None => Some(Resolved::Deferred(rules.texts.get(text))),
            };
            // Both texts must fit before copying either one and reporting truncation.
            let name = match name {
                TxName::Fixed(key, written) => ResolvedName::Fixed(key, rules.strings.get(written)),
                TxName::Dynamic(text) => ResolvedName::Dynamic(resolve(text)?),
            };
            let update = Update::resolve(value, resolve)?;
            let (name, key): (&[u8], _) = match name {
                ResolvedName::Fixed(key, name) => (name, Some(key)),
                ResolvedName::Dynamic(text) => {
                    self.copy_pieces(text.pieces(self, rules, vars), &mut name_buffer);
                    (&name_buffer, None)
                }
            };
            let update = update.render(self, rules, vars, &mut value_buffer)?;
            if self.keys.len() < rules.keys.len() {
                self.keys.resize(rules.keys.len(), Cell::new(0));
            }
            let known = key.and_then(|key| self.find_key(key, name));
            match update {
                Update::Unset => self.unset(name),
                Update::Set(value) => self.set(name, value),
                Update::Change(amount, to) => self.change(known, name, amount, to, vars),
            }
            Some(())
        };
        apply();
        self.name = name_buffer;
        self.value = value_buffer;
    }

    /// Stores what an operator captured as TX.0, TX.1 and so on. A capture that was
    /// not set leaves the variable as it was. `value` is the value of the operator
    /// call. When the caller keeps that value for the rest of the request, `kept` is
    /// where it starts in [`Variables::kept`] and long captures are not copied.
    pub fn capture(&mut self, captures: &Captures, value: &[u8], kept: Option<usize>) {
        let mut digits = [0; 20];
        for number in 0..captures.len() {
            let Some(part) = captures.part(number) else {
                continue;
            };
            let name = decimal_name(number, &mut digits);
            let text = match part {
                Captured::Text(text) => text,
                Captured::Value(range) => {
                    let place = kept
                        .filter(|_| range.len() > INLINE)
                        .and_then(|kept| {
                            kept.checked_add(range.start)
                                .zip(kept.checked_add(range.end))
                        })
                        .and_then(|(start, end)| {
                            Some((u32::try_from(start).ok()?, u32::try_from(end).ok()?))
                        });
                    if let Some((start, end)) = place {
                        if let Some(at) = self.entry(name, 0) {
                            self.entries[at].value = Value::Kept { start, end };
                        }
                        continue;
                    }
                    value.get(range).unwrap_or_default()
                }
            };
            self.set(name, text);
        }
    }

    /// `None` when the text was cut at the limit: what is left can be another number.
    fn amount(
        &self,
        rules: &RuleSet,
        resolved: Resolved<'_>,
        vars: &dyn Variables,
        buffer: &mut Vec<u8>,
    ) -> Option<i32> {
        let single = resolved.len() == 1;
        let mut pieces = resolved.pieces(self, rules, vars);
        if single {
            return Some(leading_int(pieces.next().unwrap_or_default()));
        }
        let whole = self.copy_pieces(pieces, buffer);
        whole.then(|| leading_int(buffer))
    }

    /// `known` is the entry of `name` when the caller has found it.
    fn change(
        &mut self,
        known: Option<usize>,
        name: &[u8],
        amount: i32,
        to: fn(i32, i32) -> i32,
        vars: &dyn Variables,
    ) {
        let Some(at) = known.or_else(|| self.entry(name, 0)) else {
            return;
        };
        self.rename_unset(at, name);
        let number = self.read(&self.entries[at], vars).map_or(0, leading_int);
        self.entries[at].value = decimal(to(number, amount));
    }

    fn read<'a>(&'a self, entry: &'a Entry, vars: &'a dyn Variables) -> Option<&'a [u8]> {
        Some(match &entry.value {
            Value::Unset => return None,
            Value::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Value::Room { len } => &self.bytes[span((entry.room.0, *len))],
            Value::Kept { start, end } => vars.kept(*start as usize..*end as usize),
        })
    }

    fn find(&self, name: &[u8]) -> Option<usize> {
        self.names
            .find(hash(&self.hasher, name), |&at| {
                self.bytes[span(self.entries[at as usize].name)].eq_ignore_ascii_case(name)
            })
            .map(|&at| at as usize)
    }

    /// Like [`Tx::find`] for a name with a key number. The name of the entry is
    /// compared, so a number of another rule set only costs time.
    fn find_key(&self, key: Id<Key>, name: &[u8]) -> Option<usize> {
        let slot = self.keys.get(key.index());
        if let Some(at) = slot.and_then(|slot| (slot.get() as usize).checked_sub(1))
            && self
                .entries
                .get(at)
                .is_some_and(|entry| self.bytes[span(entry.name)].eq_ignore_ascii_case(name))
        {
            return Some(at);
        }
        let at = self.find(name)?;
        if let Some(slot) = slot {
            slot.set(at as u32 + 1);
        }
        Some(at)
    }

    /// Whether `more` bytes fit. Notes it when they do not.
    fn has_room(&mut self, more: usize) -> bool {
        let used = self.bytes.len() + self.entries.len() * size_of::<Entry>();
        let fits = more <= self.limit.saturating_sub(used);
        if !fits {
            self.over.set(true);
        }
        fits
    }

    /// A variable that is set again after it was removed takes the new spelling.
    /// `name` is the name of the entry in any case, so it has the same length.
    fn rename_unset(&mut self, at: usize, name: &[u8]) {
        let entry = &self.entries[at];
        if matches!(entry.value, Value::Unset) {
            self.bytes[span(entry.name)].copy_from_slice(name);
        }
    }

    /// The entry of `name`. A new one is made only when it fits together with a value
    /// of `value` bytes.
    fn entry(&mut self, name: &[u8], value: usize) -> Option<usize> {
        if let Some(at) = self.find(name) {
            self.rename_unset(at, name);
            return Some(at);
        }
        let more = name
            .len()
            .saturating_add(value)
            .saturating_add(size_of::<Entry>());
        if !self.has_room(more) {
            return None;
        }
        let at = self.entries.len();
        let start = self.bytes.len() as u32;
        self.bytes.extend_from_slice(name);
        self.entries.push(Entry {
            name: (start, name.len() as u32),
            room: (0, 0),
            value: Value::Unset,
        });
        let Self {
            names,
            entries,
            bytes,
            hasher,
            ..
        } = self;
        names.insert_unique(hash(hasher, name), at as u32, |&at| {
            hash(hasher, &bytes[span(entries[at as usize].name)])
        });
        Some(at)
    }
}

/// `number` in decimal, in `digits`.
fn decimal_name(mut number: usize, digits: &mut [u8; 20]) -> &[u8] {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            return &digits[at..];
        }
    }
}
