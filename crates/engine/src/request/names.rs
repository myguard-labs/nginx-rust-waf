// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! From the name of a header, cookie or argument to the number that rules use for it.

use std::hash::{BuildHasher, Hasher};

use ahash::RandomState;
use hashbrown::HashTable;

use crate::seclang::{Ctl, Effect, Id, Key, Part, RuleSet, Selector, Var};

/// The names that a rule set selects by, such as `host` in `REQUEST_HEADERS:Host`. Made
/// once per rule set.
#[derive(Debug)]
pub struct Names {
    table: HashTable<Name>,
    /// Seeded at random, as the other tables are.
    hasher: RandomState,
    /// Bit `n` is set when a name of `n` bytes is there; the last bit is for longer ones.
    lengths: u64,
    longest: usize,
}

#[derive(Debug)]
struct Name {
    text: Box<[u8]>,
    id: Id<Key>,
}

impl Names {
    #[must_use]
    pub fn new(rules: &RuleSet) -> Self {
        let mut names = Self {
            table: HashTable::new(),
            hasher: RandomState::new(),
            lengths: 0,
            longest: 0,
        };
        let removed = rules.effects.iter().flatten().filter_map(|effect| {
            let Effect::Ctl(Ctl::RemoveTarget { target, .. }) = effect else {
                return None;
            };
            Some(target)
        });
        for target in rules.targets.iter().flatten().chain(removed) {
            if let Selector::Key(id) = target.selector {
                names.add(rules, target.var, id);
            }
        }
        for part in rules.texts.iter().flatten() {
            if let &Part::Macro { var, key: Some(id) } = part {
                names.add(rules, var, id);
            }
        }
        names
    }

    fn add(&mut self, rules: &RuleSet, var: Var, id: Id<Key>) {
        // The names of TX come from the rules, not from a request.
        let text = rules.keys.get(id);
        if var == Var::Tx || self.get(text).is_some() {
            return;
        }
        self.lengths |= length_bit(text.len());
        self.longest = self.longest.max(text.len());
        let name = Name {
            text: text.into(),
            id,
        };
        let hasher = &self.hasher;
        self.table
            .insert_unique(hash(hasher, text), name, |name| hash(hasher, &name.text));
    }

    /// The number of `name` in any case. `None` when no rule selects by it.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<Id<Key>> {
        // Most names end here. It also bounds the work for a very long one.
        if self.lengths & length_bit(name.len()) == 0 || name.len() > self.longest {
            return None;
        }
        self.table
            .find(hash(&self.hasher, name), |known| {
                known.text.eq_ignore_ascii_case(name)
            })
            .map(|known| known.id)
    }
}

fn length_bit(length: usize) -> u64 {
    1 << length.min(63)
}

/// Equal for names that differ only in case. A few other names get the same hash, such as
/// `a@` and `` a` ``.
fn hash(hasher: &RandomState, name: &[u8]) -> u64 {
    const LOWER: u64 = 0x2020_2020_2020_2020;
    let mut state = hasher.build_hasher();
    for chunk in name.chunks(8) {
        let mut word = [0; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        state.write_u64(u64::from_le_bytes(word) | LOWER);
    }
    state.write_usize(name.len());
    state.finish()
}
