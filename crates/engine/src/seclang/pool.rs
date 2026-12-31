// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Stores every distinct list once and gives it a number, so that equal lists have equal
//! numbers.

use ahash::RandomState;
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

use hashbrown::HashTable;

/// Number of a list in the pool for `T`. Two equal numbers from one pool mean equal lists.
pub struct Id<T>(u32, PhantomData<fn() -> T>);

impl<T> Id<T> {
    fn new(index: usize) -> Self {
        Self(index32(index), PhantomData)
    }

    /// Position in the pool, from 0 on without gaps.
    #[must_use]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Id<T> {}

impl<T> PartialEq for Id<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<T> Eq for Id<T> {}

impl<T> Hash for Id<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// The limits on input and lists keep every index far below this.
pub(crate) fn index32(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(u32::MAX)
}

/// Lists of `T`, one after the other. `K` keeps the numbers of different pools apart.
#[derive(Debug)]
pub struct Pool<K, T> {
    items: Box<[T]>,
    ends: Box<[u32]>,
    kind: PhantomData<fn() -> K>,
}

impl<K, T> Pool<K, T> {
    /// # Panics
    ///
    /// When `id` comes from another rule set with more lists.
    #[must_use]
    pub fn get(&self, id: Id<K>) -> &[T] {
        slice(&self.items, &self.ends, id.index())
    }

    /// Number of lists.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// All lists in the order of their numbers.
    pub fn iter(&self) -> impl Iterator<Item = &[T]> {
        (0..self.ends.len()).map(|i| slice(&self.items, &self.ends, i))
    }

    /// The items of all lists, to change in place. Lists that were equal stay apart.
    pub(crate) fn items_mut(&mut self) -> &mut [T] {
        &mut self.items
    }

    /// Heap memory in bytes.
    #[must_use]
    pub fn heap_size(&self) -> usize {
        size_of_val(&*self.items) + size_of_val(&*self.ends)
    }
}

fn slice<'a, T>(items: &'a [T], ends: &[u32], index: usize) -> &'a [T] {
    let start = match index {
        0 => 0,
        _ => ends[index - 1] as usize,
    };
    &items[start..ends[index] as usize]
}

/// Builds a pool.
pub(crate) struct Interner<K, T> {
    items: Vec<T>,
    ends: Vec<u32>,
    table: HashTable<u32>,
    /// Seeded at random, so that a rule file cannot be made of collisions.
    hasher: RandomState,
    kind: PhantomData<fn() -> K>,
}

impl<K, T: Copy + Eq + Hash> Interner<K, T> {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            ends: Vec::new(),
            table: HashTable::new(),
            hasher: RandomState::new(),
            kind: PhantomData,
        }
    }

    pub fn get(&self, id: Id<K>) -> &[T] {
        slice(&self.items, &self.ends, id.index())
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn find(&self, list: &[T]) -> Option<Id<K>> {
        self.table
            .find(self.hasher.hash_one(list), |&i| {
                slice(&self.items, &self.ends, i as usize) == list
            })
            .map(|&i| Id::new(i as usize))
    }

    pub fn intern(&mut self, list: &[T]) -> Id<K> {
        let Self {
            items,
            ends,
            table,
            hasher,
            ..
        } = self;
        let hash = hasher.hash_one(list);
        let entry = table.entry(
            hash,
            |&i| slice(items, ends, i as usize) == list,
            |&i| hasher.hash_one(slice(items, ends, i as usize)),
        );
        let index = match entry {
            hashbrown::hash_table::Entry::Occupied(found) => *found.get(),
            hashbrown::hash_table::Entry::Vacant(free) => {
                let index = index32(ends.len());
                items.extend_from_slice(list);
                ends.push(index32(items.len()));
                free.insert(index);
                index
            }
        };
        Id::new(index as usize)
    }

    /// Forgets the lists that were added after the pool had `len` lists.
    pub fn truncate(&mut self, len: usize) {
        for index in len..self.ends.len() {
            let hash = self.hasher.hash_one(slice(&self.items, &self.ends, index));
            if let Ok(entry) = self.table.find_entry(hash, |&i| i as usize == index) {
                entry.remove();
            }
        }
        self.ends.truncate(len);
        self.items
            .truncate(self.ends.last().map_or(0, |&end| end as usize));
    }

    pub fn finish(self) -> Pool<K, T> {
        Pool {
            items: self.items.into_boxed_slice(),
            ends: self.ends.into_boxed_slice(),
            kind: PhantomData,
        }
    }
}
